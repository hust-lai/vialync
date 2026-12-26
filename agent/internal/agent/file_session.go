// file_session.go the agent-side handler for session_kind="file" (stage-1 inbox).
//
// A file session is a normal Noise SecureConn (P2P or relay); the only difference is that instead of dialing
// sshd the agent speaks the small file protocol defined in messages.proto:
//
//	HELLO/ACK → (PUT_META/PUT_ACK → WRITE/WRITE_ACK* → PUT_END/PUT_END_ACK)* → close
//
// Only one transfer is active at a time per session; multiple files are sent sequentially in the same
// session. Data blocks carry an explicit offset that must equal the current .part size, so a resumed transfer
// can never create a hole. A transfer becomes visible in the inbox only after the whole-file SHA-256 matches
// and the .part is atomically renamed; interrupted transfers stay in .parts for resume or TTL cleanup.

package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

const (
	fileProtocolVersion  = 1
	fileHandshakeTimeout = 30 * time.Second
	// fileSessionIdleTimeout bounds how long the request loop waits for the next message before declaring the
	// client dead (process killed / frozen / network gone). It matches clientcore's 60s ACK ceiling, so a healthy
	// transfer (a 60 KB block every few hundred ms) never comes close; the .part and its sidecar are preserved, so
	// the next session resumes from the last persisted offset. Keeping this short matters because the in-process
	// .part lock is only released when the session function returns: a killed client would otherwise keep the
	// content key BUSY for minutes (relay/QUIC idle detection alone is 5 minutes).
	fileSessionIdleTimeout = 60 * time.Second
	// fileSidecarInterval is how many newly written bytes accumulate before the sidecar's received offset is
	// persisted. After a crash the next META truncates the .part back to this offset, discarding a torn tail.
	fileSidecarInterval = 4 << 20
)

// inboxTransfer is the state of one in-progress file inside a file session.
type inboxTransfer struct {
	requestID   string
	name        string // validated target name
	size        uint64
	mtime       int64
	promisedSHA []byte
	partPath    string
	sidecarPath string
	file        *os.File
	received    uint64
	lastSidecar uint64
	reserved    uint64 // quota still promised but not yet written
	unlock      func()
}

func (t *inboxTransfer) sidecar() partSidecar {
	sc := partSidecar{Name: t.name, Size: t.size, Received: t.received}
	if len(t.promisedSHA) == sha256.Size {
		sc.PromisedSHA = hex.EncodeToString(t.promisedSHA)
	}
	return sc
}

// sessionHandle is the agent-side bookkeeping for one open handle. The actual OS handle lives either in
// the in-process backend or inside the user-context worker; this record keeps the root id (for auditing) and
// the bytes moved so a 1 GB transfer is still one audit line when the handle closes.
type sessionHandle struct {
	rootID   string
	bytes    uint64
	writable bool
}

// fileSession is one live file session.
type fileSession struct {
	conn          *transport.SecureConn
	root          *os.Root // inbox root; nil when only browse roots are enabled
	svc           *fileService
	mode          string
	remote        string
	auditSession  string
	maxChunk      int
	throttle      *readThrottle // nil when file_read_rate is unset (unlimited)
	bytesRead     uint64        // bytes served by this session across all read handles (accounting)
	bytesWritten  uint64        // bytes written by this session across all write handles (accounting)
	tr            *inboxTransfer
	ops           fileOps                   // filesystem backend: in-process or user-context worker proxy
	servedRoots   []*fileRoot               // roots this session can actually serve (see bindReadOps)
	allowAnyWrite bool                      // true = every served root is writable for this session (file_allow_any_write)
	handles       map[string]*sessionHandle // open handles (read and write)
}

// handleFileSession serves one file session. It never touches sshd.
func handleFileSession(conn *transport.SecureConn, mode, auditSession, remote, peer string, started time.Time) {
	svc := currentFileService()
	if svc == nil {
		_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_SESSION_ACK, &pb.FileSessionAck{
			Success:   false,
			ErrorCode: pb.ErrorCode_ERR_FILE_DISABLED,
			Error:     "file access is disabled on this device",
		}))
		log.Warn("file session rejected: file access disabled", zap.String("mode", mode))
		return
	}

	sid := startSession(mode, remote, peer)
	s := &fileSession{
		conn:         conn,
		svc:          svc,
		mode:         mode,
		remote:       remote,
		auditSession: auditSession,
		maxChunk:     fileChunkSize,
		throttle:     newReadThrottle(svc.readRate),
		handles:      make(map[string]*sessionHandle),
	}
	// Privilege separation: on a SYSTEM/root service the read backend is the logged-in user's worker, so the
	// privileged process never reads another user's files itself. Registered before closeAllHandles so the
	// per-handle audit (which calls ops.Close) runs first on teardown.
	servedRoots, ops, allowAnyWrite, err := bindReadOps(svc)
	if err != nil {
		// A privileged agent without a usable user-context worker must refuse browsable sessions outright
		// instead of silently reading files with its own (root/SYSTEM) privileges.
		log.Error("file session: backend unavailable", zap.Error(err))
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable)
		return
	}
	s.servedRoots, s.ops, s.allowAnyWrite = servedRoots, ops, allowAnyWrite
	s.svc = sessionFileServiceForBackend(svc, ops, servedRoots)
	// AGENT-P2-04: an in-process backend hashes locally, so share the session's read throttle and make the
	// pre-read wait cancellable. The worker backend hashes in its own process and receives the same rate in
	// workerInit; ordinary FILE_READ bytes are charged only in handleRead, never in localFileOps.Read.
	if lops, ok := s.ops.(*localFileOps); ok {
		lops.setHashThrottle(s.throttle)
	}
	defer s.ops.Close()
	defer func() {
		endSession(sid)
		d := time.Since(started)
		recordSession(recentSession{Time: started, Mode: mode, Kind: SessionKindFile, Remote: remote, Duration: d})
		if c := getActiveClient(); c != nil {
			c.reportSessionEnd(auditSession, mode, SessionKindFile)
		}
		log.Info("file session closed",
			zap.String("mode", mode),
			zap.Duration("duration", d),
			zap.Uint64("bytes_read", s.bytesRead),
			zap.Uint64("bytes_written", s.bytesWritten),
		)
	}()

	// The inbox root is opened only when the write path is enabled; browse-only devices still serve reads.
	// Deferred in this order (LIFO) so handles and any transfer release before the inbox root is closed.
	if svc.dir != "" {
		root, err := os.OpenRoot(svc.dir)
		if err != nil {
			log.Error("file session: open inbox root failed", zap.String("dir", svc.dir), zap.Error(err))
			s.sendProtocolError(pb.ErrorCode_ERR_FILE_IO, "inbox unavailable")
			return
		}
		s.root = root
		defer root.Close()
	}
	defer s.closeAllHandles()
	defer s.dropTransfer(false)

	// 1. HELLO/ACK: version + chunk ceiling + quota handshake.
	conn.SetReadDeadline(fileHandshakeTimeout)
	env, err := readFileEnvelope(conn)
	if err != nil {
		log.Info("file session: no handshake", zap.String("mode", mode), zap.Error(err))
		return
	}
	if env.Type != pb.MessageType_FILE_SESSION_HELLO {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "expected FILE_SESSION_HELLO")
		return
	}
	var hello pb.FileSessionHello
	if err := proto.Unmarshal(env.Payload, &hello); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_SESSION_HELLO")
		return
	}
	if hello.ProtocolVersion != fileProtocolVersion {
		_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_SESSION_ACK, &pb.FileSessionAck{
			Success:         false,
			ErrorCode:       pb.ErrorCode_ERR_FILE_PROTOCOL,
			Error:           fmt.Sprintf("unsupported file protocol version %d", hello.ProtocolVersion),
			ProtocolVersion: fileProtocolVersion,
		}))
		return
	}
	// The client may ask for smaller blocks (e.g. to bound memory); never accept larger than our Envelope budget.
	if hello.MaxChunkSize > 0 && int(hello.MaxChunkSize) < s.maxChunk {
		s.maxChunk = int(hello.MaxChunkSize)
	}
	if s.maxChunk < 1 {
		s.maxChunk = 1
	}
	// Advertise only what this device actually enabled: inbox.write for the drop directory, file.ro for
	// authorized browse roots and file.rw when at least one root explicitly granted write access.
	caps := make([]string, 0, 3)
	quotaLeft := uint64(0)
	inboxName := ""
	if svc.dir != "" {
		caps = append(caps, CapabilityInboxWrite)
		quotaLeft = quotaRemaining(svc, inboxUsage(svc.dir))
		inboxName = filepath.Base(svc.dir)
	}
	served := s.svc.visibleRoots(s.servedRoots)
	if len(served) > 0 {
		caps = append(caps, CapabilityFileRO)
	}
	if anyWritableRoot(served) || s.allowAnyWrite {
		caps = append(caps, CapabilityFileRW)
	}
	ack := &pb.FileSessionAck{
		Success:         true,
		ProtocolVersion: fileProtocolVersion,
		Capabilities:    caps,
		MaxChunkSize:    uint32(s.maxChunk),
		MaxFileSize:     uint64(svc.maxFileSize),
		QuotaRemaining:  quotaLeft,
		InboxName:       inboxName,
	}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_SESSION_ACK, ack)); err != nil {
		return
	}
	log.Info("file session started",
		zap.String("mode", mode),
		zap.String("remote", remote),
		zap.Int("max_chunk", s.maxChunk),
		zap.Uint64("quota_remaining", ack.QuotaRemaining),
	)

	// 2. Request loop.
	for {
		conn.SetReadDeadline(fileSessionIdleTimeout)
		env, err := readFileEnvelope(conn)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				log.Info("file session: idle timeout, closing session and releasing part lock", zap.String("mode", mode))
			} else if !errors.Is(err, io.EOF) {
				log.Info("file session: read ended", zap.String("mode", mode), zap.Error(err))
			}
			return
		}
		ok := true
		switch env.Type {
		case pb.MessageType_FILE_LIST_ROOTS:
			ok = s.handleListRoots(env)
		case pb.MessageType_FILE_LIST:
			ok = s.handleList(env)
		case pb.MessageType_FILE_STAT:
			ok = s.handleStat(env)
		case pb.MessageType_FILE_OPEN:
			ok = s.handleOpen(env)
		case pb.MessageType_FILE_READ:
			ok = s.handleRead(env)
		case pb.MessageType_FILE_CLOSE:
			ok = s.handleClose(env)
		case pb.MessageType_FILE_OPEN_WRITE:
			ok = s.handleOpenWrite(env)
		case pb.MessageType_FILE_WRITE_AT:
			ok = s.handleWriteAt(env)
		case pb.MessageType_FILE_MKDIR:
			ok = s.handleMkdir(env)
		case pb.MessageType_FILE_RENAME:
			ok = s.handleRename(env)
		case pb.MessageType_FILE_DELETE:
			ok = s.handleDelete(env)
		case pb.MessageType_FILE_TRASH_LIST:
			ok = s.handleTrashList(env)
		case pb.MessageType_FILE_TRASH_RESTORE:
			ok = s.handleTrashRestore(env)
		case pb.MessageType_FILE_PUT_META:
			ok = s.handlePutMeta(env)
		case pb.MessageType_FILE_WRITE:
			ok = s.handleWrite(env)
		case pb.MessageType_FILE_PUT_END:
			ok = s.handlePutEnd(env)
		case pb.MessageType_FILE_ABORT:
			ok = s.handleAbort(env)
		default:
			s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "unexpected message in file session: "+env.Type.String())
			ok = false
		}
		if !ok {
			return
		}
	}
}

// handlePutMeta validates the declaration, resolves resume state and opens the .part file.
func (s *fileSession) handlePutMeta(env *pb.Envelope) bool {
	var m pb.FilePutMeta
	if err := proto.Unmarshal(env.Payload, &m); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_PUT_META")
		return false
	}
	// A browse-only device reaches here with no inbox root: refuse writes explicitly instead of panicking or
	// silently dropping them.
	if s.root == nil {
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_DISABLED, "inbox is disabled on this device", 0, "")
		return true
	}
	if s.tr != nil {
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_PROTOCOL, "another transfer is in progress", 0, "")
		return true
	}
	name, err := sanitizeInboxName(m.Name)
	if err != nil {
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_INVALID_NAME, err.Error(), 0, "")
		return true
	}
	if m.Size > uint64(s.svc.maxFileSize) {
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_TOO_LARGE, "file exceeds the per-file limit", 0, "")
		return true
	}
	if len(m.PromisedSha256) != 0 && len(m.PromisedSha256) != sha256.Size {
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_PROTOCOL, "promised SHA-256 must be 32 bytes", 0, "")
		return true
	}

	key := contentKey(name, m.Size)
	unlock, locked := tryLockPart(key)
	if !locked {
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_BUSY, "the same file is being received by another session", 0, "")
		return true
	}
	tr := &inboxTransfer{
		requestID:   m.RequestId,
		name:        name,
		size:        m.Size,
		mtime:       m.MtimeUnix,
		promisedSHA: m.PromisedSha256,
		partPath:    filePartDir + "/" + key + ".part",
		sidecarPath: filePartDir + "/" + key + ".json",
		unlock:      unlock,
	}
	release := func() { unlock() }

	var oldPartSize uint64
	if st, serr := s.root.Stat(tr.partPath); serr == nil && st.Mode().IsRegular() {
		oldPartSize = uint64(st.Size())
	}

	resume := uint64(0)
	switch {
	case m.Restart:
		_ = s.root.Remove(tr.partPath)
		_ = s.root.Remove(tr.sidecarPath)
		oldPartSize = 0
	case oldPartSize > 0:
		sc, hasSidecar := readPartSidecar(s.root, tr.sidecarPath)
		valid := hasSidecar &&
			sc.Name == name &&
			sc.Size == m.Size &&
			promisesCompatible(sc.PromisedSHA, m.PromisedSha256) &&
			sc.Received <= oldPartSize &&
			oldPartSize <= m.Size
		if valid {
			resume = sc.Received
		} else {
			// An unmatched or inconsistent partial file cannot be trusted: start over.
			_ = s.root.Remove(tr.partPath)
			_ = s.root.Remove(tr.sidecarPath)
			oldPartSize = 0
		}
	}

	// Quota: the existing part (if any) is already counted in usage, so only the delta is projected. The
	// reservation closes the race where two sessions each pass the check before any byte is written.
	used := inboxUsage(s.svc.dir)
	reserved, quotaOK := tryReserveQuota(used, oldPartSize, m.Size, uint64(s.svc.quota))
	if !quotaOK {
		release()
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_QUOTA, "inbox quota exceeded", 0, "")
		return true
	}

	f, err := s.root.OpenFile(tr.partPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		releaseQuota(reserved)
		release()
		log.Error("file session: open part failed", zap.String("part", tr.partPath), zap.Error(err))
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_IO, "cannot create inbox part file", 0, "")
		return true
	}
	// Truncate to the last persisted offset: anything beyond it may be a torn tail from a crash.
	if err := f.Truncate(int64(resume)); err != nil {
		f.Close()
		releaseQuota(reserved)
		release()
		log.Error("file session: truncate part failed", zap.String("part", tr.partPath), zap.Error(err))
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_IO, "cannot prepare inbox part file", 0, "")
		return true
	}
	if _, err := f.Seek(int64(resume), io.SeekStart); err != nil {
		f.Close()
		releaseQuota(reserved)
		release()
		s.sendPutAck(&m, pb.ErrorCode_ERR_FILE_IO, "cannot seek inbox part file", 0, "")
		return true
	}

	tr.file = f
	tr.received = resume
	tr.lastSidecar = resume
	tr.reserved = reserved
	s.tr = tr
	_ = writePartSidecar(s.root, tr.sidecarPath, tr.sidecar())
	s.sendPutAck(&m, pb.ErrorCode_ERR_NONE, "", resume, name)
	log.Info("file session: put meta",
		zap.String("request", m.RequestId),
		zap.String("name", name),
		zap.Uint64("size", m.Size),
		zap.Uint64("resume_offset", resume),
		zap.Bool("restart", m.Restart),
	)
	return true
}

// handleWrite appends one data block. offset must exactly equal the received byte count.
func (s *fileSession) handleWrite(env *pb.Envelope) bool {
	var w pb.FileWrite
	if err := proto.Unmarshal(env.Payload, &w); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_WRITE")
		return false
	}
	tr := s.tr
	if tr == nil {
		s.sendWriteAck(&w, pb.ErrorCode_ERR_FILE_PROTOCOL, "no active transfer", 0)
		return true
	}
	if w.RequestId != "" && tr.requestID != "" && w.RequestId != tr.requestID {
		s.sendWriteAck(&w, pb.ErrorCode_ERR_FILE_PROTOCOL, "request_id does not match the active transfer", tr.received)
		return true
	}
	if w.Offset != tr.received {
		s.sendWriteAck(&w, pb.ErrorCode_ERR_FILE_OFFSET, "offset does not match the received byte count", tr.received)
		return true
	}
	if len(w.Data) == 0 {
		s.sendWriteAck(&w, pb.ErrorCode_ERR_FILE_PROTOCOL, "empty data block", tr.received)
		return true
	}
	if len(w.Data) > s.maxChunk {
		s.sendWriteAck(&w, pb.ErrorCode_ERR_FILE_PROTOCOL, "data block exceeds the negotiated chunk size", tr.received)
		return true
	}
	if tr.received+uint64(len(w.Data)) > tr.size {
		s.sendWriteAck(&w, pb.ErrorCode_ERR_FILE_OFFSET, "write would exceed the declared file size", tr.received)
		return true
	}

	n, err := tr.file.Write(w.Data)
	if err != nil || n != len(w.Data) {
		next := tr.received
		log.Error("file session: write part failed",
			zap.String("part", tr.partPath), zap.Int("bytes", n), zap.Error(err))
		s.dropTransfer(false) // keep the part; the client can resume at its last acknowledged offset
		s.sendWriteAck(&w, pb.ErrorCode_ERR_FILE_IO, "write failed", next)
		return true
	}
	tr.received += uint64(n)
	// These bytes just moved from "promised" to "on disk"; drop their reservation so a later META does not
	// count them twice.
	written := uint64(n)
	if written > tr.reserved {
		written = tr.reserved
	}
	tr.reserved -= written
	releaseQuota(written)
	if tr.received-tr.lastSidecar >= fileSidecarInterval {
		if err := writePartSidecar(s.root, tr.sidecarPath, tr.sidecar()); err == nil {
			tr.lastSidecar = tr.received
		}
	}
	s.sendWriteAck(&w, pb.ErrorCode_ERR_NONE, "", tr.received)
	return true
}

// handlePutEnd verifies the whole-file SHA-256 and atomically moves the .part into the inbox.
func (s *fileSession) handlePutEnd(env *pb.Envelope) bool {
	var e pb.FilePutEnd
	if err := proto.Unmarshal(env.Payload, &e); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_PUT_END")
		return false
	}
	tr := s.tr
	if tr == nil {
		s.sendPutEndAck(&e, pb.ErrorCode_ERR_FILE_PROTOCOL, "no active transfer", "", 0)
		return true
	}
	if len(e.Sha256) != sha256.Size {
		s.sendPutEndAck(&e, pb.ErrorCode_ERR_FILE_PROTOCOL, "SHA-256 must be 32 bytes", "", 0)
		return true
	}
	if tr.received != tr.size {
		s.sendPutEndAck(&e, pb.ErrorCode_ERR_FILE_OFFSET,
			fmt.Sprintf("incomplete transfer: %d of %d bytes", tr.received, tr.size), "", tr.received)
		return true
	}

	if err := tr.file.Sync(); err != nil {
		log.Error("file session: sync part failed", zap.String("part", tr.partPath), zap.Error(err))
		s.dropTransfer(false)
		s.sendPutEndAck(&e, pb.ErrorCode_ERR_FILE_IO, "flush failed", "", 0)
		return true
	}
	_ = tr.file.Close()
	tr.file = nil

	sum, herr := hashPartFile(s.root, tr.partPath)
	if herr != nil {
		log.Error("file session: hash part failed", zap.String("part", tr.partPath), zap.Error(herr))
		s.dropTransfer(false)
		s.sendPutEndAck(&e, pb.ErrorCode_ERR_FILE_IO, "cannot verify the received file", "", 0)
		return true
	}
	if !bytes.Equal(sum, e.Sha256) || (len(tr.promisedSHA) == sha256.Size && !bytes.Equal(sum, tr.promisedSHA)) {
		name := tr.name
		s.dropTransfer(true) // the frozen contract: a SHA mismatch deletes the .part
		log.Warn("file session: SHA-256 mismatch, part discarded",
			zap.String("name", name), zap.String("request", e.RequestId))
		s.sendPutEndAck(&e, pb.ErrorCode_ERR_FILE_HASH, "whole-file SHA-256 mismatch", "", 0)
		return true
	}

	// Finalize: pick a non-conflicting name and rename atomically. The mutex serializes name selection with
	// the rename so two concurrent sessions cannot choose the same suffix.
	inboxFinalizeMu.Lock()
	final, ferr := resolveFinalName(s.root, tr.name)
	if ferr == nil {
		ferr = s.root.Rename(tr.partPath, final)
	}
	if ferr == nil && tr.mtime > 0 {
		t := time.Unix(tr.mtime, 0)
		_ = s.root.Chtimes(final, t, t)
	}
	inboxFinalizeMu.Unlock()
	if ferr != nil {
		log.Error("file session: finalize failed", zap.String("part", tr.partPath), zap.Error(ferr))
		s.dropTransfer(false)
		s.sendPutEndAck(&e, pb.ErrorCode_ERR_FILE_IO, "cannot move the file into the inbox", "", 0)
		return true
	}
	_ = s.root.Remove(tr.sidecarPath)

	name, size := final, tr.size
	releaseQuota(tr.reserved)
	tr.reserved = 0
	tr.unlock()
	tr.unlock = nil
	s.tr = nil

	log.Info("file session: received file",
		zap.String("name", name),
		zap.Uint64("size", size),
		zap.String("request", e.RequestId))
	logAndNotify("vialync：已收到文件",
		fmt.Sprintf("%s（%s），来自 %s", name, formatFileSize(size), s.remote))
	s.sendPutEndAck(&e, pb.ErrorCode_ERR_NONE, "", name, size)
	return true
}

// handleAbort stops the transfer and keeps the .part for a later resume.
func (s *fileSession) handleAbort(env *pb.Envelope) bool {
	var a pb.FileAbort
	if err := proto.Unmarshal(env.Payload, &a); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_ABORT")
		return false
	}
	var resume uint64
	reqID := a.RequestId
	if tr := s.tr; tr != nil {
		resume = tr.received
		if reqID == "" {
			reqID = tr.requestID
		}
		s.dropTransfer(false)
	}
	s.send(pb.MessageType_FILE_ABORT_ACK, &pb.FileAbortAck{
		Success:      true,
		ResumeOffset: resume,
		RequestId:    reqID,
	})
	return true
}

// dropTransfer closes the active transfer, optionally discarding the part, and releases its lock.
func (s *fileSession) dropTransfer(removePart bool) {
	tr := s.tr
	if tr == nil {
		return
	}
	if tr.file != nil {
		_ = tr.file.Close()
		tr.file = nil
	}
	if s.root != nil {
		if removePart {
			_ = s.root.Remove(tr.partPath)
			_ = s.root.Remove(tr.sidecarPath)
		} else if tr.received > 0 {
			_ = writePartSidecar(s.root, tr.sidecarPath, tr.sidecar())
		}
	}
	releaseQuota(tr.reserved)
	tr.reserved = 0
	if tr.unlock != nil {
		tr.unlock()
		tr.unlock = nil
	}
	s.tr = nil
}

// ===== protocol helpers =====

func readFileEnvelope(conn *transport.SecureConn) (*pb.Envelope, error) {
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

func (s *fileSession) send(msgType pb.MessageType, msg proto.Message) {
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(msgType, msg)); err != nil {
		log.Warn("file session: write failed", zap.String("type", msgType.String()), zap.Error(err))
	}
}

func (s *fileSession) sendProtocolError(code pb.ErrorCode, msg string) {
	s.send(pb.MessageType_FILE_ERROR, &pb.FileError{ErrorCode: code, Error: msg})
}

func (s *fileSession) sendPutAck(req *pb.FilePutMeta, code pb.ErrorCode, errMsg string, resume uint64, stored string) {
	ack := &pb.FilePutAck{
		Success:      code == pb.ErrorCode_ERR_NONE,
		ErrorCode:    code,
		Error:        errMsg,
		ResumeOffset: resume,
		StoredName:   stored,
	}
	if req != nil {
		ack.RequestId = req.RequestId
	}
	s.send(pb.MessageType_FILE_PUT_ACK, ack)
}

func (s *fileSession) sendWriteAck(req *pb.FileWrite, code pb.ErrorCode, errMsg string, next uint64) {
	ack := &pb.FileWriteAck{
		Success:    code == pb.ErrorCode_ERR_NONE,
		ErrorCode:  code,
		Error:      errMsg,
		NextOffset: next,
	}
	if req != nil {
		ack.RequestId = req.RequestId
	}
	s.send(pb.MessageType_FILE_WRITE_ACK, ack)
}

func (s *fileSession) sendPutEndAck(req *pb.FilePutEnd, code pb.ErrorCode, errMsg, stored string, size uint64) {
	ack := &pb.FilePutEndAck{
		Success:    code == pb.ErrorCode_ERR_NONE,
		ErrorCode:  code,
		Error:      errMsg,
		StoredName: stored,
		Size:       size,
	}
	if req != nil {
		ack.RequestId = req.RequestId
	}
	s.send(pb.MessageType_FILE_PUT_END_ACK, ack)
}

// ===== pure helpers =====

// promisesCompatible implements the optional-SHA part of the resume key: when both sides carry a promised
// SHA they must match; when either is absent the (name,size) key still applies and the final SHA-256 check
// remains the backstop.
func promisesCompatible(storedHex string, promised []byte) bool {
	if storedHex == "" || len(promised) != sha256.Size {
		return true
	}
	return strings.EqualFold(storedHex, hex.EncodeToString(promised))
}

func hashPartFile(root *os.Root, path string) ([]byte, error) {
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func quotaRemaining(svc *fileService, used uint64) uint64 {
	if used >= uint64(svc.quota) {
		return 0
	}
	return uint64(svc.quota) - used
}
