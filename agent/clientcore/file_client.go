// file_client.go the client half of the stage-1 file protocol (session_kind="file").
//
// Shared by the Android AAR and any future CLI/mobile uploader. It implements the frozen contract:
//   - FILESESSION HELLO/ACK handshake with the agent's chunk ceiling, per-file cap and remaining quota
//     (surfaced through PutOptions.OnLimits);
//   - PUT_META → resumeOffset; resumed uploads seek the source to that offset (when the source is seekable);
//   - non-seekable sources (SAF cloud providers returning pipes) are declared restart=true and resent from 0;
//     PutOptions.Restart does the same on demand for the UI's "resend" action;
//   - data blocks carry an explicit offset and are pipelined through a bounded window with one ACK per block;
//   - PUT_END carries the whole-file SHA-256 (precomputed or accumulated while streaming);
//   - cancellation/errors send FILE_ABORT, which keeps the .part for a later resume;
//   - a transport/protocol failure is written into the per-file FileResult before it is returned, so callers
//     that persist only FileResult never record an interrupted transfer as done.
package clientcore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

const (
	fileProtocolVersion = 1
	// fileDefaultChunk keeps one FILE_WRITE comfortably inside the 65515-byte Envelope limit.
	fileDefaultChunk = 60 * 1024
	// fileDefaultWindow is how many data blocks may be in flight before waiting for an ACK.
	fileDefaultWindow = 4
	// fileAckTimeout bounds waiting for any agent reply (also acts as the per-transfer idle guard).
	fileAckTimeout = 60 * time.Second
	// fileProgressInterval throttles progress callbacks (the UI does not need one per 60KB block).
	fileProgressInterval = 200 * time.Millisecond
)

// FileSource is one file to upload.
//
// Seeker must point at the same underlying stream as Reader when the source supports seeking (e.g. *os.File
// from an Android detachFd()). A nil Seeker marks the source as non-seekable: the upload then declares
// restart=true so the agent never expects a resume it cannot serve.
type FileSource struct {
	Name        string
	Size        int64
	MTimeUnix   int64
	Reader      io.Reader
	Seeker      io.Seeker
	PromisedSHA []byte // optional; when 32 bytes it is used as the PUT_END checksum (no local hashing)
}

// FileResult is the outcome of one source.
//
// Offsets are absolute file offsets:
//   - StartOffset is where this attempt began (the agent's resumeOffset from PUT_META);
//   - ResumeOffset is the last committed offset — where a retry should resume. It equals Size on success,
//     the last acknowledged offset on failure/cancel, and StartOffset when nothing of this attempt landed;
//   - TransferredBytes counts bytes sent in THIS attempt (the resumed prefix is not re-counted).
type FileResult struct {
	Name             string
	StoredName       string
	Size             int64
	StartOffset      int64
	ResumeOffset     int64
	TransferredBytes int64
	ErrorCode        pb.ErrorCode
	Error            string
	Cancelled        bool
}

// FileOpError is an application-level file protocol failure returned by the agent (mapped to FileResult).
type FileOpError struct {
	Code       pb.ErrorCode
	Msg        string
	NextOffset int64
}

func (e *FileOpError) Error() string {
	if e.Msg == "" {
		return e.Code.String()
	}
	return e.Msg
}

// FileLimits is the negotiated handshake result.
type FileLimits struct {
	InboxName      string
	MaxChunkSize   int
	MaxFileSize    int64
	QuotaRemaining int64
	Capabilities   []string
}

// PutOptions tunes one batch upload.
type PutOptions struct {
	// ChunkSize is the preferred data-block size; the agent may impose a smaller ceiling (default 60KB).
	ChunkSize int
	// Window is the number of blocks allowed in flight (default 4).
	Window int
	// Progress is called on a Go thread, throttled to ~200ms (or on completion). fileIndex is 0-based;
	// bytesDone includes the resumed prefix, total is the file size.
	Progress func(fileIndex int, bytesDone, total int64)
	// Restart forces every source to start at offset 0 and discards the agent's .part for the same
	// (name,size). It is the "resend" action in the UI; a plain retry leaves it false so the upload resumes.
	Restart bool
	// OnLimits is called once on a Go thread right after a successful handshake, so the caller can surface
	// the agent's inbox name, file cap, remaining quota and capability list before any data is sent.
	OnLimits func(limits FileLimits)
}

// PutFiles performs the HELLO handshake and uploads sources sequentially over one established file tunnel.
// A per-file application failure is recorded in its FileResult and does not stop the batch; a transport or
// protocol failure stops the batch and is returned as the second value.
func PutFiles(ctx context.Context, conn *transport.SecureConn, sources []FileSource, opts PutOptions) ([]FileResult, error) {
	if conn == nil {
		return nil, errors.New("clientcore: no file tunnel")
	}
	if opts.ChunkSize <= 0 {
		opts.ChunkSize = fileDefaultChunk
	}
	if opts.Window <= 0 {
		opts.Window = fileDefaultWindow
	}

	limits, err := fileHandshake(conn, opts.ChunkSize)
	if err != nil {
		return nil, err
	}
	if opts.OnLimits != nil {
		opts.OnLimits(*limits)
	}
	if limits.MaxChunkSize > 0 && limits.MaxChunkSize < opts.ChunkSize {
		opts.ChunkSize = limits.MaxChunkSize
	}
	if opts.ChunkSize < 1 {
		opts.ChunkSize = 1
	}

	// Prefer the agent's single writable upload root when advertised: stage-1 inbox writes are disabled
	// on newer agents (for example the default Windows file-write-only setup), while share-sheet uploads
	// still go through this batch API. The same one-tunnel, per-file-result and progress contract applies.
	if hasCapability(limits.Capabilities, writeCapability) {
		return putFilesToRoot(ctx, conn, sources, limits, opts)
	}

	results := make([]FileResult, 0, len(sources))
	for i := range sources {
		src := &sources[i]
		res, ferr := putOne(ctx, conn, i, src, limits, opts)
		results = append(results, res)
		if ferr != nil {
			// Application-level rejections (quota/name/offset/hash) belong to this file: record them and
			// continue with the next one. Anything else (transport/protocol) makes the session untrustworthy.
			var opErr *FileOpError
			if errors.As(ferr, &opErr) {
				results[len(results)-1].ErrorCode = opErr.Code
				results[len(results)-1].Error = opErr.Error()
				continue
			}
			return results, ferr
		}
		if res.Cancelled {
			return results, ctx.Err()
		}
	}
	return results, nil
}

const (
	uploadRootID    = "vialync"
	maxUploadSuffix = 20
)

func hasCapability(caps []string, want string) bool {
	for _, cap := range caps {
		if cap == want {
			return true
		}
	}
	return false
}

// putFilesToRoot implements the batch contract of PutFiles over the fixed writable upload root used by
// stage-3 file browsing. Root writes have no server-side resume, so every retry starts that file from 0.
func putFilesToRoot(ctx context.Context, conn *transport.SecureConn, sources []FileSource, limits *FileLimits, opts PutOptions) ([]FileResult, error) {
	rs := &ReadSession{conn: conn, maxChunk: opts.ChunkSize, limits: *limits}
	rootID, err := selectUploadRoot(ctx, rs)
	if err != nil {
		results := make([]FileResult, len(sources))
		for i := range sources {
			results[i] = FileResult{Name: sources[i].Name, Size: sources[i].Size}
		}
		var opErr *FileOpError
		if errors.As(err, &opErr) {
			for i := range results {
				results[i].ErrorCode = opErr.Code
				results[i].Error = opErr.Error()
			}
			return results, nil
		}
		return results, err
	}
	results := make([]FileResult, 0, len(sources))
	for i := range sources {
		res, ferr := putOneToRoot(ctx, rs, rootID, i, &sources[i], limits, opts)
		results = append(results, res)
		if ferr != nil {
			var opErr *FileOpError
			if errors.As(ferr, &opErr) {
				results[len(results)-1].ErrorCode = opErr.Code
				results[len(results)-1].Error = opErr.Error()
				continue
			}
			return results, ferr
		}
		if res.Cancelled {
			return results, ctx.Err()
		}
	}
	return results, nil
}

func selectUploadRoot(ctx context.Context, rs *ReadSession) (string, error) {
	roots, err := rs.ListRoots(ctx)
	if err != nil {
		return "", err
	}
	fallback := ""
	for _, root := range roots {
		if root.ReadOnly {
			continue
		}
		if root.RootID == uploadRootID {
			return root.RootID, nil
		}
		if fallback == "" {
			fallback = root.RootID
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", &FileOpError{Code: pb.ErrorCode_ERR_FILE_DISABLED, Msg: "agent has no writable upload root"}
}

func putOneToRoot(ctx context.Context, rs *ReadSession, rootID string, idx int, src *FileSource, limits *FileLimits, opts PutOptions) (FileResult, error) {
	res := FileResult{Name: src.Name, Size: src.Size}
	fail := func(code pb.ErrorCode, msg string) (FileResult, error) {
		res.ErrorCode, res.Error = code, msg
		return res, nil
	}
	if src.Name == "" || src.Reader == nil {
		return fail(pb.ErrorCode_ERR_FILE_PROTOCOL, "empty file name or reader")
	}
	if src.Size < 0 {
		return fail(pb.ErrorCode_ERR_FILE_PROTOCOL, "negative file size")
	}
	if limits.MaxFileSize > 0 && src.Size > limits.MaxFileSize {
		return fail(pb.ErrorCode_ERR_FILE_TOO_LARGE, "file exceeds the agent limit")
	}
	if len(src.PromisedSHA) != 0 && len(src.PromisedSHA) != sha256.Size {
		return fail(pb.ErrorCode_ERR_FILE_PROTOCOL, "promised SHA-256 must be 32 bytes")
	}

	for attempt := 0; ; attempt++ {
		candidate := src.Name
		if attempt > 0 {
			candidate = suffixedUploadName(src.Name, attempt)
		}
		if src.Seeker != nil {
			if _, err := src.Seeker.Seek(0, io.SeekStart); err != nil {
				return fail(pb.ErrorCode_ERR_FILE_IO, "无法定位源文件："+err.Error())
			}
		}
		upRes, uerr := rs.Upload(ctx, UploadRequest{
			RootID:     rootID,
			Path:       candidate,
			Size:       src.Size,
			MTimeUnix:  src.MTimeUnix,
			Reader:     src.Reader,
			Create:     true,
			MustCreate: true,
		}, WriteOptions{
			ChunkSize: opts.ChunkSize,
			Window:    opts.Window,
			Progress: func(done, total int64) {
				if opts.Progress != nil {
					opts.Progress(idx, done, total)
				}
			},
		})
		res.StoredName = candidate
		res.StartOffset = upRes.StartOffset
		res.TransferredBytes = upRes.BytesWritten
		res.ResumeOffset = upRes.Size
		if uerr == nil {
			return res, nil
		}
		var opErr *FileOpError
		if errors.As(uerr, &opErr) {
			if opErr.Code == pb.ErrorCode_ERR_FILE_EXISTS && attempt < maxUploadSuffix {
				continue
			}
			return fail(opErr.Code, opErr.Error())
		}
		if upRes.Cancelled || ctx.Err() != nil {
			res.Cancelled = true
			res.Error = "cancelled"
			return res, nil
		}
		return res, fmt.Errorf("上传到上传目录失败：%w", uerr)
	}
}

func suffixedUploadName(name string, n int) string {
	dot := strings.LastIndex(name, ".")
	if dot > 0 {
		return name[:dot] + " (" + strconv.Itoa(n) + ")" + name[dot:]
	}
	return name + " (" + strconv.Itoa(n) + ")"
}

// fileHandshake negotiates protocol version, chunk ceiling, file cap and quota for an upload session.
func fileHandshake(conn *transport.SecureConn, chunk int) (*FileLimits, error) {
	return fileHandshakeWithCaps(conn, chunk, []string{"file.put"})
}

// fileHandshakeWithCaps performs HELLO/ACK with an explicit client capability list, so the upload and the
// read-only paths share one negotiation (version check, chunk ceiling, limits) instead of duplicating it.
func fileHandshakeWithCaps(conn *transport.SecureConn, chunk int, caps []string) (*FileLimits, error) {
	hello := &pb.FileSessionHello{
		ProtocolVersion: fileProtocolVersion,
		Capabilities:    caps,
		MaxChunkSize:    uint32(chunk),
	}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_SESSION_HELLO, hello)); err != nil {
		return nil, fmt.Errorf("发送文件会话握手：%w", err)
	}
	env, err := readFileReply(conn, pb.MessageType_FILE_SESSION_ACK)
	if err != nil {
		return nil, err
	}
	var ack pb.FileSessionAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return nil, fmt.Errorf("解析文件会话握手：%w", err)
	}
	if !ack.Success {
		return nil, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	if ack.ProtocolVersion != fileProtocolVersion {
		return nil, fmt.Errorf("agent 文件协议版本不兼容：%d", ack.ProtocolVersion)
	}
	return &FileLimits{
		InboxName:      ack.InboxName,
		MaxChunkSize:   int(ack.MaxChunkSize),
		MaxFileSize:    int64(ack.MaxFileSize),
		QuotaRemaining: int64(ack.QuotaRemaining),
		Capabilities:   ack.Capabilities,
	}, nil
}

// putOne uploads one source and guarantees its FileResult carries the terminal error. mobile persists only
// FileResult, so a transport/protocol failure returned in the second value must not look like success.
func putOne(ctx context.Context, conn *transport.SecureConn, idx int, src *FileSource, limits *FileLimits, opts PutOptions) (FileResult, error) {
	res, err := putOneSession(ctx, conn, idx, src, limits, opts)
	if err != nil && res.Error == "" && !res.Cancelled {
		recordTransportError(&res, ctx, err)
	}
	return res, err
}

// recordTransportError fills the per-file terminal fields from a transport/protocol failure.
func recordTransportError(res *FileResult, ctx context.Context, err error) {
	if ctx.Err() != nil {
		res.Cancelled, res.Error = true, "cancelled"
		return
	}
	res.ErrorCode = pb.ErrorCode_ERR_FILE_IO
	var opErr *FileOpError
	if errors.As(err, &opErr) {
		res.ErrorCode = opErr.Code
	}
	res.Error = err.Error()
}

// putOneSession uploads a single source. The returned error is non-nil only for transport/protocol failures.
func putOneSession(ctx context.Context, conn *transport.SecureConn, idx int, src *FileSource, limits *FileLimits, opts PutOptions) (FileResult, error) {
	res := FileResult{Name: src.Name, Size: src.Size}
	fail := func(code pb.ErrorCode, msg string) (FileResult, error) {
		res.ErrorCode, res.Error = code, msg
		return res, nil
	}
	if src.Name == "" || src.Reader == nil {
		return fail(pb.ErrorCode_ERR_FILE_PROTOCOL, "empty file name or reader")
	}
	if src.Size < 0 {
		return fail(pb.ErrorCode_ERR_FILE_PROTOCOL, "negative file size")
	}
	if limits.MaxFileSize > 0 && src.Size > limits.MaxFileSize {
		return fail(pb.ErrorCode_ERR_FILE_TOO_LARGE, "file exceeds the agent limit")
	}
	if len(src.PromisedSHA) != 0 && len(src.PromisedSHA) != sha256.Size {
		return fail(pb.ErrorCode_ERR_FILE_PROTOCOL, "promised SHA-256 must be 32 bytes")
	}

	seekable := src.Seeker != nil && canSeek(src.Seeker)
	mode := pb.FilePutMeta{
		RequestId:      newTransferID(),
		Name:           src.Name,
		Size:           uint64(src.Size),
		MtimeUnix:      src.MTimeUnix,
		PromisedSha256: src.PromisedSHA,
		Restart:        !seekable || opts.Restart,
	}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_PUT_META, &mode)); err != nil {
		return res, fmt.Errorf("发送文件声明：%w", err)
	}
	env, err := readFileReply(conn, pb.MessageType_FILE_PUT_ACK)
	if err != nil {
		return res, err
	}
	var metaAck pb.FilePutAck
	if err := unmarshalPayload(env, &metaAck); err != nil {
		return res, fmt.Errorf("解析文件声明回复：%w", err)
	}
	if !metaAck.Success {
		return fail(metaAck.ErrorCode, metaAck.Error)
	}
	if metaAck.ResumeOffset > uint64(src.Size) {
		return res, fmt.Errorf("agent 返回的续传偏移 %d 超过文件大小 %d", metaAck.ResumeOffset, src.Size)
	}
	if !seekable && metaAck.ResumeOffset != 0 {
		return res, fmt.Errorf("不可 seek 源却收到了非零续传偏移 %d", metaAck.ResumeOffset)
	}
	resume := int64(metaAck.ResumeOffset)
	res.StartOffset = resume
	res.ResumeOffset = resume
	if metaAck.StoredName != "" {
		res.StoredName = metaAck.StoredName
	}

	// Position the source deterministically and initialize the whole-file hash.
	var hasher = sha256.New()
	hashLocally := len(src.PromisedSHA) != sha256.Size
	if seekable {
		if resume > 0 && hashLocally {
			// Resuming without a promised SHA: re-read the already-sent prefix so the final checksum
			// covers the whole file. Seeking back to the resume point afterwards.
			if _, err := src.Seeker.Seek(0, io.SeekStart); err != nil {
				return fail(pb.ErrorCode_ERR_FILE_IO, "无法定位源文件："+err.Error())
			}
			if _, err := io.CopyN(hasher, src.Reader, resume); err != nil {
				return fail(pb.ErrorCode_ERR_FILE_IO, "重读续传前缀失败："+err.Error())
			}
		}
		if _, err := src.Seeker.Seek(resume, io.SeekStart); err != nil {
			return fail(pb.ErrorCode_ERR_FILE_IO, "无法定位源文件："+err.Error())
		}
	}

	// Bounded-window streaming: each data block is acknowledged; ACKs arrive in send order.
	buf := make([]byte, opts.ChunkSize)
	pending := make([]uint64, 0, opts.Window)
	sent := resume
	lastReport := time.Time{}
	report := func(force bool) {
		if opts.Progress == nil {
			return
		}
		now := time.Now()
		if !force && now.Sub(lastReport) < fileProgressInterval {
			return
		}
		lastReport = now
		opts.Progress(idx, sent, src.Size)
	}
	report(true)

	aborted := false
	abort := func() {
		if aborted {
			return
		}
		aborted = true
		_ = wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_ABORT, &pb.FileAbort{RequestId: mode.RequestId}))
		_, _ = readFileReply(conn, pb.MessageType_FILE_ABORT_ACK)
	}
	for sent < src.Size {
		if err := ctx.Err(); err != nil {
			abort()
			res.Cancelled = true
			res.Error = "cancelled"
			return res, nil
		}
		want := src.Size - sent
		if want > int64(len(buf)) {
			want = int64(len(buf))
		}
		n, rerr := io.ReadFull(src.Reader, buf[:int(want)])
		if n > 0 {
			if hashLocally {
				hasher.Write(buf[:n])
			}
			block := &pb.FileWrite{
				RequestId: mode.RequestId,
				Offset:    uint64(sent),
				Data:      append([]byte(nil), buf[:n]...),
			}
			if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_WRITE, block)); err != nil {
				return res, fmt.Errorf("发送文件数据：%w", err)
			}
			sent += int64(n)
			res.TransferredBytes += int64(n)
			pending = append(pending, uint64(sent))
			report(false)
		}
		if len(pending) >= opts.Window {
			if err := awaitAck(conn, &pending, &res); err != nil {
				var opErr *FileOpError
				if errors.As(err, &opErr) {
					abort() // an application rejection leaves the agent's transfer open; release it
				}
				return res, err
			}
		}
		if rerr != nil {
			if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
				break
			}
			abort()
			return fail(pb.ErrorCode_ERR_FILE_IO, "读取源文件失败："+rerr.Error())
		}
	}
	for len(pending) > 0 {
		if err := awaitAck(conn, &pending, &res); err != nil {
			var opErr *FileOpError
			if errors.As(err, &opErr) {
				abort()
			}
			return res, err
		}
	}
	if sent != src.Size {
		abort()
		return fail(pb.ErrorCode_ERR_FILE_OFFSET,
			fmt.Sprintf("源文件实际读取 %d 字节，少于声明的 %d", sent, src.Size))
	}

	sum := src.PromisedSHA
	if hashLocally {
		sum = hasher.Sum(nil)
	}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_FILE_PUT_END, &pb.FilePutEnd{
		RequestId: mode.RequestId,
		Sha256:    sum,
	})); err != nil {
		return res, fmt.Errorf("发送文件完成：%w", err)
	}
	env, err = readFileReply(conn, pb.MessageType_FILE_PUT_END_ACK)
	if err != nil {
		return res, err
	}
	var endAck pb.FilePutEndAck
	if err := unmarshalPayload(env, &endAck); err != nil {
		return res, fmt.Errorf("解析文件完成回复：%w", err)
	}
	if !endAck.Success {
		abort()
		return fail(endAck.ErrorCode, endAck.Error)
	}
	res.StoredName = endAck.StoredName
	res.Size = int64(endAck.Size)
	res.ResumeOffset = res.Size
	report(true)
	return res, nil
}

// awaitAck consumes one FILE_WRITE_ACK and verifies it matches the oldest outstanding block.
func awaitAck(conn *transport.SecureConn, pending *[]uint64, res *FileResult) error {
	env, err := readFileReply(conn, pb.MessageType_FILE_WRITE_ACK)
	if err != nil {
		return err
	}
	var ack pb.FileWriteAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return fmt.Errorf("解析数据块确认：%w", err)
	}
	expected := (*pending)[0]
	*pending = (*pending)[1:]
	if !ack.Success {
		res.ResumeOffset = int64(ack.NextOffset)
		return &FileOpError{Code: ack.ErrorCode, Msg: ack.Error, NextOffset: int64(ack.NextOffset)}
	}
	if ack.NextOffset != expected {
		return fmt.Errorf("数据块确认偏移不匹配：agent=%d 期望=%d", ack.NextOffset, expected)
	}
	res.ResumeOffset = int64(ack.NextOffset)
	return nil
}

// readFileReply reads one envelope with a bounded deadline and verifies the message type.
func readFileReply(conn *transport.SecureConn, want pb.MessageType) (*pb.Envelope, error) {
	clear := conn.SetReadDeadline(fileAckTimeout)
	var env pb.Envelope
	err := wire.ReadMessage(conn, &env)
	clear()
	if err != nil {
		return nil, fmt.Errorf("读取文件会话回复：%w", err)
	}
	if env.Type != want {
		return nil, fmt.Errorf("文件会话回复类型异常：%s（期望 %s）", env.Type, want)
	}
	return &env, nil
}

// canSeek reports whether the source is seekable. Pipes (SAF cloud providers) return ESPIPE; the caller then
// uses restart=true.
func canSeek(s io.Seeker) bool {
	_, err := s.Seek(0, io.SeekCurrent)
	return err == nil
}

// newTransferID returns a random request id used only for logging/reconciliation (not as a resume key).
func newTransferID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// ===== session registry (CloseAllFileSessions) =====

var (
	fileSessionMu sync.Mutex
	fileSessions  = map[*transport.SecureConn]struct{}{}
)

// RegisterFileSession tracks an established file tunnel so CloseAllFileSessions can close it (called from
// Android's TunnelService.onDestroy). The returned function unregisters it; idempotent.
func RegisterFileSession(conn *transport.SecureConn) func() {
	if conn == nil {
		return func() {}
	}
	fileSessionMu.Lock()
	fileSessions[conn] = struct{}{}
	fileSessionMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			fileSessionMu.Lock()
			delete(fileSessions, conn)
			fileSessionMu.Unlock()
		})
	}
}

// CloseAllFileSessions closes every tracked file tunnel. Idempotent and safe to call concurrently.
func CloseAllFileSessions() {
	fileSessionMu.Lock()
	conns := make([]*transport.SecureConn, 0, len(fileSessions))
	for c := range fileSessions {
		conns = append(conns, c)
	}
	fileSessions = map[*transport.SecureConn]struct{}{}
	fileSessionMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}
