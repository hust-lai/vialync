// file_write.go the client half of the stage-3 write protocol (session_kind="file").
//
// Writes are only served inside a root that explicitly granted write access; the agent answers
// ERR_FILE_READ_ONLY for every other root, so the client needs no local policy. A write handle is opened with
// FILE_OPEN_WRITE (create/truncate/must_create/append), then data blocks are sent with strictly sequential
// FILE_WRITE_AT offsets, and FILE_CLOSE flushes whatever the agent deferred. An open may carry the (size, mtime)
// version the caller last saw, so a file edited or deleted meanwhile is reported as ERR_FILE_CONFLICT instead of
// being overwritten. Deletions land in the agent-side recycle bin, which ListTrash/RestoreTrash expose.
// Application refusals come back as *FileOpError (mapped from the agent's structured code); transport/protocol
// failures are plain errors.
package clientcore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// writeCapability mirrors the agent's file.rw: at least one root granted explicit write access.
const writeCapability = "file.rw"

// UploadRequest describes one file to write into an authorized (writable) root.
//
// Name and size always come from the caller; there is no server-side resume for root writes (the resume
// machinery belongs to the inbox), so a retry sends the file again. Append continues at the current end.
type UploadRequest struct {
	RootID string
	Path   string // relative to the root; must not be empty
	Size   int64  // number of bytes Reader will yield
	// MTimeUnix is informational only: the agent timestamps with the write itself.
	MTimeUnix int64
	Reader    io.Reader

	Create     bool // create when missing
	Truncate   bool // clear existing content (implies create)
	MustCreate bool // refuse when the file already exists
	Append     bool // start at the current end (implies create)
	// DeferSync trades durability for throughput: blocks are not fsynced individually, FILE_CLOSE flushes once.
	// Leave false for the default "each ACK means durably stored".
	DeferSync bool
	// ExpectVersion turns the open into an optimistic-concurrency write: the agent refuses it with
	// ERR_FILE_CONFLICT unless the remote file still has exactly ExpectedSize and ExpectedMTimeUnix (both
	// taken from a prior Stat/List). A file deleted in the meantime is a conflict too, and a refused open
	// leaves the existing content untouched.
	ExpectVersion     bool
	ExpectedSize      uint64
	ExpectedMTimeUnix int64
}

// UploadResult is the outcome of one Upload. Size is the file size after this upload; StartOffset is the offset
// the first block was written at (the existing size for an append), so BytesWritten == Size-StartOffset.
type UploadResult struct {
	Name         string
	Size         int64
	StartOffset  int64
	BytesWritten int64
	Cancelled    bool
}

// DeleteResult is the outcome of one Delete. Trashed reports that the entry was moved to the agent-side recycle
// bin (TrashPath is its location inside the root) instead of being removed.
type DeleteResult struct {
	Path      string
	Trashed   bool
	Bytes     uint64
	TrashPath string
}

// TrashEntry is one entry in a writable root's agent-side recycle bin.
type TrashEntry struct {
	Entry       string // opaque id to pass back to RestoreTrash
	Path        string // relative path it was deleted from; empty when the agent kept no record
	Size        uint64
	DeletedUnix int64
	IsDir       bool
	Restorable  bool // false for entries recorded before the agent stored their origin
}

// RestoreResult is the outcome of one RestoreTrash.
type RestoreResult struct {
	Entry string
	Path  string // relative path the entry was put back at
}

// WriteOptions tunes one upload.
type WriteOptions struct {
	// ChunkSize is the preferred block size; the agent may impose a smaller ceiling (default 60KB).
	ChunkSize int
	// Window is the number of blocks allowed in flight (default 4). Offsets stay strictly sequential.
	Window int
	// Progress is called on a Go thread, throttled to ~200ms (or on completion), with absolute file offsets:
	// bytesDone counts the append prefix too, total is StartOffset+Size.
	Progress func(bytesDone, total int64)
}

// OpenFileSession performs the HELLO handshake announcing both file.ro and file.rw, so one session can browse a
// writable root and then create/rename/delete inside it. OpenReadSession stays available for read-only callers.
func OpenFileSession(conn *transport.SecureConn, preferredChunk int) (*ReadSession, error) {
	return openFileSession(conn, preferredChunk, []string{readCapability, writeCapability})
}

// Upload writes one source into req.RootID at req.Path. A cancelled context closes the handle (flushing deferred
// blocks) and returns the partial result together with ctx.Err().
func (s *ReadSession) Upload(ctx context.Context, req UploadRequest, opts WriteOptions) (UploadResult, error) {
	res := UploadResult{}
	if req.Reader == nil {
		return res, errors.New("clientcore: upload needs a source reader")
	}
	if req.Size < 0 {
		return res, errProtocol("negative file size")
	}
	if req.RootID == "" || req.Path == "" {
		return res, errProtocol("upload needs a root id and a relative path")
	}
	chunk := opts.ChunkSize
	if chunk <= 0 || chunk > s.maxChunk {
		chunk = s.maxChunk
	}
	window := opts.Window
	if window <= 0 {
		window = fileDefaultWindow
	}

	openReq := &pb.FileOpenWrite{
		RootId:            req.RootID,
		Path:              req.Path,
		RequestId:         newTransferID(),
		Create:            req.Create,
		Truncate:          req.Truncate,
		MustCreate:        req.MustCreate,
		Append:            req.Append,
		DeferSync:         req.DeferSync,
		ExpectVersion:     req.ExpectVersion,
		ExpectedSize:      req.ExpectedSize,
		ExpectedMtimeUnix: req.ExpectedMTimeUnix,
	}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_OPEN_WRITE, openReq)); err != nil {
		return res, fmt.Errorf("发送写入打开请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_OPEN_WRITE_ACK)
	if err != nil {
		return res, err
	}
	var openAck pb.FileOpenWriteAck
	if err := unmarshalPayload(env, &openAck); err != nil {
		return res, fmt.Errorf("解析写入打开回复：%w", err)
	}
	if !openAck.Success {
		return res, &FileOpError{Code: openAck.ErrorCode, Msg: openAck.Error}
	}
	if openAck.Handle == "" {
		return res, errors.New("agent 返回了空的写句柄")
	}
	handle := openAck.Handle
	res.Name = openAck.Name
	if openAck.MaxChunkSize > 0 && int(openAck.MaxChunkSize) < chunk {
		chunk = int(openAck.MaxChunkSize)
	}
	// An append starts at the existing end; every other mode starts at 0 (truncate already emptied the file).
	if openAck.Append {
		res.StartOffset = int64(openAck.Size)
	}
	res.Size = res.StartOffset

	// failAfterOpen releases the write handle (which also flushes any deferred blocks) before returning.
	failAfterOpen := func(err error) (UploadResult, error) {
		s.closeHandle(handle)
		return res, err
	}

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
		opts.Progress(res.Size, res.StartOffset+req.Size)
	}
	report(true)

	buf := make([]byte, chunk)
	pending := make([]uint64, 0, window)
	sent := res.StartOffset
	for sent-res.StartOffset < req.Size {
		if cerr := ctx.Err(); cerr != nil {
			// Blocks already on the wire are sequentially valid, so drain their ACKs first: FILE_CLOSE must be
			// the next request, otherwise the reply stream would interleave and desynchronize.
			s.drainWriteAcks(&pending, &res)
			s.closeHandle(handle)
			res.Cancelled = true
			return res, cerr
		}
		want := req.Size - (sent - res.StartOffset)
		if want > int64(len(buf)) {
			want = int64(len(buf))
		}
		n, rerr := io.ReadFull(req.Reader, buf[:int(want)])
		if n > 0 {
			block := &pb.FileWriteAt{
				Handle: handle,
				Offset: uint64(sent),
				Data:   append([]byte(nil), buf[:n]...),
			}
			if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_WRITE_AT, block)); err != nil {
				return res, fmt.Errorf("发送文件数据：%w", err)
			}
			sent += int64(n)
			res.BytesWritten += int64(n)
			pending = append(pending, uint64(sent))
			report(false)
		}
		if len(pending) >= window {
			if err := s.awaitWriteAck(&pending, &res); err != nil {
				return failAfterOpen(err)
			}
		}
		if rerr != nil {
			if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
				break
			}
			return failAfterOpen(fmt.Errorf("读取源文件失败：%w", rerr))
		}
	}
	for len(pending) > 0 {
		if err := s.awaitWriteAck(&pending, &res); err != nil {
			return failAfterOpen(err)
		}
	}
	if res.BytesWritten != req.Size {
		return failAfterOpen(&FileOpError{
			Code: pb.ErrorCode_ERR_FILE_OFFSET,
			Msg:  fmt.Sprintf("源文件实际提供 %d 字节，少于声明的 %d", res.BytesWritten, req.Size),
		})
	}

	// CLOSE is the durability point: the agent fsyncs whatever defer_sync left pending before it acknowledges.
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_CLOSE, &pb.FileClose{Handle: handle})); err != nil {
		return res, fmt.Errorf("发送写入关闭请求：%w", err)
	}
	env, err = readFileReply(s.conn, pb.MessageType_FILE_CLOSE_ACK)
	if err != nil {
		return res, err
	}
	var closeAck pb.FileCloseAck
	if err := unmarshalPayload(env, &closeAck); err != nil {
		return res, fmt.Errorf("解析写入关闭回复：%w", err)
	}
	if !closeAck.Success {
		return res, &FileOpError{Code: closeAck.ErrorCode, Msg: closeAck.Error}
	}
	report(true)
	return res, nil
}

// Mkdir creates one directory inside a writable root. parents creates missing ancestors; mustCreate makes an
// existing directory an ERR_FILE_EXISTS instead of a no-op success.
func (s *ReadSession) Mkdir(ctx context.Context, rootID, path string, parents, mustCreate bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	msg := &pb.FileMkdir{RootId: rootID, Path: path, RequestId: newTransferID(), Parents: parents, MustCreate: mustCreate}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_MKDIR, msg)); err != nil {
		return fmt.Errorf("发送创建目录请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_MKDIR_ACK)
	if err != nil {
		return err
	}
	var ack pb.FileMkdirAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return fmt.Errorf("解析创建目录回复：%w", err)
	}
	if !ack.Success {
		return &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	return nil
}

// Rename renames or moves one entry inside a writable root. overwrite allows replacing an existing regular file
// (or an empty directory); without it an existing target is answered with ERR_FILE_EXISTS.
func (s *ReadSession) Rename(ctx context.Context, rootID, from, to string, overwrite bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	msg := &pb.FileRename{RootId: rootID, From: from, To: to, RequestId: newTransferID(), Overwrite: overwrite}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_RENAME, msg)); err != nil {
		return fmt.Errorf("发送重命名请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_RENAME_ACK)
	if err != nil {
		return err
	}
	var ack pb.FileRenameAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return fmt.Errorf("解析重命名回复：%w", err)
	}
	if !ack.Success {
		return &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	return nil
}

// Delete removes one entry inside a writable root. By default it is moved to the agent-side recycle bin
// (DeleteResult.Trashed); permanent skips the bin and drops the entry immediately.
func (s *ReadSession) Delete(ctx context.Context, rootID, path string, recursive, permanent bool) (DeleteResult, error) {
	res := DeleteResult{Path: path}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	msg := &pb.FileDelete{RootId: rootID, Path: path, RequestId: newTransferID(), Recursive: recursive, Permanent: permanent}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_DELETE, msg)); err != nil {
		return res, fmt.Errorf("发送删除请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_DELETE_ACK)
	if err != nil {
		return res, err
	}
	var ack pb.FileDeleteAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return res, fmt.Errorf("解析删除回复：%w", err)
	}
	if !ack.Success {
		return res, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	res.Path = ack.Path
	res.Trashed = ack.Trashed
	res.Bytes = ack.Bytes
	res.TrashPath = ack.TrashPath
	return res, nil
}

// ListTrash lists the recycle-bin entries of one writable root, newest deletion first. Entries deleted before the
// agent started recording their origin are still listed but carry Restorable=false.
func (s *ReadSession) ListTrash(ctx context.Context, rootID string) ([]TrashEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	msg := &pb.FileTrashList{RootId: rootID, RequestId: newTransferID()}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_TRASH_LIST, msg)); err != nil {
		return nil, fmt.Errorf("发送回收站列表请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_TRASH_LIST_ACK)
	if err != nil {
		return nil, err
	}
	var ack pb.FileTrashListAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return nil, fmt.Errorf("解析回收站列表回复：%w", err)
	}
	if !ack.Success {
		return nil, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	entries := make([]TrashEntry, 0, len(ack.Entries))
	for _, e := range ack.Entries {
		entries = append(entries, TrashEntry{
			Entry:       e.Entry,
			Path:        e.Path,
			Size:        e.Size,
			DeletedUnix: e.DeletedUnix,
			IsDir:       e.IsDir,
			Restorable:  e.Restorable,
		})
	}
	return entries, nil
}

// RestoreTrash puts one recycle-bin entry back at the path it was deleted from. overwrite allows replacing an
// existing regular file or empty directory; without it an occupied target is answered with ERR_FILE_EXISTS.
func (s *ReadSession) RestoreTrash(ctx context.Context, rootID, entry string, overwrite bool) (RestoreResult, error) {
	res := RestoreResult{Entry: entry}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if entry == "" {
		return res, errProtocol("restore needs a trash entry")
	}
	msg := &pb.FileTrashRestore{RootId: rootID, Entry: entry, RequestId: newTransferID(), Overwrite: overwrite}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_TRASH_RESTORE, msg)); err != nil {
		return res, fmt.Errorf("发送回收站恢复请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_TRASH_RESTORE_ACK)
	if err != nil {
		return res, err
	}
	var ack pb.FileTrashRestoreAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return res, fmt.Errorf("解析回收站恢复回复：%w", err)
	}
	if !ack.Success {
		return res, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	res.Path = ack.Path
	return res, nil
}

// drainWriteAcks consumes the ACKs of blocks already sent, keeping the stream in request order for the close.
func (s *ReadSession) drainWriteAcks(pending *[]uint64, res *UploadResult) {
	for len(*pending) > 0 {
		if err := s.awaitWriteAck(pending, res); err != nil {
			return // an error ACK is the last thing this upload needed to know
		}
	}
}

// awaitWriteAck consumes one FILE_WRITE_AT_ACK and verifies it matches the oldest outstanding block.
func (s *ReadSession) awaitWriteAck(pending *[]uint64, res *UploadResult) error {
	env, err := readFileReply(s.conn, pb.MessageType_FILE_WRITE_AT_ACK)
	if err != nil {
		return err
	}
	var ack pb.FileWriteAtAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return fmt.Errorf("解析写入确认：%w", err)
	}
	expected := (*pending)[0]
	*pending = (*pending)[1:]
	if !ack.Success {
		res.Size = int64(ack.NextOffset)
		return &FileOpError{Code: ack.ErrorCode, Msg: ack.Error, NextOffset: int64(ack.NextOffset)}
	}
	if ack.NextOffset != expected {
		return fmt.Errorf("写入确认偏移不匹配：agent=%d 期望=%d", ack.NextOffset, expected)
	}
	res.Size = int64(ack.NextOffset)
	return nil
}

// errProtocol is a client-side argument error reported with the agent's protocol error code, so callers get the
// same *FileOpError shape for local validation mistakes and agent refusals.
func errProtocol(msg string) *FileOpError {
	return &FileOpError{Code: pb.ErrorCode_ERR_FILE_PROTOCOL, Msg: msg}
}
