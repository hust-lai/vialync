// file_download.go the client half of the stage-2 read-only file protocol (session_kind="file").
//
// The agent addresses everything as (root_id, relative path) and answers every request with one ACK, so a
// download is a simple client-paced loop: OPEN → FILE_READ(offset) → … → FILE_CLOSE. There is no server-side
// send-ahead queue to drain, and resume after a dropped connection is just "ask again from my last verified
// byte". Shared by any Go caller (a CLI downloader today, the Android AAR later).
package clientcore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// readCapability is the client capability announced for a read-only session (mirrors the agent's file.ro).
const readCapability = "file.ro"

// BrowseRoot is one authorized browse root served by the agent.
type BrowseRoot struct {
	RootID      string
	DisplayName string
	ReadOnly    bool
}

// BrowseEntry is one directory entry or path metadata.
type BrowseEntry struct {
	Name      string
	Path      string
	IsDir     bool
	Size      int64
	MTimeUnix int64
	// Writable is the agent's answer for the entry's location (only meaningful for directories; a file reports
	// its containing directory). False on an old agent that does not fill the field.
	Writable bool
}

// ListRequest asks for one page of a directory.
type ListRequest struct {
	RootID string
	Path   string // relative to the root; "" is the root itself
	Offset uint32
	Limit  uint32 // 0 lets the agent choose (200, capped at 1000)
	Sort   string // name/name_desc/size/size_desc/mtime/mtime_desc; "" = name
}

// ListPage is one page returned by List.
type ListPage struct {
	Entries    []BrowseEntry
	HasMore    bool
	NextOffset uint32
	// Writable is whether the listed directory itself is writable (uploads/mkdir/rename/delete allowed there).
	Writable bool
	// Hidden counts the entries omitted by the agent's exclusion list, so a UI can say "N items hidden".
	Hidden uint32
}

// DownloadRequest describes one file to fetch.
//
// Dest receives the bytes starting at StartOffset, so a resumed download passes the same value as the
// already-verified local byte count: the agent reopens the file, reads from there, and never re-sends the
// prefix. Dest must be positioned at StartOffset by the caller (e.g. seeked or appended to a .part file).
type DownloadRequest struct {
	RootID      string
	Path        string
	Dest        io.Writer
	StartOffset int64
	// ExpectedSize, when > 0, is checked against the size the agent pinned for this handle. A mismatch means
	// the remote file changed between the caller's resume bookkeeping and OPEN; the download is refused
	// rather than appending a tail from a different file version.
	ExpectedSize int64
	// WantSHA256 asks the agent for the whole-file SHA-256 at OPEN time (an extra full read on the agent, so
	// opt in only when the caller verifies the finished file). Old agents leave DownloadResult.SourceSHA256 empty.
	WantSHA256 bool
}

// DownloadResult is the outcome of one Download.
//
// Offsets are absolute file offsets: StartOffset is where this attempt began, ResumeOffset is the last
// verified offset (== the agent's pinned size on success) and is safe to persist for a retry.
type DownloadResult struct {
	Name             string
	Size             int64
	MTimeUnix        int64 // source mtime pinned by the agent at OPEN (Unix seconds)
	StartOffset      int64
	ResumeOffset     int64
	TransferredBytes int64
	SourceSHA256     string // hex, whole file; empty unless DownloadRequest.WantSHA256 and the agent supports it
	Cancelled        bool
}

// DownloadOptions tunes one download.
type DownloadOptions struct {
	// ChunkSize is the preferred block size; the agent may impose a smaller ceiling (default 60KB).
	ChunkSize int
	// Progress is called on a Go thread, throttled to ~200ms (or on completion), with absolute file offsets
	// (bytesDone includes the resumed prefix).
	Progress func(bytesDone, total int64)
}

// ReadSession is one established read-only file session over a file tunnel. Operations are request/response,
// so a ReadSession is NOT safe for concurrent use; callers that need parallel downloads (the download manager
// caps itself at two) open one session per tunnel.
type ReadSession struct {
	conn     *transport.SecureConn
	maxChunk int
	limits   FileLimits
}

// OpenReadSession performs the file HELLO handshake on an established tunnel and negotiates the chunk ceiling.
// The caller owns conn and is responsible for closing it (RegisterFileSession tracks it for teardown).
func OpenReadSession(conn *transport.SecureConn, preferredChunk int) (*ReadSession, error) {
	return openFileSession(conn, preferredChunk, []string{readCapability})
}

// openFileSession performs the HELLO handshake with an explicit client capability list. Browse/download and the
// stage-3 write path share it, so version checking and chunk-ceiling negotiation live in one place.
func openFileSession(conn *transport.SecureConn, preferredChunk int, caps []string) (*ReadSession, error) {
	if conn == nil {
		return nil, errors.New("clientcore: no file tunnel")
	}
	if preferredChunk <= 0 {
		preferredChunk = fileDefaultChunk
	}
	limits, err := fileHandshakeWithCaps(conn, preferredChunk, caps)
	if err != nil {
		return nil, err
	}
	if limits.MaxChunkSize > 0 && limits.MaxChunkSize < preferredChunk {
		preferredChunk = limits.MaxChunkSize
	}
	if preferredChunk < 1 {
		preferredChunk = 1
	}
	return &ReadSession{conn: conn, maxChunk: preferredChunk, limits: *limits}, nil
}

// Limits returns the negotiated handshake result (capabilities tell a UI whether file.ro is even available).
func (s *ReadSession) Limits() FileLimits { return s.limits }

// ListRoots returns the authorized browse roots. It never touches the agent's filesystem.
func (s *ReadSession) ListRoots(ctx context.Context) ([]BrowseRoot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_LIST_ROOTS, &pb.FileListRoots{})); err != nil {
		return nil, fmt.Errorf("发送根列表请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_LIST_ROOTS_ACK)
	if err != nil {
		return nil, err
	}
	var ack pb.FileListRootsAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return nil, fmt.Errorf("解析根列表回复：%w", err)
	}
	if !ack.Success {
		return nil, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	roots := make([]BrowseRoot, 0, len(ack.Roots))
	for _, r := range ack.Roots {
		roots = append(roots, BrowseRoot{RootID: r.RootId, DisplayName: r.DisplayName, ReadOnly: r.ReadOnly})
	}
	return roots, nil
}

// List returns one page of a directory, sorted by the agent (directories first).
func (s *ReadSession) List(ctx context.Context, req ListRequest) (*ListPage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	msg := &pb.FileList{RootId: req.RootID, Path: req.Path, Offset: req.Offset, Limit: req.Limit, Sort: req.Sort}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_LIST, msg)); err != nil {
		return nil, fmt.Errorf("发送目录列表请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_LIST_ACK)
	if err != nil {
		return nil, err
	}
	var ack pb.FileListAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return nil, fmt.Errorf("解析目录列表回复：%w", err)
	}
	if !ack.Success {
		return nil, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	page := &ListPage{
		Entries:    make([]BrowseEntry, 0, len(ack.Entries)),
		HasMore:    ack.HasMore,
		NextOffset: ack.NextOffset,
		Writable:   ack.Writable,
		Hidden:     ack.Hidden,
	}
	for _, e := range ack.Entries {
		page.Entries = append(page.Entries, browseEntryFromProto(e))
	}
	return page, nil
}

// Stat returns metadata for one path (file or directory).
func (s *ReadSession) Stat(ctx context.Context, rootID, path string) (*BrowseEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	msg := &pb.FileStat{RootId: rootID, Path: path}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_STAT, msg)); err != nil {
		return nil, fmt.Errorf("发送路径详情请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_STAT_ACK)
	if err != nil {
		return nil, err
	}
	var ack pb.FileStatAck
	if err := unmarshalPayload(env, &ack); err != nil {
		return nil, fmt.Errorf("解析路径详情回复：%w", err)
	}
	if !ack.Success {
		return nil, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error}
	}
	if ack.Entry == nil {
		return nil, errors.New("文件会话回复缺少条目详情")
	}
	entry := browseEntryFromProto(ack.Entry)
	return &entry, nil
}

// Download fetches one file into req.Dest, resuming at req.StartOffset. An application-level refusal is
// returned as *FileOpError; transport/protocol failures are returned as plain errors, and a cancellation
// returns the partial DownloadResult together with ctx.Err().
func (s *ReadSession) Download(ctx context.Context, req DownloadRequest, opts DownloadOptions) (DownloadResult, error) {
	res := DownloadResult{StartOffset: req.StartOffset, ResumeOffset: req.StartOffset}
	if req.Dest == nil {
		return res, errors.New("clientcore: download needs a destination writer")
	}
	if req.StartOffset < 0 {
		return res, fmt.Errorf("起始偏移不能为负：%d", req.StartOffset)
	}
	chunk := opts.ChunkSize
	if chunk <= 0 || chunk > s.maxChunk {
		chunk = s.maxChunk
	}

	openReq := &pb.FileOpen{RootId: req.RootID, Path: req.Path, RequestId: newTransferID(), WantSha256: req.WantSHA256}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_OPEN, openReq)); err != nil {
		return res, fmt.Errorf("发送打开请求：%w", err)
	}
	env, err := readFileReply(s.conn, pb.MessageType_FILE_OPEN_ACK)
	if err != nil {
		return res, err
	}
	var openAck pb.FileOpenAck
	if err := unmarshalPayload(env, &openAck); err != nil {
		return res, fmt.Errorf("解析打开回复：%w", err)
	}
	if !openAck.Success {
		return res, &FileOpError{Code: openAck.ErrorCode, Msg: openAck.Error}
	}
	if openAck.Handle == "" {
		return res, errors.New("agent 返回了空的读句柄")
	}
	handle := openAck.Handle
	res.Name = openAck.Name
	res.Size = int64(openAck.Size)
	res.MTimeUnix = openAck.MtimeUnix
	res.SourceSHA256 = openAck.Sha256
	// A changed source is reported with ERR_FILE_CHANGED (not a plain error) so the caller can tell "restart
	// from zero" apart from a transport failure that should be retried at the same offset.
	if req.ExpectedSize > 0 && res.Size != req.ExpectedSize {
		s.closeHandle(handle)
		return res, &FileOpError{
			Code: pb.ErrorCode_ERR_FILE_CHANGED,
			Msg:  fmt.Sprintf("远端文件大小已变化：agent=%d 期望=%d", res.Size, req.ExpectedSize),
		}
	}
	if req.StartOffset > res.Size {
		s.closeHandle(handle)
		return res, &FileOpError{
			Code: pb.ErrorCode_ERR_FILE_CHANGED,
			Msg:  fmt.Sprintf("续传偏移 %d 超过文件大小 %d", req.StartOffset, res.Size),
		}
	}
	if openAck.MaxChunkSize > 0 && int(openAck.MaxChunkSize) < chunk {
		chunk = int(openAck.MaxChunkSize)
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
		opts.Progress(res.ResumeOffset, res.Size)
	}
	report(true)

	for res.ResumeOffset < res.Size {
		if cerr := ctx.Err(); cerr != nil {
			s.closeHandle(handle)
			res.Cancelled = true
			return res, cerr
		}
		want := res.Size - res.ResumeOffset
		if want > int64(chunk) {
			want = int64(chunk)
		}
		read := &pb.FileRead{Handle: handle, Offset: uint64(res.ResumeOffset), Length: uint32(want)}
		if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_READ, read)); err != nil {
			return res, fmt.Errorf("发送读取请求：%w", err)
		}
		env, err := readFileReply(s.conn, pb.MessageType_FILE_READ_ACK)
		if err != nil {
			return res, err
		}
		var ack pb.FileReadAck
		if err := unmarshalPayload(env, &ack); err != nil {
			return res, fmt.Errorf("解析读取回复：%w", err)
		}
		if !ack.Success {
			s.closeHandle(handle)
			if ack.NextOffset > uint64(res.ResumeOffset) {
				res.ResumeOffset = int64(ack.NextOffset)
			}
			return res, &FileOpError{Code: ack.ErrorCode, Msg: ack.Error, NextOffset: res.ResumeOffset}
		}
		next := int64(ack.NextOffset)
		// The ACK must describe exactly the block we asked for; anything else means the stream is out of
		// sync (a bug or an interleaved reply), and guessing would corrupt the local file.
		if next != res.ResumeOffset+int64(len(ack.Data)) {
			s.closeHandle(handle)
			return res, fmt.Errorf("读取确认偏移不匹配：agent=%d 期望=%d", next, res.ResumeOffset+int64(len(ack.Data)))
		}
		if len(ack.Data) > 0 {
			if _, werr := req.Dest.Write(ack.Data); werr != nil {
				s.closeHandle(handle)
				return res, fmt.Errorf("写入本地文件失败：%w", werr)
			}
			res.ResumeOffset = next
			res.TransferredBytes += int64(len(ack.Data))
			report(false)
		} else {
			res.ResumeOffset = next
		}
		if ack.Eof {
			break
		}
		if len(ack.Data) == 0 {
			s.closeHandle(handle)
			return res, errors.New("agent 在文件末尾前返回了空数据块")
		}
	}
	s.closeHandle(handle)
	if res.ResumeOffset != res.Size {
		return res, fmt.Errorf("下载不完整：%d/%d 字节", res.ResumeOffset, res.Size)
	}
	report(true)
	return res, nil
}

// closeHandle releases one read handle. Best-effort: a dropped tunnel already releases it agent-side, so a
// close failure must not mask the original error the caller is about to return.
func (s *ReadSession) closeHandle(handle string) {
	if handle == "" {
		return
	}
	if err := wire.WriteMessage(s.conn, wire.NewEnvelope(pb.MessageType_FILE_CLOSE, &pb.FileClose{Handle: handle})); err != nil {
		return
	}
	// The success flag is irrelevant: the handle is released either way.
	_, _ = readFileReply(s.conn, pb.MessageType_FILE_CLOSE_ACK)
}

func browseEntryFromProto(e *pb.FileEntry) BrowseEntry {
	entry := BrowseEntry{Name: e.Name, Path: e.Path, IsDir: e.IsDir, MTimeUnix: e.MtimeUnix, Writable: e.Writable}
	if e.Size > math.MaxInt64 {
		entry.Size = math.MaxInt64 // unreachable for real files; keeps the uint64→int64 cast from going negative
	} else {
		entry.Size = int64(e.Size)
	}
	return entry
}
