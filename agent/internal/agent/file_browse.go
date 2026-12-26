// file_browse.go stage-2 read-only browse/download handlers.
//
// The client addresses everything as (root_id, relative path); the agent resolves it inside an os.Root and
// answers with one ACK per request. Downloads are a sequence of FILE_READ(offset,length) requests with an
// explicit next_offset in every ACK, so resume after a dropped connection is just "start at my last verified
// offset". No unbounded buffering: each block is at most the negotiated chunk size.
//
// Privilege separation: the filesystem work is delegated to a fileOps backend. On a per-user install (or
// macOS) that backend runs in-process as this same account. On a SYSTEM/root service the backend is a proxy
// to the user-context file worker (see file_worker.go), so the privileged service never reads another user's
// files directly. Auditing and read throttling stay in the session regardless of which backend is used.

package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
)

const (
	// fileListDefaultLimit is the page size when the client does not ask for one.
	fileListDefaultLimit = 200
	// fileListMaxLimit caps one page so a huge directory cannot turn into an unbounded response.
	fileListMaxLimit = 1000
	// fileMaxOpenHandles bounds concurrent downloads per session (the client keeps at most two).
	fileMaxOpenHandles = 8
)

// AGENT-P2-04 resource budgets. They are variables (not constants) only so tests can shrink them; production
// values bound the memory, stat calls and wall-clock one request may consume.
var (
	// fileListScanBatch is how many directory entries are read per syscall batch.
	fileListScanBatch = 256
	// fileListScanMax bounds the entries inspected for one LIST. A larger directory returns
	// ERR_FILE_RESOURCE_LIMIT instead of a truncated "complete" page.
	fileListScanMax = 50_000
	// fileListTimeBudget bounds the wall-clock spent scanning one directory.
	fileListTimeBudget = 3 * time.Second
	// fileListInfoMax bounds Info() calls after ReadDir. The scan cap already implies this; keeping a separate
	// counter makes the post-ReadDir contract explicit and independently testable.
	fileListInfoMax = 50_000
	// fileListStatBudget bounds the Info()/writable/sort/response-construction work performed after the
	// entries were read, and also the metadata walk for one STAT request.
	fileListStatBudget = 3 * time.Second
	// fileHashMaxBytes is the largest file whose in-agent SHA-256 will be computed. Beyond it the client must
	// hash locally: a multi-GB extra read is both a disk and a rate-limit bypass.
	fileHashMaxBytes int64 = 1 << 30
	// fileHashChunk is the read block used while hashing, so progress/time can be checked and cancellation
	// points exist between blocks.
	fileHashChunk = 1 << 20
	// fileHashTimeBudget bounds the wall-clock spent hashing one file, excluding time spent waiting for the
	// cross-process hash slots. Once a slot is acquired the rate/size budgets still apply to every chunk.
	fileHashTimeBudget = 30 * time.Second
	// fileHashMaxConcurrent bounds digest reads across ALL file sessions in one backend process. A controller
	// can otherwise open many sessions and make every one read a full file in parallel before downloading a
	// byte. The agent-side worker proxy and the worker's local backend each enforce this same default; in a
	// production privileged split those are separate processes, and in an in-process agent only the local
	// limiter is used.
	fileHashMaxConcurrent = 4
)

var (
	hashSlotMu sync.Mutex
	// fileHashSlots is ONE process-wide pool shared by all file sessions, both the local backend and worker
	// proxy paths. The worker process uses the same pool across all authenticated IPC connections. It is
	// replaced only when tests change fileHashMaxConcurrent while idle.
	fileHashSlots = make(chan struct{}, fileHashMaxConcurrent)
)

// defaultHashSlots returns the shared pool, reconciling its capacity with the test-adjustable limit. The
// production limit never changes. An old channel is never closed: an in-flight release may still receive from
// it safely after replacement.
func defaultHashSlots() chan struct{} {
	hashSlotMu.Lock()
	defer hashSlotMu.Unlock()
	limit := fileHashMaxConcurrent
	if limit < 1 {
		limit = 1
	}
	if cap(fileHashSlots) != limit {
		fileHashSlots = make(chan struct{}, limit)
	}
	return fileHashSlots
}

// acquireFileHashSlot waits for a process-wide digest slot. A nil slots selects the local backend pool.
// Waiting is cancellable and does not consume the per-file size/time budget; after acquisition the caller
// enters the normal chunk checks and throttle.
func acquireFileHashSlot(ctx context.Context, slots chan struct{}) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if slots == nil {
		slots = defaultHashSlots()
	}
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// errFileResourceLimit marks work that exceeded an AGENT-P2-04 budget; callers map it to
// ERR_FILE_RESOURCE_LIMIT instead of pretending the result is complete.
var errFileResourceLimit = errors.New("file resource budget exceeded")

// fileOpTimeout bounds one LIST/OPEN request end-to-end (including the worker round trip). It is generous
// compared with the per-operation budgets and exists so a wedged backend cannot hold a session forever.
var fileOpTimeout = 45 * time.Second

// ctxListOp / ctxOpenOp are the cancellable variants implemented by local and worker backends. Older
// backends that don't implement them keep working through the plain methods.
type ctxListOp interface {
	ListCtx(context.Context, *pb.FileList) *pb.FileListAck
}
type ctxOpenOp interface {
	OpenCtx(context.Context, *pb.FileOpen) *pb.FileOpenAck
}
type ctxStatOp interface {
	StatCtx(context.Context, *pb.FileStat) *pb.FileStatAck
}

func listWithCtx(ctx context.Context, ops fileOps, req *pb.FileList) *pb.FileListAck {
	if c, ok := ops.(ctxListOp); ok {
		return c.ListCtx(ctx, req)
	}
	return ops.List(req)
}

func openWithCtx(ctx context.Context, ops fileOps, req *pb.FileOpen) *pb.FileOpenAck {
	if c, ok := ops.(ctxOpenOp); ok {
		return c.OpenCtx(ctx, req)
	}
	return ops.Open(req)
}

func statWithCtx(ctx context.Context, ops fileOps, req *pb.FileStat) *pb.FileStatAck {
	if c, ok := ops.(ctxStatOp); ok {
		return c.StatCtx(ctx, req)
	}
	return ops.Stat(req)
}

// fileOps is the filesystem backend a file session uses. It is either executed in-process (per-user installs,
// macOS, or the agent-account fallback) or proxied to the user-context worker process (Windows/Linux privilege
// separation). Read methods are stage 2; write methods are stage 3 and only served for writable roots.
type fileOps interface {
	List(req *pb.FileList) *pb.FileListAck
	Stat(req *pb.FileStat) *pb.FileStatAck
	Open(req *pb.FileOpen) *pb.FileOpenAck
	Read(req *pb.FileRead) *pb.FileReadAck
	CloseHandle(req *pb.FileClose) *pb.FileCloseAck
	OpenWrite(req *pb.FileOpenWrite) *pb.FileOpenWriteAck
	WriteAt(req *pb.FileWriteAt) *pb.FileWriteAtAck
	Mkdir(req *pb.FileMkdir) *pb.FileMkdirAck
	Rename(req *pb.FileRename) *pb.FileRenameAck
	Delete(req *pb.FileDelete) *pb.FileDeleteAck
	ListTrash(req *pb.FileTrashList) *pb.FileTrashListAck
	RestoreTrash(req *pb.FileTrashRestore) *pb.FileTrashRestoreAck
	// Close releases every handle the backend still holds (session teardown).
	Close()
}

// fileReadHandle is one open file plus the os.Root it was opened through (owned together, so the root handle
// stays valid for the lifetime of the file handle). Write handles reuse the same record: writable/offset/
// deferSync are only set by OpenWrite.
type fileReadHandle struct {
	rootID     string
	root       *os.Root
	file       *os.File
	size       uint64
	writable   bool
	offset     uint64 // current sequential write position
	deferSync  bool   // true = fsync only on close
	pending    uint64 // bytes written since the last fsync (defer_sync only)
	appendMode bool   // opened with O_APPEND: every block lands at the real end, offsets are advisory
}

// localFileOps executes read operations in the current process. It is used directly on per-user installs and
// INSIDE the user-context worker process (the worker is just this backend over IPC).
type localFileOps struct {
	svc     *fileService
	handles map[string]*fileReadHandle
	// charge is the original best-effort digest callback, retained for lightweight tests and embedders.
	// Production sessions use throttle/chargeContext so waiting for read-rate budget is cancellable.
	charge func(int)
	// chargeContext optionally supersedes charge and can abort a rate-limit wait. Production sets both from
	// the same per-session token bucket; ordinary FILE_READ blocks are charged by the agent loop, not here,
	// so this callback applies only to the extra full-file read performed for a digest.
	chargeContext func(context.Context, int) error
	// hashSlots defaults to the process-wide local pool. Tests may inject a tiny pool to prove cancellation.
	hashSlots chan struct{}
}

// setHashThrottle installs pre-read charging for digest reads. A nil throttle is valid and keeps the
// unlimited path allocation-free.
func (o *localFileOps) setHashThrottle(t *readThrottle) {
	if t == nil {
		o.charge, o.chargeContext = nil, nil
		return
	}
	o.charge = t.take
	o.chargeContext = t.takeContext
}

// chargeHashChunk reserves one digest block before reading it.
func (o *localFileOps) chargeHashChunk(ctx context.Context, n int) error {
	if o.chargeContext != nil {
		return o.chargeContext(ctx, n)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.charge != nil {
		o.charge(n)
	}
	return ctx.Err()
}

func newLocalFileOps(svc *fileService) *localFileOps {
	// nil selects the process-wide pool at hash time; tests may inject an isolated channel.
	return &localFileOps{svc: svc, handles: make(map[string]*fileReadHandle)}
}

// List lists one directory page. Symlinks and special files are omitted from the listing entirely:
// exposing an entry the agent would refuse to open only invites a failed click.
func (o *localFileOps) List(req *pb.FileList) *pb.FileListAck {
	return o.ListCtx(context.Background(), req)
}

// ListCtx is List with cancellation: the directory scan checks ctx between batches.
func (o *localFileOps) ListCtx(ctx context.Context, req *pb.FileList) *pb.FileListAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return listAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id", nil, false, 0)
	}
	rel, err := validateRelPath(req.Path)
	if err != nil {
		code, msg := pathErrorCode(err)
		return listAck(req, code, msg, nil, false, 0)
	}
	if o.svc.pathForbidden(rootCfg, rel) {
		return listAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), nil, false, 0)
	}
	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		log.Error("file browse: open root failed", zap.String("root", req.RootId), zap.Error(err))
		return listAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err), nil, false, 0)
	}
	defer root.Close()

	info, err := statNoSymlink(root, rel)
	if err != nil {
		code, msg := pathErrorCode(err)
		return listAck(req, code, msg, nil, false, 0)
	}
	if !info.IsDir() {
		return listAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, errPathNotDir.Error(), nil, false, 0)
	}

	dirPath := rel
	if dirPath == "" {
		dirPath = "."
	}
	dir, err := root.Open(dirPath)
	if err != nil {
		code, msg := pathErrorCode(normalizePathErr(err))
		return listAck(req, code, msg, nil, false, 0)
	}
	defer dir.Close()
	// TOCTOU: if the directory was replaced by a symlink (or another directory) between the walk and the open,
	// the opened handle is not the entry that passed the symlink check. Refuse instead of listing it.
	if fst, serr := dir.Stat(); serr != nil || !os.SameFile(info, fst) {
		return listAck(req, pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, "path changed while opening", nil, false, 0)
	}

	// AGENT-P2-04: read the directory in bounded batches instead of ReadDir(-1), and refuse a directory that
	// exceeds the scan/time budget. Memory and stat calls are then O(budget), not O(directory size), and the
	// client never receives a silently truncated page labelled complete.
	dirents, derr := readDirBudgeted(ctx, dir)
	if derr != nil {
		if errors.Is(derr, errFileResourceLimit) {
			return listAck(req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT, "directory exceeds the server scan budget; narrow the path", nil, false, 0)
		}
		if errors.Is(derr, context.Canceled) || errors.Is(derr, context.DeadlineExceeded) {
			return listAck(req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT, "listing cancelled", nil, false, 0)
		}
		return listAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot read the directory", nil, false, 0)
	}
	// Writable is answered per absolute path inside the agent (absolute paths never leave this process). The
	// current directory uses its own abs so the "this dir is a separate writable root" boundary is handled.
	dirAbs := filepath.Join(rootCfg.path, filepath.FromSlash(rel))
	dirWritable := o.svc.writableAt(rootCfg, dirAbs)
	entries := make([]*pb.FileEntry, 0, len(dirents))
	var hidden uint32
	// AGENT-P2-04: stat/writable checks are part of the scan budget. Without this, a directory that passed the
	// ReadDir budget could still spend unbounded time in Info()/path checks after the deadline.
	statStart := time.Now()
	var infoCalls int
	// checkPostScan is shared by Info() iteration, sorting and response construction. It returns the
	// sentinel for both cancellation and deadline so every later stage fails closed with the same structured
	// code rather than returning a partial page as complete.
	checkPostScan := func(force bool) error {
		// Cancellation is cheap and checked for every entry; the clock read is amortized.
		if err := ctx.Err(); err != nil {
			return err
		}
		if force || infoCalls%256 == 0 {
			if time.Since(statStart) > fileListStatBudget {
				return errFileResourceLimit
			}
		}
		return nil
	}
	for i, de := range dirents {
		if i%256 == 0 {
			if err := checkPostScan(true); err != nil {
				return listResourceAck(req, err)
			}
		}
		// The recycle bin is internal bookkeeping; never offer it as a browsable entry.
		if rel == "" && de.Name() == fileTrashDir {
			continue
		}
		// An entry on the device's exclusion list is hidden for the same reason symlinks are: offering a path
		// every operation would refuse only invites a failed click. Only these counted as "hidden".
		entryRel := joinRel(rel, de.Name())
		if o.svc.pathForbidden(rootCfg, entryRel) {
			hidden++
			continue
		}
		t := de.Type()
		if t&(os.ModeSymlink|os.ModeIrregular) != 0 {
			continue
		}
		if infoCalls >= fileListInfoMax {
			return listAck(req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT,
				"directory exceeds the server Info() budget; narrow the path", nil, false, 0)
		}
		infoCalls++
		if err := checkPostScan(false); err != nil {
			return listResourceAck(req, err)
		}
		ei, ierr := de.Info()
		if ierr != nil {
			continue
		}
		if !ei.IsDir() && !ei.Mode().IsRegular() {
			continue
		}
		// A file carries its containing directory's answer; only a directory has a position of its own.
		writable := dirWritable
		if ei.IsDir() {
			writable = o.svc.writableAt(rootCfg, filepath.Join(rootCfg.path, filepath.FromSlash(entryRel)))
		}
		entry := &pb.FileEntry{
			Name:      de.Name(),
			Path:      entryRel,
			IsDir:     ei.IsDir(),
			MtimeUnix: ei.ModTime().Unix(),
			Writable:  writable,
		}
		if !ei.IsDir() && ei.Size() > 0 {
			entry.Size = uint64(ei.Size())
		}
		entries = append(entries, entry)
	}
	if err := checkPostScan(true); err != nil {
		return listResourceAck(req, err)
	}
	if err := sortFileEntriesCtx(ctx, entries, req.Sort, func() error {
		if time.Since(statStart) > fileListStatBudget {
			return errFileResourceLimit
		}
		return nil
	}); err != nil {
		return listResourceAck(req, err)
	}
	if err := checkPostScan(true); err != nil {
		return listResourceAck(req, err)
	}

	limit := int(req.Limit)
	if limit <= 0 {
		limit = fileListDefaultLimit
	}
	if limit > fileListMaxLimit {
		limit = fileListMaxLimit
	}
	// Compare as int64 so a crafted uint32 offset cannot wrap negative on 32-bit builds and panic the slice.
	offset64 := int64(req.Offset)
	if offset64 > int64(len(entries)) {
		offset64 = int64(len(entries))
	}
	offset := int(offset64)
	end := offset + limit
	if end > len(entries) {
		end = len(entries)
	}
	page := entries[offset:end]
	hasMore := end < len(entries)
	var next uint32
	if hasMore {
		next = uint32(end)
	}
	// Protobuf construction happens after this point. Check per response entry so a cancelled request or an
	// exhausted budget cannot return a success ACK built from an incomplete scan/sort.
	for i := range page {
		if i%64 == 0 {
			if err := checkPostScan(true); err != nil {
				return listResourceAck(req, err)
			}
		}
	}
	if err := checkPostScan(true); err != nil {
		return listResourceAck(req, err)
	}
	ack := listAck(req, pb.ErrorCode_ERR_NONE, "", page, hasMore, next)
	ack.Writable = dirWritable
	ack.Hidden = hidden
	if err := ctx.Err(); err != nil {
		return listResourceAck(req, err)
	}
	return ack
}

// listResourceAck maps cancellation and post-scan budget failures to the same non-success resource code.
func listResourceAck(req *pb.FileList, err error) *pb.FileListAck {
	msg := "directory exceeds the server metadata budget; narrow the path"
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		msg = "listing cancelled"
	}
	return listAck(req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT, msg, nil, false, 0)
}

// Stat returns metadata for one path.
func (o *localFileOps) Stat(req *pb.FileStat) *pb.FileStatAck {
	return o.StatCtx(context.Background(), req)
}

// StatCtx is Stat with cancellation and the same metadata wall-clock budget as a directory listing. Path
// components are bounded by validateRelPath, but each Lstat can block on a slow filesystem; checking between
// components lets session teardown and the request deadline stop a deep walk.
func (o *localFileOps) StatCtx(ctx context.Context, req *pb.FileStat) *pb.FileStatAck {
	started := time.Now()
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Since(started) > fileListStatBudget {
			return errFileResourceLimit
		}
		return nil
	}
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return statAck(pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id", nil)
	}
	rel, err := validateRelPath(req.Path)
	if err != nil {
		code, msg := pathErrorCode(err)
		return statAck(code, msg, nil)
	}
	if o.svc.pathForbidden(rootCfg, rel) {
		return statAck(pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), nil)
	}
	if err := check(); err != nil {
		return statResourceAck(err)
	}
	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		return statAck(pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err), nil)
	}
	defer root.Close()

	info, err := statNoSymlinkCtx(ctx, root, rel, check)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errFileResourceLimit) {
			return statResourceAck(err)
		}
		code, msg := pathErrorCode(err)
		return statAck(code, msg, nil)
	}
	if err := check(); err != nil {
		return statResourceAck(err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return statAck(pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, errPathNotRegular.Error(), nil)
	}
	return statAck(pb.ErrorCode_ERR_NONE, "", entryFromInfo(rel, info, rootCfg.displayName))
}

func statResourceAck(err error) *pb.FileStatAck {
	msg := "metadata request exceeded the server stat budget"
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		msg = "stat cancelled"
	}
	return statAck(pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT, msg, nil)
}

// Open opens one read-only file handle and pins its size for the whole download.
func (o *localFileOps) Open(req *pb.FileOpen) *pb.FileOpenAck {
	return o.OpenCtx(context.Background(), req)
}

// OpenCtx is Open with cancellation: the optional digest checks ctx between chunks.
func (o *localFileOps) OpenCtx(ctx context.Context, req *pb.FileOpen) *pb.FileOpenAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return openAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id", "", 0, 0, "")
	}
	rel, err := validateRelPath(req.Path)
	if err != nil {
		code, msg := pathErrorCode(err)
		return openAck(req, code, msg, "", 0, 0, "")
	}
	if rel == "" {
		return openAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, errPathNotRegular.Error(), "", 0, 0, "")
	}
	if o.svc.pathForbidden(rootCfg, rel) {
		return openAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), "", 0, 0, "")
	}
	if len(o.handles) >= fileMaxOpenHandles {
		return openAck(req, pb.ErrorCode_ERR_FILE_BUSY, "too many open files in this session", "", 0, 0, "")
	}

	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		return openAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err), "", 0, 0, "")
	}
	info, err := statNoSymlink(root, rel)
	if err != nil {
		root.Close()
		code, msg := pathErrorCode(err)
		return openAck(req, code, msg, "", 0, 0, "")
	}
	// AGENT-P2-03: re-check the OS-resolved path (case-insensitive volumes make ".VIALYNC" name the denied
	// ".vialync"). The file exists, so this cannot be skipped.
	if err := o.svc.recheckRealPath(rootCfg, rel); err != nil {
		root.Close()
		return openAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), "", 0, 0, "")
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		root.Close()
		return openAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, errPathNotRegular.Error(), "", 0, 0, "")
	}
	f, err := root.Open(rel)
	if err != nil {
		root.Close()
		code, msg := pathErrorCode(normalizePathErr(err))
		return openAck(req, code, msg, "", 0, 0, "")
	}
	fst, err := f.Stat()
	// SameFile closes the TOCTOU window: a regular file swapped for a symlink (or a different file) after the
	// component walk is detected here and refused.
	if err != nil || !os.SameFile(info, fst) || fst.Mode()&os.ModeSymlink != 0 || !fst.Mode().IsRegular() {
		f.Close()
		root.Close()
		return openAck(req, pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, "path changed while opening", "", 0, 0, "")
	}
	var size uint64
	if fst.Size() > 0 {
		size = uint64(fst.Size())
	}
	// The digest is opt-in: hashing a multi-GB file costs a full extra read, so only do it when the download
	// manager asks for completion verification. It is always the digest of the whole file, never of the tail,
	// so a resumed download can still verify its .part.
	var sha string
	if req.WantSha256 {
		release, slotErr := acquireFileHashSlot(ctx, o.hashSlots)
		if slotErr != nil {
			f.Close()
			root.Close()
			if errors.Is(slotErr, context.Canceled) || errors.Is(slotErr, context.DeadlineExceeded) {
				return openAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, "hash cancelled", "", 0, 0, "")
			}
			return openAck(req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT, "server hash concurrency limit reached", "", 0, 0, "")
		}
		sum, err := fileSHA256HexContext(ctx, f, fst.Size(), o.chargeHashChunk)
		release()
		if err != nil {
			f.Close()
			root.Close()
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return openAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, "hash cancelled", "", 0, 0, "")
			}
			if errors.Is(err, errFileResourceLimit) {
				return openAck(req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT,
					"file is too large or too slow to hash on the server; hash it locally instead", "", 0, 0, "")
			}
			return openAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot hash file", "", 0, 0, "")
		}
		late, err := f.Stat()
		if err != nil || late.Size() != fst.Size() || !late.ModTime().Equal(fst.ModTime()) {
			f.Close()
			root.Close()
			return openAck(req, pb.ErrorCode_ERR_FILE_CHANGED, "file changed while hashing", "", 0, 0, "")
		}
		sha = sum
	}
	hid := newReadHandleID()
	o.handles[hid] = &fileReadHandle{rootID: rootCfg.id, root: root, file: f, size: size}
	ack := openAck(req, pb.ErrorCode_ERR_NONE, "", hid, size, fst.ModTime().Unix(), path.Base(rel))
	ack.Sha256 = sha
	return ack
}

// readDirBudgeted reads a directory in fixed batches, enforcing the entry-count, wall-clock and cancellation
// budgets. It returns errFileResourceLimit when the directory is too large/slow to inspect completely, or the
// context error when the caller cancelled.
func readDirBudgeted(ctx context.Context, dir *os.File) ([]os.DirEntry, error) {
	start := time.Now()
	all := make([]os.DirEntry, 0, fileListScanBatch)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := dir.ReadDir(fileListScanBatch)
		if len(all)+len(batch) > fileListScanMax {
			return nil, fmt.Errorf("%w: %d entries exceeds %d", errFileResourceLimit, len(all)+len(batch), fileListScanMax)
		}
		all = append(all, batch...)
		if time.Since(start) > fileListTimeBudget {
			return nil, fmt.Errorf("%w: directory scan exceeded %s", errFileResourceLimit, fileListTimeBudget)
		}
		if errors.Is(err, io.EOF) {
			return all, nil
		}
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return all, nil
		}
	}
}

// fileSHA256Hex hashes exactly size bytes from the start of f without disturbing later reads. Work is
// chunked and bounded by fileHashMaxBytes/fileHashTimeBudget and checks ctx between chunks (AGENT-P2-04), so
// requesting a digest can be cancelled and cannot force an unbounded read.
func fileSHA256Hex(ctx context.Context, f *os.File, size int64, charge func(int)) (string, error) {
	return fileSHA256HexContext(ctx, f, size, func(ctx context.Context, n int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if charge != nil {
			charge(n)
		}
		return ctx.Err()
	})
}

func fileSHA256HexContext(ctx context.Context, f *os.File, size int64, charge func(context.Context, int) error) (string, error) {
	if size > fileHashMaxBytes {
		return "", fmt.Errorf("%w: %d bytes exceeds %d", errFileResourceLimit, size, fileHashMaxBytes)
	}
	h := sha256.New()
	buf := make([]byte, fileHashChunk)
	start := time.Now()
	var off int64
	for off < size {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if time.Since(start) > fileHashTimeBudget {
			return "", fmt.Errorf("%w: hashing exceeded %s", errFileResourceLimit, fileHashTimeBudget)
		}
		n := int64(len(buf))
		if remaining := size - off; n > remaining {
			n = remaining
		}
		if charge != nil {
			if err := charge(ctx, int(n)); err != nil {
				return "", err
			}
		}
		// A long rate-limit sleep must not hide the wall-clock budget: re-check after charging and before
		// touching the disk, so an exceeded hash never performs another read.
		if time.Since(start) > fileHashTimeBudget {
			return "", fmt.Errorf("%w: hashing exceeded %s", errFileResourceLimit, fileHashTimeBudget)
		}
		read, err := f.ReadAt(buf[:n], off)
		if read > 0 {
			_, _ = h.Write(buf[:read])
			off += int64(read)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if read == 0 {
			break
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Read returns one block at the requested offset. next_offset/eof in the ACK let the client resume; a request
// beyond the pinned size is an offset error, never a sparse read.
func (o *localFileOps) Read(req *pb.FileRead) *pb.FileReadAck {
	h, ok := o.handles[req.Handle]
	if !ok {
		return readAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, "unknown handle", nil, 0, false)
	}
	if req.Offset > h.size {
		return readAck(req, pb.ErrorCode_ERR_FILE_OFFSET, "offset is beyond the end of the file", nil, req.Offset, true)
	}
	length := uint64(req.Length)
	if length == 0 {
		length = uint64(fileChunkSize)
	}
	if length > uint64(fileChunkSize) {
		length = uint64(fileChunkSize)
	}
	if remaining := h.size - req.Offset; length > remaining {
		length = remaining
	}
	if length == 0 {
		return readAck(req, pb.ErrorCode_ERR_NONE, "", nil, req.Offset, true)
	}

	buf := make([]byte, length)
	n, err := h.file.ReadAt(buf, int64(req.Offset))
	if err != nil && !errors.Is(err, io.EOF) {
		log.Error("file browse: read failed", zap.String("root", h.rootID), zap.Error(err))
		return readAck(req, pb.ErrorCode_ERR_FILE_IO, "read failed", nil, req.Offset, false)
	}
	next := req.Offset + uint64(n)
	eof := next >= h.size || errors.Is(err, io.EOF)
	return readAck(req, pb.ErrorCode_ERR_NONE, "", buf[:n], next, eof)
}

// CloseHandle releases one handle (read or write). A write handle is flushed before it is closed, so a client
// that opened with defer_sync still gets its bytes on disk when it closes.
func (o *localFileOps) CloseHandle(req *pb.FileClose) *pb.FileCloseAck {
	h, ok := o.handles[req.Handle]
	if !ok {
		return &pb.FileCloseAck{
			Success: false, ErrorCode: pb.ErrorCode_ERR_FILE_NOT_FOUND, Error: "unknown handle", Handle: req.Handle,
		}
	}
	syncErr := flushWriteHandle(h)
	closeFileHandle(h)
	delete(o.handles, req.Handle)
	if syncErr != nil {
		log.Error("file write: flush on close failed", zap.String("root", h.rootID), zap.Error(syncErr))
		return &pb.FileCloseAck{
			Success: false, ErrorCode: pb.ErrorCode_ERR_FILE_IO, Error: "flush failed", Handle: req.Handle,
		}
	}
	return &pb.FileCloseAck{Success: true, Handle: req.Handle}
}

// Close releases every file opened by the backend (session teardown).
func (o *localFileOps) Close() {
	for id, h := range o.handles {
		_ = flushWriteHandle(h)
		closeFileHandle(h)
		delete(o.handles, id)
	}
}

// flushWriteHandle fsyncs a writable handle that still has unflushed bytes. Read handles and already-synced
// write handles are no-ops.
func flushWriteHandle(h *fileReadHandle) error {
	if h == nil || !h.writable || h.file == nil || h.pending == 0 {
		return nil
	}
	if err := h.file.Sync(); err != nil {
		return err
	}
	h.pending = 0
	return nil
}

func closeFileHandle(h *fileReadHandle) {
	if h.file != nil {
		_ = h.file.Close()
		h.file = nil
	}
	if h.root != nil {
		_ = h.root.Close()
		h.root = nil
	}
}

// ===== session-level handlers =====

// handleListRoots answers FILE_LIST_ROOTS. It never touches the filesystem: the list is the startup snapshot.
func (s *fileSession) handleListRoots(env *pb.Envelope) bool {
	var req pb.FileListRoots
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_LIST_ROOTS")
		return false
	}
	roots := make([]*pb.FileRoot, 0, len(s.servedRoots))
	// A root that lies entirely inside the exclusion list is never advertised: opening it would answer
	// ERR_FILE_PATH_FORBIDDEN for every path, so listing it would only offer a broken entry.
	for _, r := range s.svc.visibleRoots(s.servedRoots) {
		// Report the mode actually enforced for this root: read-only unless write access was explicitly granted
		// (or the device-wide file_allow_any_write switch makes every authorized root writable).
		roots = append(roots, &pb.FileRoot{
			RootId:      r.id,
			DisplayName: r.displayName,
			ReadOnly:    r.readOnly && !s.allowAnyWrite,
		})
	}
	s.send(pb.MessageType_FILE_LIST_ROOTS_ACK, &pb.FileListRootsAck{Success: true, Roots: roots})
	return true
}

func (s *fileSession) handleList(env *pb.Envelope) bool {
	var req pb.FileList
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_LIST")
		return false
	}
	ctx, cancel := s.opContext()
	ack := listWithCtx(ctx, s.ops, &req)
	ctxErr := ctx.Err()
	cancel()
	if ack.ErrorCode == pb.ErrorCode_ERR_NONE && ctxErr != nil {
		ack = listAck(&req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT, "listing cancelled", nil, false, 0)
	}
	s.send(pb.MessageType_FILE_LIST_ACK, ack)
	s.auditOp(req.RootId, "list", 0, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleStat(env *pb.Envelope) bool {
	var req pb.FileStat
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_STAT")
		return false
	}
	ctx, cancel := s.opContext()
	ack := statWithCtx(ctx, s.ops, &req)
	ctxErr := ctx.Err()
	cancel()
	if ack.ErrorCode == pb.ErrorCode_ERR_NONE && ctxErr != nil {
		ack = statResourceAck(ctxErr)
	}
	s.send(pb.MessageType_FILE_STAT_ACK, ack)
	s.auditOp(req.RootId, "stat", 0, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleOpen(env *pb.Envelope) bool {
	var req pb.FileOpen
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_OPEN")
		return false
	}
	if len(s.handles) >= fileMaxOpenHandles {
		ack := openAck(&req, pb.ErrorCode_ERR_FILE_BUSY, "too many open files in this session", "", 0, 0, "")
		s.send(pb.MessageType_FILE_OPEN_ACK, ack)
		s.auditOp(req.RootId, "open", 0, "busy")
		return true
	}
	ctx, cancel := s.opContext()
	ack := openWithCtx(ctx, s.ops, &req)
	ctxErr := ctx.Err()
	cancel()
	if ack.ErrorCode == pb.ErrorCode_ERR_NONE && ctxErr != nil {
		// A backend that cannot observe context (older IPC peer/test double) must not turn a cancelled
		// request into a successful handle. Close any handle it created before failing the request.
		if ack.Handle != "" {
			s.ops.CloseHandle(&pb.FileClose{Handle: ack.Handle})
		}
		ack = openAck(&req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, "open cancelled", "", 0, 0, "")
	}
	if ack.ErrorCode == pb.ErrorCode_ERR_NONE && ack.Handle != "" {
		ack.MaxChunkSize = uint32(s.maxChunk)
		s.handles[ack.Handle] = &sessionHandle{rootID: req.RootId}
	}
	// AGENT-P2-04: hashing already charged the per-session read budget chunk-by-chunk before each read (see
	// localFileOps.charge), so no post-hoc charge is applied here.
	s.send(pb.MessageType_FILE_OPEN_ACK, ack)
	s.auditOp(req.RootId, "open", 0, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleRead(env *pb.Envelope) bool {
	var req pb.FileRead
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_READ")
		return false
	}
	// Clamp to the negotiated chunk size BEFORE the backend sees it, so a proxied worker never returns more
	// than this session's envelope budget.
	if req.Length == 0 || int(req.Length) > s.maxChunk {
		req.Length = uint32(s.maxChunk)
	}
	ack := s.ops.Read(&req)
	if ack.Success {
		n := len(ack.Data)
		s.bytesRead += uint64(n)
		if h, ok := s.handles[req.Handle]; ok {
			h.bytes += uint64(n)
		}
		// The block is already available; delaying the ACK is the backpressure that keeps one controller from
		// draining the link faster than file_read_rate allows.
		s.throttle.take(n)
	} else if ack.ErrorCode == pb.ErrorCode_ERR_FILE_OFFSET {
		if h, ok := s.handles[req.Handle]; ok {
			s.auditOp(h.rootID, "read", h.bytes, "offset_error")
		}
	}
	s.send(pb.MessageType_FILE_READ_ACK, ack)
	return true
}

func (s *fileSession) handleClose(env *pb.Envelope) bool {
	var req pb.FileClose
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_CLOSE")
		return false
	}
	ack := s.ops.CloseHandle(&req)
	s.send(pb.MessageType_FILE_CLOSE_ACK, ack)
	if h, ok := s.handles[req.Handle]; ok {
		s.auditOp(h.rootID, handleAuditOp(h), h.bytes, resultFromCode(ack.ErrorCode))
		delete(s.handles, req.Handle)
	}
	return true
}

// opContext derives a per-request context from the transport (cancelled when the peer disconnects) with the
// overall request timeout, so local/worker scans and hashing abort when the session is gone (AGENT-P2-04).
func (s *fileSession) opContext() (context.Context, context.CancelFunc) {
	parent := context.Background()
	if s.conn != nil {
		parent = s.conn.Context()
	}
	return context.WithTimeout(parent, fileOpTimeout)
}

// closeAllHandles releases every file opened by the session (deferred on session teardown).
func (s *fileSession) closeAllHandles() {
	for id, h := range s.handles {
		s.ops.CloseHandle(&pb.FileClose{Handle: id})
		if h.bytes > 0 {
			s.auditOp(h.rootID, handleAuditOp(h), h.bytes, "ok")
		}
		delete(s.handles, id)
	}
}

// handleAuditOp names the byte-count audit line for one handle.
func handleAuditOp(h *sessionHandle) string {
	if h.writable {
		return "write"
	}
	return "read"
}

// auditOp records one file operation. Only the root ID, operation, byte count and result are recorded —
// never the client path — so the audit cannot itself leak the directory layout.
func (s *fileSession) auditOp(rootID, op string, bytes uint64, result string) {
	log.Info("file audit",
		zap.String("root", rootID),
		zap.String("op", op),
		zap.Uint64("bytes", bytes),
		zap.String("result", result),
		zap.String("remote", s.remote),
	)
}

// resultFromCode maps an ACK error code to the short audit result string.
func resultFromCode(code pb.ErrorCode) string {
	switch code {
	case pb.ErrorCode_ERR_NONE:
		return "ok"
	case pb.ErrorCode_ERR_FILE_NOT_IN_ROOT:
		return "not_in_root"
	case pb.ErrorCode_ERR_FILE_SYMLINK_DENIED:
		return "symlink"
	case pb.ErrorCode_ERR_FILE_NOT_FOUND:
		return "not_found"
	case pb.ErrorCode_ERR_FILE_BUSY:
		return "busy"
	case pb.ErrorCode_ERR_FILE_OFFSET:
		return "offset_error"
	case pb.ErrorCode_ERR_FILE_IO:
		return "io_error"
	case pb.ErrorCode_ERR_FILE_READ_ONLY:
		return "read_only"
	case pb.ErrorCode_ERR_FILE_EXISTS:
		return "exists"
	case pb.ErrorCode_ERR_FILE_CONFLICT:
		return "conflict"
	case pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE:
		return "worker_unavailable"
	case pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN:
		return "forbidden"
	case pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT:
		return "resource_limit"
	default:
		return code.String()
	}
}

// ===== helpers =====

func newReadHandleID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("h%d", time.Now().UnixNano())
}

func joinRel(rel, name string) string {
	if rel == "" {
		return name
	}
	return rel + "/" + name
}

func entryFromInfo(rel string, info os.FileInfo, rootDisplayName string) *pb.FileEntry {
	entry := &pb.FileEntry{
		Name:      path.Base(rel),
		Path:      rel,
		IsDir:     info.IsDir(),
		MtimeUnix: info.ModTime().Unix(),
	}
	if rel == "" {
		entry.Name = rootDisplayName
		entry.Path = ""
	} else if !info.IsDir() && info.Size() > 0 {
		entry.Size = uint64(info.Size())
	}
	return entry
}

// sortFileEntries orders directories first, then by the requested key (unknown keys fall back to name).
func sortFileEntries(entries []*pb.FileEntry, key string) {
	_ = sortFileEntriesCtx(context.Background(), entries, key, nil)
}

// sortFileEntriesCtx checks cancellation/deadline periodically inside the comparison loop. sort.Slice has no
// context parameter, so the less function returns a stable false after the first error and the explicit error
// is returned once sorting unwinds. The caller discards the entries on error.
func sortFileEntriesCtx(ctx context.Context, entries []*pb.FileEntry, key string, budget func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var sortErr error
	comparisons := 0
	sort.Slice(entries, func(i, j int) bool {
		if sortErr != nil {
			return false
		}
		comparisons++
		if comparisons%1024 == 0 {
			sortErr = ctx.Err()
			if sortErr == nil && budget != nil {
				sortErr = budget()
			}
			if sortErr != nil {
				return false
			}
		}
		a, b := entries[i], entries[j]
		if a.IsDir != b.IsDir {
			return a.IsDir
		}
		if c := compareFileEntries(a, b, key); c != 0 {
			return c < 0
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Path < b.Path
	})
	if sortErr == nil {
		sortErr = ctx.Err()
	}
	return sortErr
}

func compareFileEntries(a, b *pb.FileEntry, key string) int {
	switch key {
	case "name_desc":
		return strings.Compare(strings.ToLower(b.Name), strings.ToLower(a.Name))
	case "size":
		return compareUint64(a.Size, b.Size)
	case "size_desc":
		return compareUint64(b.Size, a.Size)
	case "mtime":
		return compareInt64(a.MtimeUnix, b.MtimeUnix)
	case "mtime_desc":
		return compareInt64(b.MtimeUnix, a.MtimeUnix)
	default:
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	}
}

func compareUint64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func compareInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ===== ACK constructors (shared by the local backend and the IPC proxy) =====

func listAck(req *pb.FileList, code pb.ErrorCode, errMsg string, entries []*pb.FileEntry, hasMore bool, next uint32) *pb.FileListAck {
	ack := &pb.FileListAck{
		Success:    code == pb.ErrorCode_ERR_NONE,
		Error:      errMsg,
		ErrorCode:  code,
		Entries:    entries,
		HasMore:    hasMore,
		NextOffset: next,
	}
	if req != nil {
		ack.RootId = req.RootId
		ack.Path = req.Path
	}
	return ack
}

func statAck(code pb.ErrorCode, errMsg string, entry *pb.FileEntry) *pb.FileStatAck {
	return &pb.FileStatAck{
		Success:   code == pb.ErrorCode_ERR_NONE,
		Error:     errMsg,
		ErrorCode: code,
		Entry:     entry,
	}
}

func openAck(req *pb.FileOpen, code pb.ErrorCode, errMsg, handle string, size uint64, mtime int64, name string) *pb.FileOpenAck {
	ack := &pb.FileOpenAck{
		Success:      code == pb.ErrorCode_ERR_NONE,
		Error:        errMsg,
		ErrorCode:    code,
		Handle:       handle,
		Size:         size,
		MtimeUnix:    mtime,
		Name:         name,
		MaxChunkSize: uint32(fileChunkSize),
	}
	if req != nil {
		ack.RequestId = req.RequestId
	}
	return ack
}

func readAck(req *pb.FileRead, code pb.ErrorCode, errMsg string, data []byte, next uint64, eof bool) *pb.FileReadAck {
	return &pb.FileReadAck{
		Success:    code == pb.ErrorCode_ERR_NONE,
		Error:      errMsg,
		ErrorCode:  code,
		Handle:     req.Handle,
		Offset:     req.Offset,
		Data:       data,
		NextOffset: next,
		Eof:        eof,
	}
}
