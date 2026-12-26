//go:build linux

// file_worker_router_linux.go routes one remote file session across per-UID workers. Explicit
// directories stay with their owner; automatic per-user roots follow the active desktop user.
// A handle is permanently bound to the UID that opened it, so switching users can never cause
// another worker to read/write/close it. Root itself is never a fallback filesystem backend.

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"go.uber.org/zap"
)

// loginActivity and rootOwnerUID are injectable for tests. Production uses logind and stat(2).
var loginActivity = func(ctx context.Context) ([]LoginSession, error) {
	return SharedLoginSessions().Sessions(ctx, false)
}

var rootOwnerUID = func(path string) (int, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(sys.Uid), true
}

// nearestExistingRootOwner is used only for not-yet-created automatic upload directories.
func nearestExistingRootOwner(path string) (int, bool) {
	for current := path; ; current = filepath.Dir(current) {
		if uid, ok := rootOwnerUID(current); ok {
			return uid, true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return 0, false
		}
	}
}

// linuxWorkerConnector performs one authenticated connection for a UID.
type linuxWorkerConnector func(uid int, roots []*fileRoot) (routedFileOps, []*fileRoot, error)

// routedWorker is one established UID connection plus the roots it actually resolved.
type routedWorker struct {
	uid      int
	ops      routedFileOps
	roots    map[string]*fileRoot
	rootList []*fileRoot
}

// routedFileOps adds cancellation-aware list/stat to the base fileOps contract.
type routedFileOps interface {
	fileOps
	ListCtx(context.Context, *pb.FileList) *pb.FileListAck
	StatCtx(context.Context, *pb.FileStat) *pb.FileStatAck
	OpenCtx(context.Context, *pb.FileOpen) *pb.FileOpenAck
}

// linuxRoutedOps is a fileOps facade. root routes are immutable after session setup; handle routes
// are populated only after a successful open. Activity failures close the affected worker and
// keep all later operations pinned to the unavailable result rather than migrating accounts.
type linuxRoutedOps struct {
	mu               sync.RWMutex
	workers          map[int]*routedWorker
	byRoot           map[string]*routedWorker
	unavailableRoots map[string]bool
	handles          map[string]handleRoute
	closed           bool
	stopWatch        chan struct{}
	stopOnce         sync.Once
}

type handleRoute struct {
	uid   int
	local string
}

var (
	errRoutedUnknownHandle = errors.New("unknown routed handle")
	errRoutedUnavailable   = errors.New("routed worker unavailable")
)

// servedFileService returns a view whose root index contains the paths canonicalized by each
// worker. The deny policy is unchanged; this only prevents the root agent's /root home from being
// used to judge a re-anchored /home/<user> root.
func (r *linuxRoutedOps) servedFileService(base *fileService, served []*fileRoot) *fileService {
	clone := *base
	clone.roots = served
	clone.rootByID = rootMap(served)
	return &clone
}

func (r *linuxRoutedOps) workerForRoot(rootID string) (*routedWorker, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, errRoutedUnavailable
	}
	w, ok := r.byRoot[rootID]
	if ok && !r.unavailableRoots[rootID] {
		return w, nil
	}
	if r.unavailableRoots[rootID] {
		return nil, errRoutedUnavailable
	}
	return nil, pbErrorUnknownRoot
}

func (r *linuxRoutedOps) workerForHandle(handle string) (*routedWorker, handleRoute, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	h, ok := r.handles[handle]
	if !ok {
		return nil, handleRoute{}, errRoutedUnknownHandle
	}
	if r.closed {
		return nil, h, errRoutedUnavailable
	}
	w := r.workers[h.uid]
	if w == nil {
		return nil, h, errRoutedUnavailable
	}
	return w, h, nil
}

// pbErrorUnknownRoot is a sentinel translated at the operation boundary; it avoids storing a
// protobuf ACK in the routing table.
var pbErrorUnknownRoot = errors.New("unknown root id")

func rootErrorCode(err error) pb.ErrorCode {
	if errors.Is(err, pbErrorUnknownRoot) {
		return pb.ErrorCode_ERR_FILE_NOT_IN_ROOT
	}
	return pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE
}

func rootErrorMessage(err error) string {
	if errors.Is(err, pbErrorUnknownRoot) {
		return "unknown root id"
	}
	return errFileWorkerUnavailable
}

func handleErrorCode(err error) pb.ErrorCode {
	if errors.Is(err, errRoutedUnknownHandle) {
		return pb.ErrorCode_ERR_FILE_NOT_FOUND
	}
	return pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE
}

func handleErrorMessage(err error) string {
	if errors.Is(err, errRoutedUnknownHandle) {
		return "unknown handle"
	}
	return errFileWorkerUnavailable
}

func (r *linuxRoutedOps) rememberHandle(uid int, ackHandle string) string {
	// The prefix is local to this file session and prevents two workers' random handle IDs from
	// colliding. It is never sent to the remote client as a filesystem path.
	public := strconv.Itoa(uid) + ":" + ackHandle
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handles[public] = handleRoute{uid: uid, local: ackHandle}
	return public
}

func (r *linuxRoutedOps) forgetHandle(public string) {
	r.mu.Lock()
	delete(r.handles, public)
	r.mu.Unlock()
}

// routeRootsForUIDs assigns each configured root to exactly one target UID. roots must already be
// canonical enough to stat; automatic UserScoped roots are matched by root ID before canonical
// ownership. The returned groups are sorted for deterministic connection order.
func routeRootsForUIDs(roots []*fileRoot, sessions []LoginSession, primary int) (map[int][]*fileRoot, []string) {
	groups := make(map[int][]*fileRoot)
	var unresolved []string
	active := make(map[int]bool)
	for _, s := range FileWorkerSessions(sessions) {
		active[s.UID] = true
	}
	for _, root := range roots {
		if root == nil || strings.TrimSpace(root.id) == "" {
			continue
		}
		uid := 0
		switch {
		case root.userScoped || (root.autoUpload && root.fromHome):
			uid = primary
		default:
			owner, ok := rootOwnerUID(root.path)
			if !ok && root.autoUpload {
				// An absolute upload directory is created by the worker on first use. Before it
				// exists, route by the nearest existing parent (typically the active user's home),
				// never by guessing from the root agent's own /root path.
				owner, ok = nearestExistingRootOwner(root.path)
			}
			if !ok {
				unresolved = append(unresolved, root.id)
				continue
			}
			uid = owner
			// root-owned system locations (including "/") follow the active user; a non-root owner
			// is used only if that account currently has an active login session.
			if uid == 0 {
				uid = primary
			}
		}
		if uid <= 0 || !active[uid] {
			unresolved = append(unresolved, root.id)
			continue
		}
		groups[uid] = append(groups[uid], root)
	}
	return groups, unresolved
}

// connectLinuxWorkers dials each UID group and merges only roots acknowledged by that worker.
// Connection/policy failures affect just that UID. If every group fails the caller gets an error.
func connectLinuxWorkers(groups map[int][]*fileRoot, connect linuxWorkerConnector) (*linuxRoutedOps, []*fileRoot, error) {
	if len(groups) == 0 {
		return nil, nil, errors.New("file worker: no active account for configured roots")
	}
	r := &linuxRoutedOps{
		workers:          make(map[int]*routedWorker),
		byRoot:           make(map[string]*routedWorker),
		unavailableRoots: make(map[string]bool),
		handles:          make(map[string]handleRoute),
		stopWatch:        make(chan struct{}),
	}
	uids := make([]int, 0, len(groups))
	for uid := range groups {
		uids = append(uids, uid)
	}
	sort.Ints(uids)
	var served []*fileRoot
	var errs []error
	for _, uid := range uids {
		ops, acked, err := connect(uid, groups[uid])
		if err != nil {
			errs = append(errs, fmt.Errorf("uid %d: %w", uid, err))
			r.mu.Lock()
			for _, root := range groups[uid] {
				r.unavailableRoots[root.id] = true
			}
			r.mu.Unlock()
			continue
		}
		w := &routedWorker{uid: uid, ops: ops, roots: make(map[string]*fileRoot), rootList: acked}
		for _, root := range acked {
			if root == nil {
				continue
			}
			if _, exists := r.byRoot[root.id]; exists {
				// The same root ID can be meaningful in two accounts only for automatic roots,
				// but the remote protocol cannot disambiguate it. Keep the deterministic first
				// UID and mark later duplicates unavailable instead of advertising it twice.
				continue
			}
			w.roots[root.id] = root
			r.byRoot[root.id] = w
			served = append(served, root)
		}
		r.workers[uid] = w
	}
	if len(r.byRoot) == 0 {
		r.Close()
		return nil, nil, errors.Join(errs...)
	}
	r.watchActivity()
	return r, served, nil
}

const linuxWorkerActivityInterval = 2 * time.Second

func (r *linuxRoutedOps) watchActivity() {
	go func() {
		ticker := time.NewTicker(linuxWorkerActivityInterval)
		defer ticker.Stop()
		for {
			select {
			case <-r.stopWatch:
				return
			case <-ticker.C:
				sessions, err := loginActivity(context.Background())
				if err != nil {
					// A transient logind/D-Bus failure is not proof of logout. Existing handles may
					// continue until the next successful snapshot or the IPC itself fails.
					continue
				}
				r.reconcileActivity(sessions)
			}
		}
	}()
}

// reconcileActivity closes workers excluded by the same hybrid rule used for new root routing.
// In particular, once a graphical session exists, another account's SSH session no longer keeps
// its established file route alive. Closing a worker leaves handle tombstones in place.
func (r *linuxRoutedOps) reconcileActivity(sessions []LoginSession) {
	active := make(map[int]bool)
	for _, s := range FileWorkerSessions(sessions) {
		active[s.UID] = true
	}
	r.mu.RLock()
	var removed []int
	for uid := range r.workers {
		if !active[uid] {
			removed = append(removed, uid)
		}
	}
	r.mu.RUnlock()
	for _, uid := range removed {
		log.Info("file worker: account session is not eligible; closing its route", zap.Int("uid", uid))
		r.CloseWorkerUID(uid)
	}
}

func (r *linuxRoutedOps) List(req *pb.FileList) *pb.FileListAck {
	return r.ListCtx(context.Background(), req)
}

func (r *linuxRoutedOps) ListCtx(ctx context.Context, req *pb.FileList) *pb.FileListAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return listAck(req, rootErrorCode(err), rootErrorMessage(err), nil, false, 0)
	}
	return w.ops.ListCtx(ctx, req)
}

func (r *linuxRoutedOps) Stat(req *pb.FileStat) *pb.FileStatAck {
	return r.StatCtx(context.Background(), req)
}

func (r *linuxRoutedOps) StatCtx(ctx context.Context, req *pb.FileStat) *pb.FileStatAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return statAck(rootErrorCode(err), rootErrorMessage(err), nil)
	}
	return w.ops.StatCtx(ctx, req)
}

func (r *linuxRoutedOps) Open(req *pb.FileOpen) *pb.FileOpenAck {
	return r.OpenCtx(context.Background(), req)
}

func (r *linuxRoutedOps) OpenCtx(ctx context.Context, req *pb.FileOpen) *pb.FileOpenAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return openAck(req, rootErrorCode(err), rootErrorMessage(err), "", 0, 0, "")
	}
	ack := w.ops.OpenCtx(ctx, req)
	if ack.ErrorCode == pb.ErrorCode_ERR_NONE && ack.Handle != "" {
		ack.Handle = r.rememberHandle(w.uid, ack.Handle)
	}
	return ack
}

func (r *linuxRoutedOps) Read(req *pb.FileRead) *pb.FileReadAck {
	w, h, err := r.workerForHandle(req.Handle)
	if err != nil {
		return readAck(req, handleErrorCode(err), handleErrorMessage(err), nil, req.Offset, false)
	}
	original := req.Handle
	req.Handle = h.local
	ack := w.ops.Read(req)
	req.Handle = original
	ack.Handle = req.Handle
	return ack
}

func (r *linuxRoutedOps) CloseHandle(req *pb.FileClose) *pb.FileCloseAck {
	w, h, err := r.workerForHandle(req.Handle)
	if err != nil {
		return &pb.FileCloseAck{Success: false, ErrorCode: handleErrorCode(err), Error: handleErrorMessage(err), Handle: req.Handle}
	}
	ack := w.ops.CloseHandle(&pb.FileClose{Handle: h.local})
	ack.Handle = req.Handle
	if ack.Success {
		r.forgetHandle(req.Handle)
	}
	return ack
}

func (r *linuxRoutedOps) OpenWrite(req *pb.FileOpenWrite) *pb.FileOpenWriteAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return openWriteAck(req, rootErrorCode(err), rootErrorMessage(err), "", 0, 0, "", false)
	}
	ack := w.ops.OpenWrite(req)
	if ack.ErrorCode == pb.ErrorCode_ERR_NONE && ack.Handle != "" {
		ack.Handle = r.rememberHandle(w.uid, ack.Handle)
	}
	return ack
}

func (r *linuxRoutedOps) WriteAt(req *pb.FileWriteAt) *pb.FileWriteAtAck {
	w, h, err := r.workerForHandle(req.Handle)
	if err != nil {
		return writeAtAck(req, handleErrorCode(err), handleErrorMessage(err), req.Offset, false)
	}
	original := req.Handle
	req.Handle = h.local
	ack := w.ops.WriteAt(req)
	req.Handle = original
	ack.Handle = req.Handle
	return ack
}

func (r *linuxRoutedOps) Mkdir(req *pb.FileMkdir) *pb.FileMkdirAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return mkdirAck(req, rootErrorCode(err), rootErrorMessage(err))
	}
	return w.ops.Mkdir(req)
}

func (r *linuxRoutedOps) Rename(req *pb.FileRename) *pb.FileRenameAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return renameAck(req, rootErrorCode(err), rootErrorMessage(err))
	}
	return w.ops.Rename(req)
}

func (r *linuxRoutedOps) Delete(req *pb.FileDelete) *pb.FileDeleteAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return deleteAck(req, rootErrorCode(err), rootErrorMessage(err), false, 0, "")
	}
	return w.ops.Delete(req)
}

func (r *linuxRoutedOps) ListTrash(req *pb.FileTrashList) *pb.FileTrashListAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return trashListAck(req, rootErrorCode(err), rootErrorMessage(err), nil)
	}
	return w.ops.ListTrash(req)
}

func (r *linuxRoutedOps) RestoreTrash(req *pb.FileTrashRestore) *pb.FileTrashRestoreAck {
	w, err := r.workerForRoot(req.RootId)
	if err != nil {
		return trashRestoreAck(req, rootErrorCode(err), rootErrorMessage(err), "")
	}
	return w.ops.RestoreTrash(req)
}

func (r *linuxRoutedOps) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.stopOnce.Do(func() { close(r.stopWatch) })
	workers := make([]*routedWorker, 0, len(r.workers))
	for _, w := range r.workers {
		workers = append(workers, w)
	}
	r.handles = make(map[string]handleRoute)
	r.mu.Unlock()
	for _, w := range workers {
		w.ops.Close()
	}
}

// CloseWorkerUID invalidates one account after logout. It is called by the activity watchdog;
// other UID connections remain usable.
func (r *linuxRoutedOps) CloseWorkerUID(uid int) {
	r.mu.Lock()
	w := r.workers[uid]
	if w == nil {
		r.mu.Unlock()
		return
	}
	delete(r.workers, uid)
	for id, candidate := range r.byRoot {
		if candidate == w {
			delete(r.byRoot, id)
			r.unavailableRoots[id] = true
		}
	}
	// Keep handle tombstones: later Read/Write/Close must report worker-unavailable, not
	// "unknown handle", and must never be re-bound to a different account. The table is bounded
	// by fileMaxOpenHandles and is discarded when the whole session closes.
	r.mu.Unlock()
	w.ops.Close()
}
