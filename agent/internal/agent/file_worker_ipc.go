// file_worker_ipc.go the framed IPC between the privileged agent and the user-context file worker.
//
// One connection carries a single init handshake followed by request/reply pairs. Each frame is:
//
//	[8-byte BE request id][4-byte BE op length][4-byte BE body length][op bytes][body bytes]
//
// The body is a marshalled protobuf request or ACK (init carries JSON). The binary framing keeps bulk read
// data raw, so a 60 KB block is not inflated by base64 in the local hop.
//
// AGENT-P2-04: the request id makes in-flight work cancellable. The agent sends op="cancel" with the id as an
// 8-byte body when its context is cancelled (session teardown/timeout); the worker cancels that operation's
// context, which aborts directory scans and SHA-256 hashing between batches/chunks. Id 0 is reserved for the
// handshake.

package agent

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
)

// workerMaxFrame bounds one frame so a corrupted/oversized length cannot allocate unbounded memory.
const workerMaxFrame = 64 << 20

func writeWorkerFrame(w io.Writer, id uint64, op string, body []byte) error {
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], id)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(op)))
	binary.BigEndian.PutUint32(hdr[12:16], uint32(len(body)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if err := writeAll(w, []byte(op)); err != nil {
		return err
	}
	return writeAll(w, body)
}

func readWorkerFrame(r io.Reader) (uint64, string, []byte, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", nil, err
	}
	id := binary.BigEndian.Uint64(hdr[0:8])
	opLen := binary.BigEndian.Uint32(hdr[8:12])
	bodyLen := binary.BigEndian.Uint32(hdr[12:16])
	if opLen > 64 || bodyLen > workerMaxFrame {
		return 0, "", nil, fmt.Errorf("file worker: frame too large (op=%d body=%d)", opLen, bodyLen)
	}
	op := make([]byte, opLen)
	if _, err := io.ReadFull(r, op); err != nil {
		return 0, "", nil, err
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, "", nil, err
	}
	return id, string(op), body, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// ===== worker side =====

// serveFileWorkerConn serves one agent connection: authenticate both ends, read the init roots, then answer
// requests until EOF. secret is this worker instance's per-instance secret (published owner-only next to the
// endpoint); a client that cannot prove it holds the secret is dropped before any file operation.
func serveFileWorkerConn(conn net.Conn, touch func(), secret []byte) {
	defer conn.Close()

	// The handshake is bounded so a silent/hostile client cannot pin an IPC connection forever.
	_ = conn.SetReadDeadline(time.Now().Add(fileWorkerHandshakeTimeout))
	_, op, body, err := readWorkerFrame(conn)
	if err != nil || op != "init" {
		return
	}
	var init workerInit
	if err := json.Unmarshal(body, &init); err != nil {
		return
	}
	// Refuse a client still speaking the pre-P1-04 protocol: it cannot take part in the mutual challenge.
	if init.Version != fileWorkerIPCVersion || init.ClientNonce == "" {
		return
	}
	// A privileged router must never send one user's roots to another user's worker. Zero is
	// retained for in-process tests and non-Linux transports; Linux production always sends its UID.
	if init.TargetUID != 0 && init.TargetUID != os.Getuid() {
		return
	}
	// The policy the agent claims to have sent must match the policy actually in the frame.
	if init.PolicyDigest != workerPolicyDigest(init.Roots, init.TrashDisabled, init.DenyPaths, init.AllowAnyWrite, init.TargetUID, init.PolicyRoots) {
		return
	}
	serverNonce, err := newWorkerNonce()
	if err != nil {
		return
	}
	self := workerSelfIdentity()
	ops, roots := newWorkerLocalBackend(init)
	defer ops.Close()
	if len(init.PolicyRoots) > 0 {
		ops.svc.roots = workerPolicyRoots(init.PolicyRoots, init.Roots)
	}

	// Answer with the roots this user's account actually resolved (including the per-root write mode), so the
	// agent advertises only what this login session can really serve. The policy fields are echoed so a mismatched
	// agent sees what the worker actually enforced.
	ack := workerInit{
		Version:       fileWorkerIPCVersion,
		ServerNonce:   serverNonce,
		WorkerUID:     self.UID,
		WorkerSID:     self.SID,
		WorkerSession: self.Session,
		WorkerPID:     self.PID,
		Roots:         rootConfigsOf(roots),
		PolicyRoots:   init.PolicyRoots,
		TrashDisabled: init.TrashDisabled,
		DenyPaths:     init.DenyPaths,
		AllowAnyWrite: init.AllowAnyWrite,
		ReadRate:      init.ReadRate,
		TargetUID:     init.TargetUID,
	}
	ack.AuthTag = workerAuthTag(secret, workerAuthTranscript(
		"server", self, init.Endpoint, init.ClientNonce, serverNonce, init.PolicyDigest, init.TargetUID))
	ackBody, err := json.Marshal(ack)
	if err != nil {
		return
	}
	if err := writeWorkerFrame(conn, 0, "init_ack", ackBody); err != nil {
		return
	}
	// The agent must prove it holds the secret too; only then is the connection allowed to issue operations.
	_, op, tag, err := readWorkerFrame(conn)
	if err != nil || op != "init_auth" {
		return
	}
	wantClient := workerAuthTag(secret, workerAuthTranscript(
		"client", self, init.Endpoint, init.ClientNonce, serverNonce, init.PolicyDigest, init.TargetUID))
	if subtle.ConstantTimeCompare([]byte(wantClient), tag) != 1 {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Request loop. Operations run in goroutines so this reader stays free to receive a "cancel" frame for the
	// in-flight request (AGENT-P2-04). The agent serializes requests, so normally at most one operation runs;
	// the map keeps the target explicit and tolerates a late reply after a cancel. writes are serialized
	// because a cancelled op may still race its reply with the next one.
	var (
		writeMu sync.Mutex
		runMu   sync.Mutex
		running = make(map[uint64]context.CancelFunc)
		wg      sync.WaitGroup
	)
	defer func() {
		runMu.Lock()
		for _, cancel := range running {
			cancel()
		}
		runMu.Unlock()
		wg.Wait() // no operation may still touch ops after this function returns
	}()

	for {
		id, op, body, err := readWorkerFrame(conn)
		if err != nil {
			return
		}
		touch()
		if op == "cancel" {
			if len(body) != 8 {
				return
			}
			target := binary.BigEndian.Uint64(body)
			runMu.Lock()
			cancel := running[target]
			runMu.Unlock()
			if cancel != nil {
				cancel()
			}
			continue
		}

		ctx, cancel := context.WithCancel(context.Background())
		runMu.Lock()
		running[id] = cancel
		runMu.Unlock()
		wg.Add(1)
		go func(id uint64, op string, body []byte, ctx context.Context, cancel context.CancelFunc) {
			defer wg.Done()
			defer func() {
				cancel()
				runMu.Lock()
				delete(running, id)
				runMu.Unlock()
			}()
			ack, ok := dispatchWorkerOp(ctx, ops, op, body)
			if !ok {
				return
			}
			resp, merr := proto.Marshal(ack)
			if merr != nil {
				return
			}
			writeMu.Lock()
			_ = writeWorkerFrame(conn, id, op+"_ack", resp)
			writeMu.Unlock()
		}(id, op, body, ctx, cancel)
	}
}

// workerPolicyRoots converts the nested-write policy without opening or canonicalizing other
// accounts' directories. These entries are used only by writableAt path containment, never by
// rootByID, so they cannot make another account's root directly addressable.
func workerPolicyRoots(cfgs, served []FileRootConfig) []*fileRoot {
	// Only entries that can actually override a root served to THIS worker are relevant.
	// In particular, another UID's home/upload must not be re-anchored into this account and
	// accidentally create a nested writable exception under a read-only parent.
	allowedAuto := make(map[string]bool, len(served))
	for _, r := range served {
		allowedAuto[r.RootID] = true
	}
	filtered := make([]FileRootConfig, 0, len(cfgs))
	for _, c := range cfgs {
		// Explicit operator paths are deterministic across UIDs and are needed for nested
		// override evaluation. Automatic home/upload entries belong to an account: keep
		// only this worker's own entries so another user's path is not re-anchored here.
		if !c.UserScoped && !c.AutoUpload {
			filtered = append(filtered, c)
			continue
		}
		if allowedAuto[c.RootID] {
			filtered = append(filtered, c)
		}
	}
	filtered = resolveAutoUploadRoots(filtered, UserHomeDir())
	out := make([]*fileRoot, 0, len(filtered))
	for _, c := range filtered {
		if strings.TrimSpace(c.Path) == "" {
			continue
		}
		out = append(out, &fileRoot{
			id: c.RootID, path: filepath.Clean(c.Path), displayName: c.DisplayName,
			readOnly: !c.Writable, autoUpload: c.AutoUpload, fromHome: c.FromHome,
			homeRel: c.HomeRel, userScoped: c.UserScoped,
		})
	}
	return out
}

// newWorkerLocalBackend builds the user-context filesystem backend for one authenticated session. It is also
// used by IPC unit tests to inspect the digest charging policy without performing the OS challenge handshake.
func newWorkerLocalBackend(init workerInit) (*localFileOps, []*fileRoot) {
	// This process is the logged-in user, so the automatic upload folder must be re-resolved against THIS
	// account's home before canonicalization: the agent computed it as its own root/SYSTEM home.
	cfgs := resolveAutoUploadRoots(init.Roots, UserHomeDir())
	roots := resolveFileRoots(cfgs)
	svc := &fileService{
		roots:         roots,
		rootByID:      rootMap(roots),
		trashDisabled: init.TrashDisabled,
		deny:          newDenySet(init.DenyPaths),
		allowAnyWrite: init.AllowAnyWrite,
		readRate:      init.ReadRate,
	}
	ops := newLocalFileOps(svc)
	// Normal FILE_READ ACKs are paced by the agent's session bucket. This bucket is used only for the
	// worker-side full-file digest read, charging each block BEFORE ReadAt so hashing cannot bypass the rate.
	ops.setHashThrottle(newReadThrottle(init.ReadRate))
	return ops, roots
}

// dispatchWorkerOp executes one operation under ctx. List/Open honor cancellation (directory scan and
// SHA-256 hashing check it between batches/chunks); the remaining operations are fast metadata/I-O calls.
// ok=false means the frame was malformed or the op is unknown, so the connection must be dropped.
func dispatchWorkerOp(ctx context.Context, ops fileOps, op string, body []byte) (proto.Message, bool) {
	switch op {
	case "list":
		var req pb.FileList
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return listWithCtx(ctx, ops, &req), true
	case "stat":
		var req pb.FileStat
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return statWithCtx(ctx, ops, &req), true
	case "open":
		var req pb.FileOpen
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return openWithCtx(ctx, ops, &req), true
	case "read":
		var req pb.FileRead
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.Read(&req), true
	case "close":
		var req pb.FileClose
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.CloseHandle(&req), true
	case "open_write":
		var req pb.FileOpenWrite
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.OpenWrite(&req), true
	case "write_at":
		var req pb.FileWriteAt
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.WriteAt(&req), true
	case "mkdir":
		var req pb.FileMkdir
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.Mkdir(&req), true
	case "rename":
		var req pb.FileRename
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.Rename(&req), true
	case "delete":
		var req pb.FileDelete
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.Delete(&req), true
	case "trash_list":
		var req pb.FileTrashList
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.ListTrash(&req), true
	case "trash_restore":
		var req pb.FileTrashRestore
		if proto.Unmarshal(body, &req) != nil {
			return nil, false
		}
		return ops.RestoreTrash(&req), true
	default:
		return nil, false
	}
}

// ===== agent side proxy =====

// workerFileOps proxies read operations to the user-context worker. Requests are serialized because the file
// session loop is single-threaded anyway and a shared connection has one outstanding request at a time.
type workerFileOps struct {
	mu     sync.Mutex
	conn   net.Conn
	nextID uint64
	broken bool
	// hashSlots is shared across every worker proxy in the agent process, limiting concurrent WantSha256
	// requests even before their IPC calls reach the user-context worker.
	hashSlots chan struct{}
}

// closeLocked closes the IPC connection. Caller holds c.mu.
func (c *workerFileOps) closeLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.broken = true
}

// roundTrip sends one request and waits for its reply. When ctx is cancellable, a reader goroutine waits for
// the reply while the caller may abort: on cancellation it sends a "cancel" frame for this request id and
// closes the connection. Closing is deliberate — a cancelled op may still emit its reply, which would
// desynchronize the strictly request/reply stream; the backend is session-scoped, so failing closed is safe.
func (c *workerFileOps) roundTrip(ctx context.Context, op string, req proto.Message, ack proto.Message) error {
	body, err := proto.Marshal(req)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil || c.broken {
		return fmt.Errorf("file worker: connection closed")
	}
	c.nextID++
	id := c.nextID
	if err := writeWorkerFrame(c.conn, id, op, body); err != nil {
		c.broken = true
		return err
	}
	if ctx != nil && ctx.Done() != nil {
		type reply struct {
			op   string
			body []byte
			err  error
		}
		ch := make(chan reply, 1)
		// Capture the connection: closeLocked may nil c.conn while this reader is still returning.
		conn := c.conn
		go func() {
			_, rop, resp, rerr := readWorkerFrame(conn)
			ch <- reply{op: rop, body: resp, err: rerr}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				c.broken = true
				return r.err
			}
			if r.op != op+"_ack" {
				c.broken = true
				return fmt.Errorf("file worker: reply %q does not match request %q", r.op, op)
			}
			return proto.Unmarshal(r.body, ack)
		case <-ctx.Done():
			var idb [8]byte
			binary.BigEndian.PutUint64(idb[:], id)
			_ = writeWorkerFrame(c.conn, id, "cancel", idb[:])
			c.closeLocked()
			return ctx.Err()
		}
	}
	_, rop, resp, err := readWorkerFrame(c.conn)
	if err != nil {
		c.broken = true
		return err
	}
	if rop != op+"_ack" {
		c.broken = true
		return fmt.Errorf("file worker: reply %q does not match request %q", rop, op)
	}
	return proto.Unmarshal(resp, ack)
}

func (c *workerFileOps) List(req *pb.FileList) *pb.FileListAck {
	return c.ListCtx(context.Background(), req)
}

// ListCtx is List with cancellation; the worker aborts the directory scan between batches.
func (c *workerFileOps) ListCtx(ctx context.Context, req *pb.FileList) *pb.FileListAck {
	var ack pb.FileListAck
	if err := c.roundTrip(ctx, "list", req, &ack); err != nil {
		// Preserve the established IPC cancellation/unavailable code. Local scans return
		// ERR_FILE_RESOURCE_LIMIT; both are explicit non-success results with no partial entries.
		return listAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable, nil, false, 0)
	}
	return &ack
}

func (c *workerFileOps) Stat(req *pb.FileStat) *pb.FileStatAck {
	return c.StatCtx(context.Background(), req)
}

// StatCtx is Stat with cancellation so the metadata budget survives the privileged→worker IPC hop.
func (c *workerFileOps) StatCtx(ctx context.Context, req *pb.FileStat) *pb.FileStatAck {
	var ack pb.FileStatAck
	if err := c.roundTrip(ctx, "stat", req, &ack); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return statResourceAck(err)
		}
		return statAck(pb.ErrorCode_ERR_FILE_IO, errFileWorkerUnavailable, nil)
	}
	return &ack
}

func (c *workerFileOps) Open(req *pb.FileOpen) *pb.FileOpenAck {
	return c.OpenCtx(context.Background(), req)
}

// OpenCtx is Open with cancellation; the worker aborts SHA-256 hashing between chunks.
func (c *workerFileOps) OpenCtx(ctx context.Context, req *pb.FileOpen) *pb.FileOpenAck {
	if req.WantSha256 {
		slots := c.hashSlots
		if slots == nil {
			slots = defaultHashSlots()
		}
		release, err := acquireFileHashSlot(ctx, slots)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return openAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, "hash cancelled", "", 0, 0, "")
			}
			return openAck(req, pb.ErrorCode_ERR_FILE_RESOURCE_LIMIT, "server hash concurrency limit reached", "", 0, 0, "")
		}
		defer release()
	}
	var ack pb.FileOpenAck
	if err := c.roundTrip(ctx, "open", req, &ack); err != nil {
		return openAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable, "", 0, 0, "")
	}
	return &ack
}

func (c *workerFileOps) Read(req *pb.FileRead) *pb.FileReadAck {
	var ack pb.FileReadAck
	if err := c.roundTrip(context.Background(), "read", req, &ack); err != nil {
		return readAck(req, pb.ErrorCode_ERR_FILE_IO, errFileWorkerUnavailable, nil, req.Offset, false)
	}
	return &ack
}

func (c *workerFileOps) CloseHandle(req *pb.FileClose) *pb.FileCloseAck {
	var ack pb.FileCloseAck
	if err := c.roundTrip(context.Background(), "close", req, &ack); err != nil {
		return &pb.FileCloseAck{
			Success: false, ErrorCode: pb.ErrorCode_ERR_FILE_IO, Error: errFileWorkerUnavailable, Handle: req.Handle,
		}
	}
	return &ack
}

func (c *workerFileOps) OpenWrite(req *pb.FileOpenWrite) *pb.FileOpenWriteAck {
	var ack pb.FileOpenWriteAck
	if err := c.roundTrip(context.Background(), "open_write", req, &ack); err != nil {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable, "", 0, 0, "", false)
	}
	return &ack
}

func (c *workerFileOps) WriteAt(req *pb.FileWriteAt) *pb.FileWriteAtAck {
	var ack pb.FileWriteAtAck
	if err := c.roundTrip(context.Background(), "write_at", req, &ack); err != nil {
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable, req.Offset, false)
	}
	return &ack
}

func (c *workerFileOps) Mkdir(req *pb.FileMkdir) *pb.FileMkdirAck {
	var ack pb.FileMkdirAck
	if err := c.roundTrip(context.Background(), "mkdir", req, &ack); err != nil {
		return mkdirAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable)
	}
	return &ack
}

func (c *workerFileOps) Rename(req *pb.FileRename) *pb.FileRenameAck {
	var ack pb.FileRenameAck
	if err := c.roundTrip(context.Background(), "rename", req, &ack); err != nil {
		return renameAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable)
	}
	return &ack
}

func (c *workerFileOps) Delete(req *pb.FileDelete) *pb.FileDeleteAck {
	var ack pb.FileDeleteAck
	if err := c.roundTrip(context.Background(), "delete", req, &ack); err != nil {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable, false, 0, "")
	}
	return &ack
}

func (c *workerFileOps) ListTrash(req *pb.FileTrashList) *pb.FileTrashListAck {
	var ack pb.FileTrashListAck
	if err := c.roundTrip(context.Background(), "trash_list", req, &ack); err != nil {
		return trashListAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable, nil)
	}
	return &ack
}

func (c *workerFileOps) RestoreTrash(req *pb.FileTrashRestore) *pb.FileTrashRestoreAck {
	var ack pb.FileTrashRestoreAck
	if err := c.roundTrip(context.Background(), "trash_restore", req, &ack); err != nil {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE, errFileWorkerUnavailable, "")
	}
	return &ack
}

func (c *workerFileOps) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
}
