//go:build windows

// file_worker_pipe_windows.go Windows transport for the user-context file worker: a named pipe.
//
// The pipe is created by the worker (a Medium-integrity user process). Its DACL grants full control to SYSTEM
// (so the privileged agent service can dial it) and to the worker's own user (so a user-run agent can too),
// and nothing else. A named pipe also lets us reject remote clients, which a loopback TCP socket cannot.
//
// A fixed global pipe name let any local user pre-create the pipe and receive the agent's file traffic (P1-04).
// The name now contains the worker's logon session and a per-instance random suffix, and the agent only learns
// it (plus the challenge secret) from a secret file in the ACTIVE CONSOLE USER's profile, so a squatter cannot
// guess or intercept it. The agent additionally verifies the connected server's PID and user SID.

package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/hust-lai/vialync/core/transport"
)

// fileWorkerPipePrefix is the fixed part of the (otherwise random) named pipe name.
const fileWorkerPipePrefix = `\\.\pipe\vialync-fileworker`

// fileWorkerSecretFileName is the secret file inside the user's %LOCALAPPDATA%\vialync directory.
const fileWorkerSecretFileName = "fileworker.secret"

// fileWorkerPipeInstances is the number of concurrent pipe instances (agent sessions connecting at once).
const fileWorkerPipeInstances = 16

// fileWorkerDialBudget bounds how long a session start waits for the worker before degrading.
const fileWorkerDialBudget = 1500 * time.Millisecond

// fileWorkerPipeAccess is GENERIC_READ|GENERIC_WRITE|FILE_READ_ATTRIBUTES (the mask the agent requests).
const fileWorkerPipeAccess = 0x12019b

var (
	workerKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	workerWaitNamedPipeW            = workerKernel32.NewProc("WaitNamedPipeW")
	workerReadFile                  = workerKernel32.NewProc("ReadFile")
	workerWriteFile                 = workerKernel32.NewProc("WriteFile")
	workerWtsapi32                  = syscall.NewLazyDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = workerWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = workerWtsapi32.NewProc("WTSFreeMemory")
)

const (
	wtsUserName  = 5
	wtsNoSession = 0xFFFFFFFF
)

// workerSecretRecord is what the worker publishes for the agent (owner-only file in the user's profile).
type workerSecretRecord struct {
	Version int    `json:"version"`
	Pipe    string `json:"pipe"`
	PID     int    `json:"pid"`
	SID     string `json:"sid"`
	Session uint32 `json:"session"`
	Secret  string `json:"secret"` // hex-encoded challenge secret
}

// fileWorkerPipeSDDL builds a DACL granting full control to SYSTEM and to the current user only.
func fileWorkerPipeSDDL() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;%s)", u.User.Sid.String()), nil
}

// workerPipeAddr is a minimal net.Addr for the named pipe.
type workerPipeAddr string

func (a workerPipeAddr) Network() string { return "pipe" }
func (a workerPipeAddr) String() string  { return string(a) }

// workerPipeConn wraps a pipe handle as a net.Conn. Deadlines are accepted but unused: the worker IPC is a
// local, reliable, request/reply channel; cancellation is expressed by closing the connection.
//
// The handle is always opened for OVERLAPPED I/O. This is required, not an optimisation: the worker's request
// loop keeps a ReadFile pending for the next frame while an operation's goroutine writes its ACK on the same
// handle. On a synchronous handle the pending read holds the file object's I/O lock, so that concurrent
// WriteFile never completes and the worker never answers (every open/list then hangs until the agent times
// out). Overlapped I/O gives each direction its own OVERLAPPED structure, so both are in flight at once.
type workerPipeConn struct {
	h    windows.Handle
	name string

	mu       sync.Mutex
	inflight int
	closed   bool
}

// begin registers an in-flight operation, refusing new work once the connection is closed.
func (c *workerPipeConn) begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.inflight++
	return nil
}

// end retires an in-flight operation. When Close ran while work was outstanding, whoever retires the last
// operation closes the handle, so it is never closed underneath a pending OVERLAPPED request.
func (c *workerPipeConn) end() {
	c.mu.Lock()
	c.inflight--
	last := c.closed && c.inflight == 0
	c.mu.Unlock()
	if last {
		_ = windows.CloseHandle(c.h)
	}
}

func (c *workerPipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if err := c.begin(); err != nil {
		return 0, err
	}
	defer c.end()
	n, err := workerPipeIO(c.h, b, false)
	if err != nil {
		return n, workerPipeIOError(err)
	}
	return n, nil
}

func (c *workerPipeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if err := c.begin(); err != nil {
		return 0, err
	}
	defer c.end()
	n, err := workerPipeIO(c.h, b, true)
	if err != nil {
		return n, workerPipeIOError(err)
	}
	return n, nil
}

func (c *workerPipeConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	h := c.h
	last := c.inflight == 0
	c.mu.Unlock()
	// Abort whatever is pending so a blocked reader/writer returns instead of parking until the peer acts.
	// The handle itself is closed here only when nothing is outstanding; otherwise end() closes it.
	_ = windows.CancelIoEx(h, nil)
	if last {
		return windows.CloseHandle(h)
	}
	return nil
}

func (c *workerPipeConn) LocalAddr() net.Addr         { return workerPipeAddr(c.name) }
func (c *workerPipeConn) RemoteAddr() net.Addr        { return workerPipeAddr(c.name) }
func (c *workerPipeConn) SetDeadline(time.Time) error { return nil }
func (c *workerPipeConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *workerPipeConn) SetWriteDeadline(time.Time) error { return nil }

// workerPipeIO performs one overlapped ReadFile/WriteFile and waits for its completion. Passing a NULL
// lpNumberOfBytesTransferred (the 0 argument below) is mandatory for overlapped operations.
func workerPipeIO(h windows.Handle, buf []byte, write bool) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	proc := workerReadFile
	if write {
		proc = workerWriteFile
	}
	r1, _, e := proc.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0,
		uintptr(unsafe.Pointer(ov)))
	if r1 == 0 {
		if e != windows.ERROR_IO_PENDING {
			return 0, e
		}
		if _, werr := windows.WaitForSingleObject(ev, windows.INFINITE); werr != nil {
			return 0, werr
		}
		var n uint32
		if oerr := windows.GetOverlappedResult(h, ov, &n, false); oerr != nil {
			return int(n), oerr
		}
		return int(n), nil
	}
	// Completed synchronously: the transferred byte count is in InternalHigh.
	return int(ov.InternalHigh), nil
}

// workerPipeIOError maps the end-of-stream errors to io.EOF, so the frame readers treat a closed peer as EOF.
func workerPipeIOError(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_BROKEN_PIPE, windows.ERROR_PIPE_NOT_CONNECTED, windows.ERROR_NO_DATA:
			return io.EOF
		case windows.ERROR_OPERATION_ABORTED:
			return net.ErrClosed
		}
	}
	return err
}

// workerPipeListener pre-builds connected pipe instances so a dial never races an instance rebuild.
type workerPipeListener struct {
	path  string
	mu    sync.Mutex
	done  chan struct{}
	once  sync.Once
	ready chan net.Conn
}

// workerSelfIdentity reports this worker's OS identity for the challenge transcript.
func workerSelfIdentity() workerPeerIdentity {
	id := workerPeerIdentity{PID: os.Getpid()}
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && u.User.Sid != nil {
		id.SID = u.User.Sid.String()
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err == nil {
		id.Session = session
	}
	return id
}

// userWorkerDir resolves (without creating) the per-user directory holding the worker's secret file.
func userWorkerDir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		if d, err := os.UserCacheDir(); err == nil {
			base = d
		}
	}
	if base == "" {
		return "", fmt.Errorf("cannot resolve the user's local app data directory")
	}
	return filepath.Join(base, "vialync"), nil
}

// workerProfileDir returns the per-user directory holding the worker's secret file (created and protected).
func workerProfileDir() (string, error) {
	dir, err := userWorkerDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	transport.ProtectPrivateDir(dir)
	return dir, nil
}

func listenFileWorker() (net.Listener, string, []byte, error) {
	session := uint32(0)
	self := workerSelfIdentity()
	session = self.Session
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		return nil, "", nil, err
	}
	name := fmt.Sprintf("%s-%d-%s", fileWorkerPipePrefix, session, hex.EncodeToString(rnd))
	secret := make([]byte, fileWorkerSecretLen)
	if _, err := rand.Read(secret); err != nil {
		return nil, "", nil, err
	}
	// Publish {pipe, pid, sid, session, secret} where the privileged agent can read it but no other user can.
	dir, err := workerProfileDir()
	if err != nil {
		return nil, "", nil, err
	}
	rec := workerSecretRecord{
		Version: fileWorkerIPCVersion,
		Pipe:    name,
		PID:     self.PID,
		SID:     self.SID,
		Session: self.Session,
		Secret:  hex.EncodeToString(secret),
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, "", nil, err
	}
	secretPath := filepath.Join(dir, fileWorkerSecretFileName)
	tmp, err := os.CreateTemp(dir, ".worker-secret-*")
	if err != nil {
		return nil, "", nil, err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, "", nil, err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, "", nil, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return nil, "", nil, err
	}
	if err := os.Rename(tmpName, secretPath); err != nil {
		os.Remove(tmpName)
		return nil, "", nil, err
	}
	if err := transport.ProtectPrivateFileChecked(secretPath); err != nil {
		return nil, "", nil, err
	}

	l := &workerPipeListener{
		path:  name,
		done:  make(chan struct{}),
		ready: make(chan net.Conn, fileWorkerPipeInstances),
	}
	go l.buildLoop()
	return l, name, secret, nil
}

func (l *workerPipeListener) buildLoop() {
	sddl, err := fileWorkerPipeSDDL()
	if err != nil {
		return
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	first := true
	for {
		select {
		case <-l.done:
			return
		default:
		}
		flags := uint32(windows.PIPE_ACCESS_DUPLEX) | windows.FILE_FLAG_OVERLAPPED
		if first {
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
		}
		h, cerr := windows.CreateNamedPipe(
			windows.StringToUTF16Ptr(l.path),
			flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			fileWorkerPipeInstances, 0, 0, 0, sa,
		)
		if cerr != nil {
			// A denial while asking for the first instance means the name is already owned (e.g. another
			// worker). Never downgrade to a joining instance; retry quietly.
			select {
			case <-l.done:
				return
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		first = false
		if cerr = connectWorkerPipe(h); cerr != nil {
			windows.CloseHandle(h)
			select {
			case <-l.done:
				return
			case <-time.After(20 * time.Millisecond):
				continue
			}
		}
		conn := &workerPipeConn{h: h, name: l.path}
		select {
		case l.ready <- conn:
		case <-l.done:
			_ = conn.Close()
			return
		}
	}
}

// connectWorkerPipe waits for a client on an OVERLAPPED listen handle. The plain blocking call cannot be used
// on an overlapped handle (it needs an OVERLAPPED structure), so the wait is done on the operation's event.
func connectWorkerPipe(h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	if err := windows.ConnectNamedPipe(h, ov); err != nil {
		if err != windows.ERROR_IO_PENDING {
			if err == windows.ERROR_PIPE_CONNECTED {
				return nil
			}
			return err
		}
		if _, werr := windows.WaitForSingleObject(ev, windows.INFINITE); werr != nil {
			return werr
		}
		var n uint32
		err = windows.GetOverlappedResult(h, ov, &n, false)
		if err == windows.ERROR_PIPE_CONNECTED {
			return nil
		}
		return err
	}
	return nil
}

func (l *workerPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *workerPipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *workerPipeListener) Addr() net.Addr { return workerPipeAddr(l.path) }

// dialPrivilegedFileWorker keeps the existing single active-session worker model on Windows.
func dialPrivilegedFileWorker(svc *fileService) ([]*fileRoot, fileOps, error) {
	return dialFileWorker(svc)
}

// dialFileWorkerConn dials the worker of the active session user and verifies the server's process id and
// user SID before returning the challenge secret.
func dialFileWorkerConn(roots []*fileRoot) (net.Conn, *workerAuth, error) {
	rec, err := readActiveWorkerRecord()
	if err != nil {
		return nil, nil, err
	}
	return dialWorkerRecord(rec)
}

// dialOwnFileWorker dials the worker recorded in THIS user's profile. It is the tray's liveness probe: the
// console-session lookup fails whenever the user is on RDP (or the physical console has nobody logged in),
// which used to make the tray respawn a worker every spawn cooldown and accumulate idle workers.
func dialOwnFileWorker() (net.Conn, *workerAuth, error) {
	dir, err := userWorkerDir()
	if err != nil {
		return nil, nil, err
	}
	rec, err := readWorkerRecordFile(filepath.Join(dir, fileWorkerSecretFileName))
	if err != nil {
		return nil, nil, err
	}
	self := workerSelfIdentity()
	if rec.SID != self.SID {
		return nil, nil, fmt.Errorf("file worker: secret record belongs to a different account")
	}
	if rec.Session != self.Session {
		return nil, nil, fmt.Errorf("file worker: secret record belongs to another session")
	}
	return dialWorkerRecord(rec)
}

// dialWorkerRecord dials the recorded pipe and verifies the server is exactly the process the record names,
// running as the recorded user.
func dialWorkerRecord(rec workerSecretRecord) (net.Conn, *workerAuth, error) {
	conn, err := dialWorkerPipe(rec.Pipe)
	if err != nil {
		return nil, nil, err
	}
	pc, ok := conn.(*workerPipeConn)
	if !ok {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("file worker: unexpected pipe connection type")
	}
	// Verify the server is exactly the process the record names, and that it runs as the recorded user.
	var serverPID uint32
	if err := windows.GetNamedPipeServerProcessId(pc.h, &serverPID); err != nil || int(serverPID) != rec.PID {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("file worker: pipe server pid mismatch (want %d)", rec.PID)
	}
	if !processRunsAsSID(serverPID, rec.SID) {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("file worker: pipe server user does not match the target account")
	}
	secret, derr := hex.DecodeString(rec.Secret)
	if derr != nil || len(secret) != fileWorkerSecretLen {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("file worker: invalid challenge secret in the worker record")
	}
	return conn, &workerAuth{
		secret:        secret,
		endpoint:      rec.Pipe,
		expect:        workerPeerIdentity{SID: rec.SID, Session: rec.Session, PID: rec.PID},
		checkIdentity: true,
	}, nil
}

// wtsSessionInfo mirrors WTS_SESSION_INFOW.
type wtsSessionInfo struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

// wtsActive is WTSActive.
const wtsActive = 0

var procWTSEnumerateSessionsW = workerWtsapi32.NewProc("WTSEnumerateSessionsW")

// readActiveWorkerRecord returns the worker record of the active console user, falling back to the single
// active session with a logged-in user when the console has nobody logged in (RDP-only hosts). More than one
// active user keeps the fail-closed behavior: the privileged agent must not guess whose files it would expose.
func readActiveWorkerRecord() (workerSecretRecord, error) {
	rec, consoleErr := readActiveConsoleWorkerRecord()
	if consoleErr == nil {
		return rec, nil
	}
	recs, err := activeSessionWorkerRecords()
	if err != nil {
		return workerSecretRecord{}, fmt.Errorf("%v；%w", consoleErr, err)
	}
	switch len(recs) {
	case 1:
		return recs[0], nil
	case 0:
		return workerSecretRecord{}, consoleErr
	default:
		return workerSecretRecord{}, fmt.Errorf("%v；检测到 %d 个活动会话的 worker 记录，拒绝猜测", consoleErr, len(recs))
	}
}

// activeSessionWorkerRecords collects the worker records of every active session with a logged-in user.
func activeSessionWorkerRecords() ([]workerSecretRecord, error) {
	// R-P3-06: keep the enumerator's output as a typed pointer so no uintptr is converted back to unsafe.Pointer
	// (the Go unsafe rules forbid that conversion; a copied/moved value would not be tracked by the GC).
	var p *wtsSessionInfo
	var count uint32
	r1, _, e := procWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&count)))
	if r1 == 0 {
		return nil, fmt.Errorf("file worker: cannot enumerate sessions: %v", e)
	}
	if p == nil || count == 0 {
		return nil, fmt.Errorf("file worker: no session is reported")
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(p)))
	seen := make(map[string]bool)
	active := make(map[uint32]bool)
	var out []workerSecretRecord
	for _, s := range unsafe.Slice(p, int(count)) {
		if s.State != wtsActive {
			continue
		}
		active[s.SessionID] = true
		sid, profile, _, err := sessionUser(s.SessionID)
		if err != nil || seen[sid] {
			continue
		}
		seen[sid] = true
		rec, err := readWorkerRecordAt(profile, sid)
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	if len(out) > 0 {
		return out, nil
	}
	// R-P3-06 follow-up: hardened Windows builds (observed on Windows 11 25H2 build 26200) can deny
	// WTSQuerySessionInformation(WTSUserName) to session-0 callers, including LocalSystem. The enumeration
	// above still works, so locate each active user's published worker record from the ProfileList instead of
	// asking WTS for an account name. The record is bound to its profile SID and the dial path re-verifies the
	// pipe server's PID and user SID, so a planted record cannot impersonate another account.
	return workerRecordsFromProfiles(active), nil
}

// workerRecordsFromProfiles finds the worker records of the given active sessions by scanning the local user
// profiles' published records. Used when WTS refuses to resolve session user names.
func workerRecordsFromProfiles(active map[uint32]bool) []workerSecretRecord {
	if len(active) == 0 {
		return nil
	}
	seenPID := make(map[int]bool)
	var out []workerSecretRecord
	for _, p := range localUserProfiles() {
		rec, err := readWorkerRecordAt(p.profile, p.sid)
		if err != nil || !active[rec.Session] || seenPID[rec.PID] {
			continue
		}
		seenPID[rec.PID] = true
		out = append(out, rec)
	}
	return out
}

// localUserProfile is one ProfileList entry whose image directory exists on disk.
type localUserProfile struct {
	sid     string
	profile string
}

// localUserProfiles enumerates the local account profiles from the registry. Service and default profiles are
// skipped: they never publish an interactive file worker.
func localUserProfiles() []localUserProfile {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`,
		registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	out := make([]localUserProfile, 0, len(names))
	for _, sid := range names {
		if strings.HasSuffix(sid, ".bak") ||
			sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20" {
			continue
		}
		k, err := registry.OpenKey(root, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		path, _, err := k.GetStringValue("ProfileImagePath")
		k.Close()
		if err != nil || !filepath.IsAbs(path) {
			continue
		}
		if st, err := os.Stat(path); err != nil || !st.IsDir() {
			continue
		}
		out = append(out, localUserProfile{sid: sid, profile: path})
	}
	return out
}

// readActiveConsoleWorkerRecord locates the active console user's profile and reads its worker secret record.
// Failure is fail-closed: without a trusted record the agent cannot authenticate any endpoint.
func readActiveConsoleWorkerRecord() (workerSecretRecord, error) {
	sid, profile, err := activeConsoleUser()
	if err != nil {
		return workerSecretRecord{}, err
	}
	return readWorkerRecordAt(profile, sid)
}

// readWorkerRecordAt reads and validates the worker record inside one user's profile.
func readWorkerRecordAt(profile, wantSID string) (workerSecretRecord, error) {
	if !filepath.IsAbs(profile) {
		return workerSecretRecord{}, fmt.Errorf("file worker: invalid secret record")
	}
	rec, err := readWorkerRecordFile(filepath.Join(profile, "AppData", "Local", "vialync", fileWorkerSecretFileName))
	if err != nil {
		return workerSecretRecord{}, err
	}
	if rec.SID != wantSID {
		return workerSecretRecord{}, fmt.Errorf("file worker: secret record belongs to a different account")
	}
	return rec, nil
}

// readWorkerRecordFile parses one worker secret file (no account binding; callers check the SID).
func readWorkerRecordFile(path string) (workerSecretRecord, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return workerSecretRecord{}, err
	}
	if !st.Mode().IsRegular() {
		return workerSecretRecord{}, fmt.Errorf("file worker: secret path is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return workerSecretRecord{}, err
	}
	var rec workerSecretRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return workerSecretRecord{}, fmt.Errorf("file worker: bad secret record: %w", err)
	}
	if rec.Version != fileWorkerIPCVersion || rec.Pipe == "" || rec.Secret == "" {
		return workerSecretRecord{}, fmt.Errorf("%s", errFileWorkerProtocol)
	}
	if rec.PID <= 0 {
		return workerSecretRecord{}, fmt.Errorf("file worker: invalid secret record")
	}
	return rec, nil
}

// processRunsAsSID reports whether the given process's user SID matches want.
func processRunsAsSID(pid uint32, want string) bool {
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil || u.User.Sid == nil {
		return false
	}
	return u.User.Sid.String() == want
}

// sessionUser returns the SID, profile path and account name of a session with a logged-in user.
func sessionUser(session uint32) (sid string, profile string, name string, err error) {
	if session == wtsNoSession {
		return "", "", "", fmt.Errorf("file worker: no such session")
	}
	name, err = sessionUserName(session)
	if err != nil {
		return "", "", "", err
	}
	account, err := sidForAccountName(name)
	if err != nil {
		return "", "", "", err
	}
	sid = account.String()
	profile, err = profilePathForSID(sid)
	if err != nil {
		return "", "", "", err
	}
	return sid, profile, name, nil
}

// sessionUserName returns the account name logged into a WTS session (error when nobody is logged in).
func sessionUserName(session uint32) (string, error) {
	var buf *uint16
	var n uint32
	r1, _, e := procWTSQuerySessionInformationW.Call(
		0, uintptr(session), wtsUserName,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("file worker: cannot query the session user: %v", e)
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	if buf == nil || n == 0 {
		return "", fmt.Errorf("file worker: no user is logged in")
	}
	name := windows.UTF16ToString(unsafe.Slice(buf, int(n/2)))
	if name == "" {
		return "", fmt.Errorf("file worker: no user is logged in")
	}
	return name, nil
}

// activeConsoleUser returns the SID and profile path of the user on the active console session.
func activeConsoleUser() (sid string, profile string, err error) {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == wtsNoSession {
		return "", "", fmt.Errorf("file worker: no active console session")
	}
	sid, profile, _, err = sessionUser(session)
	if err != nil {
		return "", "", fmt.Errorf("file worker: no console user is logged in: %w", err)
	}
	return sid, profile, nil
}

// sidForAccountName resolves a local/domain account name to its SID.
func sidForAccountName(name string) (*windows.SID, error) {
	namep, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	var sidLen, domainLen, use uint32
	if err := windows.LookupAccountName(nil, namep, nil, &sidLen, nil, &domainLen, &use); err != nil &&
		!errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, err
	}
	if sidLen == 0 {
		return nil, fmt.Errorf("file worker: cannot resolve the SID of %q", name)
	}
	// A uint32 backing buffer keeps the SID properly aligned for its SubAuthority array.
	buf := make([]uint32, (sidLen+3)/4)
	domain := make([]uint16, domainLen)
	var domainPtr *uint16
	if domainLen > 0 {
		domainPtr = &domain[0]
	}
	sid := (*windows.SID)(unsafe.Pointer(&buf[0]))
	if err := windows.LookupAccountName(nil, namep, sid, &sidLen, domainPtr, &domainLen, &use); err != nil {
		return nil, err
	}
	return sid, nil
}

// profilePathForSID resolves HKEY_LOCAL_MACHINE\...\ProfileList\<SID>\ProfileImagePath.
func profilePathForSID(sid string) (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	path, _, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", fmt.Errorf("file worker: empty profile path for %s", sid)
	}
	return path, nil
}

// dialWorkerPipe connects to the worker's named pipe, waiting up to fileWorkerDialBudget for an instance.
func dialWorkerPipe(name string) (net.Conn, error) {
	pathp, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	const shareReadWrite = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	const sqosIdentify = windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION
	deadline := time.Now().Add(fileWorkerDialBudget)
	for {
		h, derr := windows.CreateFile(pathp, fileWorkerPipeAccess, shareReadWrite, nil,
			windows.OPEN_EXISTING, sqosIdentify|windows.FILE_FLAG_OVERLAPPED, 0)
		if derr == nil {
			return &workerPipeConn{h: h, name: name}, nil
		}
		if !errors.Is(derr, windows.ERROR_PIPE_BUSY) {
			return nil, derr
		}
		if time.Now().After(deadline) {
			return nil, derr
		}
		// WaitNamedPipeW blocks until an instance becomes available or the short timeout elapses.
		_, _, _ = workerWaitNamedPipeW.Call(uintptr(unsafe.Pointer(pathp)), 300)
	}
}
