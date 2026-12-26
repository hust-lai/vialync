//go:build windows

// link_pipe.go implements the link daemon's IPC transport as a Windows named pipe.
//
// Config.tlink daemon now runs as a SYSTEM service. Any local process could dial a
// surface that grants machine-write rights (bind/login/key rotate), so the transport
// must authenticate the CALLER, not just a shared token the CLI can read from link.info.
// A named pipe (unlike a loopback TCP socket) lets the server resolve the client's
// process → access token → well-known group memberships, which is the basis of the
// caller-SID white-list check in link.go handleIPC.
//
// The listener is implemented directly on golang.org/x/sys/windows (no winio dependency):
// go-winio does not export the server-side connection handle, so it cannot be used to
// resolve the caller SID for "write-class" operations (bindinfo/bindcommit/...). Keeping
// the handle lets us call GetNamedPipeClientProcessId → OpenProcess → OpenProcessToken →
// CheckTokenMembership against the well-known Administrators / Authenticated Users SIDs.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"go.uber.org/zap"
	"golang.org/x/sys/windows"

	"github.com/hust-lai/vialync/core/log"
)

// Unix-domain socket stubs: Windows uses the named pipe, so these are never called. They exist because
// link.go references the identifiers in the shared (non-build-tagged) code.
func newSocketListener() (net.Listener, string, error) {
	return nil, "", errors.New("此平台不支持 Unix socket")
}

func dialLinkSocket(string) (net.Conn, error) {
	return nil, errors.New("此平台不支持 Unix socket")
}

func removeLinkSocket(string) {}

// linkPipeName is the canonical name of the link daemon's named pipe (a single instance
// shared by every local CLI, unlike the old per-run TCP port). Also written into link.info
// so clients can dial it.
const linkPipeName = `\\.\pipe\vialync-link`

// linkPipeSDDL is the DACL for the named pipe. SYSTEM and the BUILT-IN ADMINISTRATORS group get full control;
// AUTHENTICATED USERS get read/write so that a normal (non-elevated) local user can run reads and connections
// (status/devices/ssh/sftp/scp/forward) without UAC — a ProxyCommand-based SSH client cannot answer a UAC
// prompt, so denying the standard user would make `vialync ssh` unusable from Termius/JuiceSSH/VS Code.
//
// Opening the pipe is not authorization: every request is checked against the caller's SID/session in the
// operation matrix (data operations for any identified local user; machine-wide writes for elevated
// administrators / SYSTEM only).
//
// The trailing SACL sets the pipe's mandatory integrity label to Medium (NW = no-write-up). Without an explicit
// label a SYSTEM-created pipe inherits the System integrity level, and a normal Medium-integrity CLI cannot open
// it even though the DACL allows it.
const linkPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)S:(ML;;NW;;;ME)"

// pipeClientAccess is the exact access mask the client requests (read/write + read attributes + read
// control + synchronize) and deliberately omits FILE_CREATE_PIPE_INSTANCE. Administrators hold
// GENERIC_ALL, which includes this mask.
const pipeClientAccess = 0x12019b

// kernel32 procedures used for named-pipe operations that golang.org/x/sys/windows does NOT
// surface (WaitNamedPipeW / PeekNamedPipeW). Resolved once lazily.
var (
	procKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procWaitNamedPipeW = procKernel32.NewProc("WaitNamedPipeW")
	procPeekNamedPipeW = procKernel32.NewProc("PeekNamedPipe")
)

// pipeMaxInstances is the number of concurrent named-pipe instances (i.e. CLI IPC
// connections that can be mid-handshake simultaneously).
const pipeMaxInstances = 32

// pipeListener is a net.Listener over the SYSTEM named pipe. Accept() completes real pipe
// connections; the caller resolves the peer SID from each connection (see pipeConn.peerInfo).
//
// Unlike a TCP socket (which buffers pending connections in the kernel backlog), a client dial on
// a named pipe FAILS with ERROR_PIPE_BUSY unless the server already has an idle instance suspended
// in ConnectNamedPipe. The old "create one instance per Accept" model left a gap while a connected
// CLI (e.g. a bind bindinfo step waiting on a Control-Plane round-trip) held the sole instance, so
// a concurrent CLI hit "All pipe instances are busy". This listener therefore pre-builds instances
// in a background loop: it continuously creates+ConnectNamedPipe()s instances and hands each
// connected handle to Accept() through a buffered channel, immediately creating a replacement, so
// there is always at least one idle instance waiting to accept a dial.
type pipeListener struct {
	path string

	mu      sync.Mutex
	closed  bool
	done    chan struct{}
	readyCh chan net.Conn
}

// newPipeListener prepares a named-pipe listener on linkPipeName and starts the pre-build loop so
// instances are already waiting by the first Accept.
func newPipeListener() (*pipeListener, error) {
	l := &pipeListener{
		path:    linkPipeName,
		done:    make(chan struct{}),
		readyCh: make(chan net.Conn, pipeMaxInstances),
	}
	go l.buildLoop()
	return l, nil
}

// buildLoop continuously creates named-pipe instances and suspends them in ConnectNamedPipe. Each
// connected client is sent to Accept() via readyCh; with a fresh instance created immediately
// afterward, a new client never has to wait for a free instance (no ERROR_PIPE_BUSY).
func (l *pipeListener) buildLoop() {
	// First instance uses FILE_FLAG_FIRST_PIPE_INSTANCE to create the named pipe; subsequent ones
	// join the existing pipe. We create them sequentially here, so instance #0 asks for FIRST.
	first := true
	var lastErrLog time.Time
	var deniedFirst int
	for {
		l.mu.Lock()
		closed := l.closed
		l.mu.Unlock()
		if closed {
			return
		}
		h, err := l.createAndConnect(first)
		if err != nil {
			// A denial while still asking for FILE_FLAG_FIRST_PIPE_INSTANCE means this name already exists but
			// we are not allowed to own it — i.e. someone else (possibly a local squatter) created the pipe.
			// NEVER downgrade to a joining instance in that case: doing so would silently attach the daemon to
			// an attacker-controlled pipe. Keep retrying with FIRST and surface it loudly.
			if first && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				deniedFirst++
				if time.Since(lastErrLog) >= 5*time.Second {
					log.Error("link: named pipe is held by another process (possible instance squatting); refusing to join it",
						zap.Error(err), zap.Int("attempts", deniedFirst))
					lastErrLog = time.Now()
				}
			} else if time.Since(lastErrLog) >= 5*time.Second {
				log.Warn("link: named-pipe instance create/connect failed", zap.Error(err))
				lastErrLog = time.Now()
			}
			select {
			case <-l.done:
				return
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		// Only a successful first creation proves WE own the pipe object; afterwards additional instances are
		// allowed to join it.
		first = false
		select {
		case l.readyCh <- &pipeConn{h: h, name: l.path}:
			// Server-accepted: loop around and pre-build the next idle instance.
		case <-l.done:
			windows.CloseHandle(h)
			return
		}
	}
}

// Accept returns the next connected client, handed off from the background build loop.
func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.readyCh:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// createAndConnect creates one named-pipe instance and blocks until a client connects to it.
// first=true marks this as the initial instance (CreateNamedPipe requires FILE_FLAG_FIRST_PIPE_INSTANCE
// on the first instance of a pipe; subsequent instances omit it).
func (l *pipeListener) createAndConnect(first bool) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(linkPipeSDDL)
	if err != nil {
		return 0, fmt.Errorf("解析管道 DACL 失败：%w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle:      0,
		SecurityDescriptor: sd,
	}
	flags := uint32(windows.PIPE_ACCESS_DUPLEX)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	handle, err := windows.CreateNamedPipe(
		windows.StringToUTF16Ptr(l.path),
		flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		pipeMaxInstances,
		0, 0, 0, sa,
	)
	if err != nil {
		return 0, err
	}
	// Block until a client connects (PIPE_WAIT). ConnectNamedPipe returns once the client has
	// connected and the handle is byte-ready.
	err = windows.ConnectNamedPipe(handle, nil)
	if err != nil && err != windows.ERROR_PIPE_CONNECTED {
		windows.CloseHandle(handle)
		return 0, err
	}
	return handle, nil
}

// Close stops the background build loop. A client already handed to Accept() is unaffected. The
// listener is for the daemon's lifetime, so this is only exercised at shutdown.
func (l *pipeListener) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	l.mu.Unlock()
	return nil
}

// Addr implements net.Listener.
func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.path) }

// pipeAddr is a minimal net.Addr for the named pipe.
type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// pipeConn wraps a named-pipe handle as a net.Conn. Read/Write go through the Windows
// device handle; Close releases it and triggers client EOF.
type pipeConn struct {
	h    windows.Handle
	name string

	closeOnce sync.Once

	// mu guards rdeadline so a reader can honor SetReadDeadline without racing a writer
	// (the link IPC is single-goroutine request/reply, but the deadline is applied on the
	// read side and the JSON decoder may set it immediately before blocking on Read).
	mu        sync.Mutex
	rdeadline time.Time
}

// Read reads from the pipe handle. When a read deadline has been set it first polls the
// pipe with PeekNamedPipe (non-blocking) and sleeps briefly until data is available or the
// deadline passes; the actual read stays a single blocking syscall.Read once bytes are
// present. With no deadline it reads directly, preserving the previous behavior.
//
// Contract note (same class as transport.SecureConn.Read): Read never returns (0, nil) for a
// non-empty b. Windows can report a successful zero-byte read — "no data" without blocking — and
// passing that through verbatim is fatal for every caller here, because both encoding/json's
// Decoder (refill → peek) and io.ReadFull treat (0, nil) as "retry" with NO bound. A client that
// connects to the pipe and then stays silent therefore turned the daemon's IPC accept path into a
// ~600K-syscalls/s, 100%-of-one-core spin (observed: vialynclink at 75% kernel time, zero writes).
// A silent read is instead polled with a short sleep, exactly like the deadline branch below.
func (c *pipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil // zero-length read has nothing to consume
	}
	c.mu.Lock()
	dl := c.rdeadline
	c.mu.Unlock()
	for {
		if dl.IsZero() {
			n, err := syscall.Read(syscall.Handle(c.h), b)
			if n > 0 || err != nil {
				return n, err
			}
			// n == 0 && err == nil: Windows reported "no data" without blocking. A CLIENT THAT HAS
			// CLOSED can also surface as (0, nil) here; without a probe we would poll forever and leak
			// this pipe instance. PeekNamedPipe reports ERROR_BROKEN_PIPE/ERROR_PIPE_NOT_CONNECTED for a
			// closed peer, which must terminate the read instead of spinning.
			var avail uint32
			r1, _, _ := procPeekNamedPipeW.Call(
				uintptr(c.h),
				0, // lpBuffer
				0, // nBufferSize
				0, // lpBytesRead
				uintptr(unsafe.Pointer(&avail)),
				0, // lpBytesLeftThisMessage
			)
			if r1 == 0 {
				if lerr := windows.GetLastError(); lerr != nil {
					if errno, ok := lerr.(syscall.Errno); ok &&
						(errno == windows.ERROR_BROKEN_PIPE || errno == windows.ERROR_PIPE_NOT_CONNECTED) {
						return 0, io.EOF
					}
					return 0, lerr
				}
				return 0, io.EOF
			}
			if avail > 0 {
				return syscall.Read(syscall.Handle(c.h), b)
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		// PeekNamedPipeW reports available bytes without consuming them, so we can avoid
		// blocking on the pipe handle until we actually have data (or the deadline hits).
		var avail uint32
		r1, _, _ := procPeekNamedPipeW.Call(
			uintptr(c.h),
			0, // lpBuffer
			0, // nBufferSize
			0, // lpBytesRead
			uintptr(unsafe.Pointer(&avail)),
			0, // lpBytesLeftThisMessage
		)
		if r1 == 0 {
			return 0, windows.GetLastError()
		}
		if avail > 0 {
			return syscall.Read(syscall.Handle(c.h), b)
		}
		if time.Now().After(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Write writes to the pipe handle.
func (c *pipeConn) Write(b []byte) (int, error) {
	return syscall.Write(syscall.Handle(c.h), b)
}

// Close closes the pipe handle.
func (c *pipeConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = windows.CloseHandle(c.h)
	})
	return err
}

// LocalAddr / RemoteAddr report the pipe address.
func (c *pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.name) }
func (c *pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.name) }

// Deadline methods. Read deadlines are honored (see pipeConn.Read); write deadlines are
// accepted but not applied (writes are tiny control-plane frames that either fit the pipe
// buffer or the RequestTimeout would have fired already).
func (c *pipeConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *pipeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdeadline = t
	c.mu.Unlock()
	return nil
}
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return nil }

// linkPeer describes the identity resolved from a connected named-pipe client.
type linkPeer struct {
	// identified is true when the caller's process token was opened and its user SID read. When false the
	// caller is unknown and every privileged operation must be refused.
	identified bool
	// admin is true when the caller's (possibly UAC-filtered) token is a member of the well-known
	// Administrators group. CheckTokenMembership ignores deny-only group entries, so a non-elevated
	// administrator token does NOT qualify.
	admin bool
	// self is true when the caller runs as the same Windows account this daemon runs as.
	self    bool
	viaPipe bool // true when the identity came from an actual named-pipe connection
}

// daemonUserSID resolves (once) the user SID of the process running this daemon, used to recognize a
// caller that is the same OS account (per-user daemon) rather than an administrator.
var (
	daemonSIDOnce sync.Once
	daemonSID     *windows.SID
	daemonSIDErr  error
)

func daemonUserSID() (*windows.SID, error) {
	daemonSIDOnce.Do(func() {
		tu, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			daemonSIDErr = err
			return
		}
		daemonSID = tu.User.Sid
	})
	return daemonSID, daemonSIDErr
}

// peerInfo resolves the identity of the process that connected this pipe, via the server-side
// handle. The caller (handleIPC operation matrix) uses it to authorize each operation.
//
// Returns viaPipe=false (with identified=false) when the connection is not an actual named pipe or the
// client token cannot be opened; there is no fallback that treats an unknown caller as trusted.
func (c *pipeConn) peerInfo() linkPeer {
	var p linkPeer
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(c.h, &pid); err != nil || pid == 0 {
		return p
	}
	p.viaPipe = true
	// Open the client process's primary token (query access only).
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		// Process already gone (CLI exited mid-request); treat as unauthenticated.
		return p
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return p
	}
	defer token.Close()

	tu, err := token.GetTokenUser()
	if err != nil || tu.User.Sid == nil {
		return p
	}
	p.identified = true
	if own, oerr := daemonUserSID(); oerr == nil && own != nil {
		p.self = windows.EqualSid(tu.User.Sid, own)
	}
	// Only an ENABLED Administrators membership counts (CheckTokenMembership honours deny-only entries), so
	// a standard user and a UAC-filtered administrator token are both rejected.
	if member, merr := tokenMemberOf(token, windows.WinBuiltinAdministratorsSid); merr == nil {
		p.admin = linkPrivileged(member)
	}
	return p
}

// platformPeerCaller resolves the identity of a named-pipe IPC caller. ok=false means the identity could
// not be established, and handleIPC must reject the connection.
func platformPeerCaller(c net.Conn) (linkCaller, bool) {
	pc, ok := c.(*pipeConn)
	if !ok {
		return linkCaller{}, false
	}
	pi := pc.peerInfo()
	if !pi.viaPipe || !pi.identified {
		return linkCaller{}, false
	}
	return linkCaller{identified: true, admin: pi.admin, self: pi.self}, true
}

// linkPrivileged is the pure authorization decision for Windows machine-write operations: only a member of
// the Administrators group is allowed. Factored out so the policy is unit-tested without an OS token.
func linkPrivileged(admin bool) bool { return admin }

// tokenMemberOf reports whether the given well-known SID is an ENABLED member of the token. A group that is
// present only as a deny-only entry (the UAC-filtered token of a non-elevated administrator) does NOT count,
// so machine-wide operations require a genuinely elevated caller.
func tokenMemberOf(token windows.Token, sidType windows.WELL_KNOWN_SID_TYPE) (bool, error) {
	target, err := windows.CreateWellKnownSid(sidType)
	if err != nil {
		return false, err
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false, err
	}
	for _, sg := range groups.AllGroups() {
		if windows.EqualSid(sg.Sid, target) {
			return sg.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0, nil
		}
	}
	return false, nil
}

// dialLinkPipe connects to the running link daemon's named pipe as a client, returning a
// net.Conn that carries the JSON IPC request/reply. OpenFile (via windows.CreateFile) with
// GENERIC_READ|GENERIC_WRITE; the pipe DACL admits SYSTEM and elevated administrators only.
func dialLinkPipe() (net.Conn, error) {
	pathp, err := windows.UTF16PtrFromString(linkPipeName)
	if err != nil {
		return nil, err
	}
	// If every server instance is momentarily busy (being dispatched to a concurrent caller or
	// being rebuilt), CreateFile fails with ERROR_PIPE_BUSY. Unlike CreateFile, WaitNamedPipeW
	// blocks until an instance becomes available (up to a timeout), then we retry once. This
	// avoids racing the listener's instance-rebuild loop.
	const (
		shareReadWrite = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
		// SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION: connect at identification level so a rogue server
		// instance can at most identify this process, never impersonate it with a full token.
		sqosIdentify      = windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION
		busyWaitTimeoutMs = 5000 // budget for blocking on WaitNamedPipeW
		retryTimeout      = 5000 * time.Millisecond
	)
	deadline := time.Now().Add(retryTimeout)
	for {
		h, err := windows.CreateFile(pathp, pipeClientAccess, shareReadWrite, nil,
			windows.OPEN_EXISTING, sqosIdentify, 0)
		if err == nil {
			return &pipeConn{h: h, name: linkPipeName}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, err
		}
		// WaitNamedPipeW blocks until an instance becomes available or nTimeOut elapses, then we
		// loop and retry CreateFile. WaitNamedPipeW is not exposed by x/sys, so call it directly.
		if time.Now().After(deadline) {
			return nil, err
		}
		r1, _, _ := procWaitNamedPipeW.Call(
			uintptr(unsafe.Pointer(pathp)),
			uintptr(busyWaitTimeoutMs),
		)
		if r1 == 0 {
			// The wait itself failed (e.g. timeout); surface the original CreateFile error.
			if time.Now().After(deadline) {
				return nil, err
			}
		}
	}
}
