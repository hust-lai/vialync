//go:build linux

// file_worker_socket_linux.go Linux transport for the user-context file worker: a Unix-domain socket.
//
// The worker runs as the logged-in user and creates the socket under that user's own runtime dir
// (/run/user/<uid>/vialync, 0700). The privileged agent runs as root and therefore CAN read/connect anything —
// so it must not simply hunt for the first socket it finds. It derives the target UID (configured roots' owner,
// the active login session, or its own account), then validates the endpoint's owner/mode and the peer's
// SO_PEERCRED before the authenticated handshake. There is no /tmp fallback and no wildcard scan (P1-04).

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hust-lai/vialync/core/log"
	"go.uber.org/zap"
)

// fileWorkerSocketName is the socket file name inside the per-user runtime dir.
const fileWorkerSocketName = "fileworker.sock"

// fileWorkerSecretName is the per-instance challenge secret published next to the socket (0600, owner-only).
const fileWorkerSecretName = "worker.secret"

// fileWorkerRuntimeDir returns the per-user runtime directory for the given uid, or "" when the standard
// /run/user/<uid> runtime root is not present (fail closed: there is no /tmp fallback any more).
var (
	linuxWorkerRuntimeRoot       = "/run/user"
	linuxWorkerCheckRuntimeOwner = checkOwnedDir
)

func fileWorkerRuntimeDir(uid int) string {
	dir := filepath.Join(linuxWorkerRuntimeRoot, strconv.Itoa(uid))
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		return filepath.Join(dir, "vialync")
	}
	return ""
}

// fileWorkerSocketPathForUser returns the socket location for the given uid's runtime dir ("" if unavailable).
func fileWorkerSocketPathForUser(uid int) string {
	dir := fileWorkerRuntimeDir(uid)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, fileWorkerSocketName)
}

// fileWorkerSecretPathForUser returns the challenge-secret location for the given uid.
func fileWorkerSecretPathForUser(uid int) string {
	dir := fileWorkerRuntimeDir(uid)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, fileWorkerSecretName)
}

// fileWorkerSocketPath returns where THIS process should create the socket.
func fileWorkerSocketPath() (string, error) {
	uid := os.Getuid()
	var dir string
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" && strings.HasPrefix(xdg, filepath.Join("/run/user", strconv.Itoa(uid))) {
		dir = filepath.Join(xdg, "vialync")
	} else {
		dir = fileWorkerRuntimeDir(uid)
	}
	if dir == "" {
		return "", fmt.Errorf("no per-user runtime directory for uid %d (/run/user/%d missing)", uid, uid)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	// Tighten a legacy 0755 runtime dir (created by an older worker) before publishing the endpoint/secret.
	if err := os.Chmod(dir, 0700); err != nil {
		return "", err
	}
	// The socket directory must belong to this user and be owner-only: the secret and the endpoint live here.
	if err := checkOwnedDir(dir, uid); err != nil {
		return "", err
	}
	return filepath.Join(dir, fileWorkerSocketName), nil
}

// checkOwnedDir verifies dir is a real directory owned by uid with no group/other permission bits.
func checkOwnedDir(dir string, uid int) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a real directory", dir)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != uid {
		return fmt.Errorf("%s is not owned by uid %d", dir, uid)
	}
	if st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s is accessible by group/other (mode %04o)", dir, st.Mode().Perm())
	}
	return nil
}

// workerSelfIdentity reports this worker's OS identity for the challenge transcript.
func workerSelfIdentity() workerPeerIdentity {
	return workerPeerIdentity{UID: os.Getuid(), PID: os.Getpid()}
}

func listenFileWorker() (net.Listener, string, []byte, error) {
	p, err := fileWorkerSocketPath()
	if err != nil {
		return nil, "", nil, err
	}
	// A stale socket from a crashed worker would make Listen fail with "address already in use".
	_ = os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, p, nil, err
	}
	// Restrict the socket to this user; the directory is already 0700.
	if err := os.Chmod(p, 0600); err != nil {
		_ = ln.Close()
		_ = os.Remove(p)
		return nil, p, nil, err
	}
	secret, err := publishWorkerSecret(filepath.Join(filepath.Dir(p), fileWorkerSecretName))
	if err != nil {
		_ = ln.Close()
		_ = os.Remove(p)
		return nil, p, nil, err
	}
	return ln, p, secret, nil
}

// publishWorkerSecret generates the per-instance secret and writes it owner-only next to the socket. A failure
// is fatal for the worker: without a published secret the agent cannot authenticate it, and starting anyway
// would reintroduce an unauthenticated endpoint.
func publishWorkerSecret(path string) ([]byte, error) {
	b := make([]byte, fileWorkerSecretLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".worker-secret-*")
	if err != nil {
		return nil, err
	}
	name := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(name)
		return nil, err
	}
	if _, err := tmp.WriteString(hex.EncodeToString(b)); err != nil {
		tmp.Close()
		os.Remove(name)
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return nil, err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	return b, nil
}

// activeDesktopUID returns the deterministic primary active ordinary-user UID. Despite its
// historical name, active text sessions are accepted when no graphical session is available;
// actual tray launch still verifies a display environment. logind errors fail closed (0,false).
func activeDesktopUID() (int, bool) {
	sessions, err := loginActivity(context.Background())
	if err != nil {
		return 0, false
	}
	return PrimaryActiveUID(sessions)
}

// validateWorkerEndpoint rejects an endpoint that is not a real socket owned by uid inside an owner-only dir.
func validateWorkerEndpoint(dir, sock string, uid int) error {
	if err := checkOwnedDir(dir, uid); err != nil {
		return err
	}
	st, err := os.Lstat(sock)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a socket", sock)
	}
	if st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s is accessible by group/other (mode %04o)", sock, st.Mode().Perm())
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != uid {
		return fmt.Errorf("%s is not owned by uid %d", sock, uid)
	}
	return nil
}

// readWorkerSecret reads and validates the per-instance secret file (regular, owned by uid, owner-only).
func readWorkerSecret(path string, uid int) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%s is accessible by group/other (mode %04o)", path, st.Mode().Perm())
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != uid {
		return nil, fmt.Errorf("%s is not owned by uid %d", path, uid)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, derr := hex.DecodeString(strings.TrimSpace(string(data)))
	if derr != nil || len(raw) != fileWorkerSecretLen {
		return nil, fmt.Errorf("%s does not contain a valid worker secret", path)
	}
	return raw, nil
}

// unixPeerCred reads the connected peer's uid/pid from SO_PEERCRED.
func unixPeerCred(c net.Conn) (uid uint32, pid int, ok bool) {
	uc, isUnix := c.(*net.UnixConn)
	if !isUnix {
		return 0, 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, false
	}
	if cerr != nil || cred == nil {
		return 0, 0, false
	}
	return cred.Uid, int(cred.Pid), true
}

// dialFileWorkerConn is retained for the tray liveness path and legacy single-target callers.
// File sessions use dialLinuxRoutedWorkers so roots can span multiple active UIDs.
func dialFileWorkerConn(roots []*fileRoot) (net.Conn, *workerAuth, error) {
	uid, ok := activeDesktopUID()
	if !ok {
		return nil, nil, fmt.Errorf("file worker: no active login user")
	}
	return dialFileWorkerUIDs([]int{uid})
}

// dialLinuxWorkerForRoots performs one authenticated UID-specific handshake.
func dialLinuxWorkerForRoots(uid int, roots []*fileRoot, svc *fileService) (routedFileOps, []*fileRoot, error) {
	conn, auth, err := dialLinuxWorkerUIDWithStart(uid)
	if err != nil {
		return nil, nil, err
	}
	ops, served, err := newWorkerFileOpsWithPolicy(conn, auth, uid, roots, svc.roots, svc.trashDisabled,
		svc.deny.entries(), svc.allowAnyWrite, svc.readRate)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return ops, served, nil
}

// dialPrivilegedFileWorker is the Linux entry point used by bindReadOps.
func dialPrivilegedFileWorker(svc *fileService) ([]*fileRoot, fileOps, error) {
	routed, served, err := dialLinuxRoutedWorkers(svc)
	if err != nil {
		return nil, nil, err
	}
	return served, routed, nil
}

// dialLinuxRoutedWorkers resolves current logind activity and connects each root owner separately.
func dialLinuxRoutedWorkers(svc *fileService) (*linuxRoutedOps, []*fileRoot, error) {
	sessions, err := loginActivity(context.Background())
	if err != nil {
		return nil, nil, fmt.Errorf("file worker: cannot confirm active login sessions: %w", err)
	}
	primary, _ := PrimaryActiveUID(sessions)
	groups, unresolved := routeRootsForUIDs(svc.roots, sessions, primary)
	if len(unresolved) > 0 {
		log.Info("file worker: roots without an active owning account were not routed",
			zap.Int("count", len(unresolved)))
	}
	return connectLinuxWorkers(groups, func(uid int, roots []*fileRoot) (routedFileOps, []*fileRoot, error) {
		return dialLinuxWorkerForRoots(uid, roots, svc)
	})
}

// dialOwnFileWorker dials only this process's own account worker (the tray's liveness probe).
func dialOwnFileWorker() (net.Conn, *workerAuth, error) {
	return dialFileWorkerUIDs([]int{os.Getuid()})
}

// dialFileWorkerUIDs dials the worker of the first precisely-validated target account and returns the challenge
// secret plus the identity the OS reported for the endpoint's server side.
func dialFileWorkerUIDs(targets []int) (net.Conn, *workerAuth, error) {
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("file worker: no target account could be determined")
	}
	var lastErr error = fmt.Errorf("file worker socket not found")
	for _, uid := range targets {
		dir := fileWorkerRuntimeDir(uid)
		if dir == "" {
			continue
		}
		sock := filepath.Join(dir, fileWorkerSocketName)
		if err := validateWorkerEndpoint(dir, sock, uid); err != nil {
			lastErr = err
			continue
		}
		secret, err := readWorkerSecret(filepath.Join(dir, fileWorkerSecretName), uid)
		if err != nil {
			lastErr = err
			continue
		}
		conn, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		peerUID, peerPID, ok := unixPeerCred(conn)
		if !ok || int(peerUID) != uid {
			_ = conn.Close()
			lastErr = fmt.Errorf("%s: peer identity does not match uid %d", sock, uid)
			continue
		}
		return conn, &workerAuth{
			secret:        secret,
			endpoint:      sock,
			expect:        workerPeerIdentity{UID: uid, PID: peerPID},
			checkIdentity: true,
		}, nil
	}
	return nil, nil, lastErr
}

const (
	linuxWorkerStartCooldown = 30 * time.Second
	linuxWorkerStartWait     = 5 * time.Second
)

var (
	linuxWorkerStartMu    sync.Mutex
	linuxWorkerStartCond  = sync.NewCond(&linuxWorkerStartMu)
	linuxWorkerStarting   = make(map[int]bool)
	linuxWorkerLastStart  = make(map[int]time.Time)
	linuxWorkerProcessMu  sync.Mutex
	linuxWorkerProcesses  = make(map[int]*exec.Cmd)
	linuxWorkerExecutable = os.Executable
	linuxWorkerLookupUser = user.LookupId
	linuxWorkerDial       = dialFileWorkerUIDs
	linuxWorkerStart      = startLinuxWorkerForUID
	linuxWorkerCanStart   = workerStartMayRepair
	linuxWorkerFileUID    = func(info os.FileInfo) (int, bool) {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, false
		}
		return int(st.Uid), true
	}
	linuxWorkerIsRoot       = func() bool { return os.Geteuid() == 0 }
	linuxWorkerStartProcess = func(cmd *exec.Cmd) error { return cmd.Start() }
	linuxWorkerStartThread  = func(cmd *exec.Cmd, uid, gid int, groups []uint32) {
		cmd.SysProcAttr.Credential = &syscall.Credential{
			Uid: uint32(uid), Gid: uint32(gid), Groups: groups,
		}
	}
)

// dialLinuxWorkerUIDWithStart handles a headless/SSH login whose tray is not running. The UID has already been
// accepted by routeRootsForUIDs, so this cannot create a session for an arbitrary owner. Only a missing endpoint
// or a stale socket with ECONNREFUSED may trigger a start; validation/authentication failures are evidence of
// a broken or hostile endpoint and must not be masked by killing/restarting it.
func dialLinuxWorkerUIDWithStart(uid int) (net.Conn, *workerAuth, error) {
	conn, auth, err := linuxWorkerDial([]int{uid})
	if err == nil || !linuxWorkerCanStart(uid, err) {
		return conn, auth, err
	}
	if startErr := linuxWorkerStart(uid); startErr != nil {
		return nil, nil, errors.Join(err, startErr)
	}
	deadline := time.Now().Add(linuxWorkerStartWait)
	for {
		conn, auth, err = linuxWorkerDial([]int{uid})
		if err == nil {
			return conn, auth, nil
		}
		if time.Now().After(deadline) || !linuxWorkerCanStart(uid, err) {
			return nil, nil, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// workerStartMayRepair is intentionally conservative. dialFileWorkerUIDs currently collapses per-UID errors
// into one value; inspect the actual endpoint state before allowing a start so permission/ownership/peer
// mismatches never reach the spawn path.
func workerStartMayRepair(uid int, dialErr error) bool {
	if !linuxWorkerIsRoot() || uid <= 0 || fileWorkerRuntimeDir(uid) == "" {
		return false
	}
	parent := filepath.Join(linuxWorkerRuntimeRoot, strconv.Itoa(uid))
	if err := linuxWorkerCheckRuntimeOwner(parent, uid); err != nil {
		return false
	}
	dir := fileWorkerRuntimeDir(uid)
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 ||
		st.Mode().Perm()&0077 != 0 {
		return false
	}
	sock := filepath.Join(dir, fileWorkerSocketName)
	socketExists := false
	if st, err := os.Lstat(sock); err == nil {
		if owner, ok := linuxWorkerFileUID(st); !ok || owner != uid ||
			st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0077 != 0 {
			return false
		}
		socketExists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	secret := filepath.Join(dir, fileWorkerSecretName)
	if st, err := os.Lstat(secret); err == nil {
		if owner, ok := linuxWorkerFileUID(st); !ok || owner != uid ||
			!st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return false
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	if !socketExists {
		return true
	}
	// A socket exists. Restarting is useful only for a stale entry with no listener. Dial once directly;
	// any other error (including timeout or permission denial) is not treated as stale.
	conn, err := net.DialTimeout("unix", sock, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		// The endpoint accepts connections but the prior validated dial failed (peer/secret/etc.).
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func startLinuxWorkerForUID(uid int) error {
	now := time.Now()
	linuxWorkerStartMu.Lock()
	for linuxWorkerStarting[uid] {
		linuxWorkerStartCond.Wait()
	}
	if last := linuxWorkerLastStart[uid]; !last.IsZero() && now.Sub(last) < linuxWorkerStartCooldown {
		linuxWorkerStartMu.Unlock()
		return fmt.Errorf("file worker uid %d start cooldown active", uid)
	}
	linuxWorkerLastStart[uid] = now
	linuxWorkerStarting[uid] = true
	linuxWorkerStartMu.Unlock()
	defer func() {
		linuxWorkerStartMu.Lock()
		delete(linuxWorkerStarting, uid)
		linuxWorkerStartCond.Broadcast()
		linuxWorkerStartMu.Unlock()
	}()

	exe, err := linuxWorkerExecutable()
	if err != nil {
		return err
	}
	u, err := linuxWorkerLookupUser(strconv.Itoa(uid))
	if err != nil {
		return fmt.Errorf("lookup uid %d: %w", uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	var groups []uint32
	if gids, err := u.GroupIds(); err == nil {
		for _, gidText := range gids {
			if parsed, err := strconv.ParseUint(gidText, 10, 32); err == nil {
				groups = append(groups, uint32(parsed))
			}
		}
	}
	cmd := exec.Command(exe, "file-worker")
	cmd.Env = []string{
		"HOME=" + u.HomeDir,
		"USER=" + u.Username,
		"LOGNAME=" + u.Username,
		"SHELL=/bin/sh",
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"XDG_RUNTIME_DIR=" + filepath.Join(linuxWorkerRuntimeRoot, strconv.Itoa(uid)),
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	linuxWorkerStartThread(cmd, uid, gid, groups)
	if err := linuxWorkerStartProcess(cmd); err != nil {
		return fmt.Errorf("start uid %d worker: %w", uid, err)
	}
	linuxWorkerProcessMu.Lock()
	linuxWorkerProcesses[uid] = cmd
	linuxWorkerProcessMu.Unlock()
	go func() {
		_ = cmd.Wait()
		linuxWorkerProcessMu.Lock()
		if linuxWorkerProcesses[uid] == cmd {
			delete(linuxWorkerProcesses, uid)
		}
		linuxWorkerProcessMu.Unlock()
	}()
	log.Info("file worker: started on demand for eligible login", zap.Int("uid", uid), zap.Int("pid", cmd.Process.Pid))
	return nil
}
