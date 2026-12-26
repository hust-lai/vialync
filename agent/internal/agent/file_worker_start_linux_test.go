//go:build linux

package agent

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func withLinuxWorkerTestGlobals(t *testing.T) {
	t.Helper()
	oldRoot := linuxWorkerRuntimeRoot
	oldRootCheck := linuxWorkerCheckRuntimeOwner
	oldIsRoot := linuxWorkerIsRoot
	oldExecutable := linuxWorkerExecutable
	oldLookup := linuxWorkerLookupUser
	oldThread := linuxWorkerStartThread
	oldDial := linuxWorkerDial
	oldStart := linuxWorkerStart
	oldCanStart := linuxWorkerCanStart
	oldFileUID := linuxWorkerFileUID
	oldStartProcess := linuxWorkerStartProcess
	oldLastStart := linuxWorkerLastStart
	linuxWorkerRuntimeRoot = t.TempDir()
	linuxWorkerCheckRuntimeOwner = func(string, int) error { return nil }
	linuxWorkerIsRoot = func() bool { return true }
	linuxWorkerLastStart = make(map[int]time.Time)
	t.Cleanup(func() {
		linuxWorkerRuntimeRoot = oldRoot
		linuxWorkerCheckRuntimeOwner = oldRootCheck
		linuxWorkerIsRoot = oldIsRoot
		linuxWorkerExecutable = oldExecutable
		linuxWorkerLookupUser = oldLookup
		linuxWorkerStartThread = oldThread
		linuxWorkerDial = oldDial
		linuxWorkerStart = oldStart
		linuxWorkerCanStart = oldCanStart
		linuxWorkerFileUID = oldFileUID
		linuxWorkerStartProcess = oldStartProcess
		linuxWorkerLastStart = oldLastStart
	})
}

func makeWorkerRuntimeDir(t *testing.T, uid int, mode os.FileMode) string {
	t.Helper()
	base := filepath.Join(linuxWorkerRuntimeRoot, strconv.Itoa(uid))
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "vialync")
	if err := os.MkdirAll(dir, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestWorkerStartMayRepairOnlyMissingOrStaleEndpoint(t *testing.T) {
	withLinuxWorkerTestGlobals(t)
	const uid = 1000
	dir := makeWorkerRuntimeDir(t, uid, 0700)

	if !workerStartMayRepair(uid, os.ErrNotExist) {
		t.Fatal("missing socket/secret should allow a one-time start")
	}
	if workerStartMayRepair(0, os.ErrNotExist) {
		t.Fatal("root UID must never be auto-spawned through this path")
	}

	sockPath := filepath.Join(dir, fileWorkerSocketName)
	if err := os.WriteFile(sockPath, []byte("not a socket"), 0600); err != nil {
		t.Fatal(err)
	}
	if workerStartMayRepair(uid, errors.New("invalid socket")) {
		t.Fatal("regular file at socket path must not be restarted over")
	}
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, fileWorkerSecretName), []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if workerStartMayRepair(uid, errors.New("bad secret permissions")) {
		t.Fatal("invalid secret permissions must not trigger spawn")
	}
	if err := os.Remove(filepath.Join(dir, fileWorkerSecretName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if workerStartMayRepair(uid, os.ErrNotExist) {
		t.Fatal("group/other-accessible runtime dir must fail closed")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	linuxWorkerCheckRuntimeOwner = func(string, int) error { return errors.New("uid mismatch") }
	if workerStartMayRepair(uid, os.ErrNotExist) {
		t.Fatal("parent runtime UID mismatch must fail closed")
	}
	linuxWorkerCheckRuntimeOwner = checkOwnedDir
	if err := os.RemoveAll(filepath.Join(linuxWorkerRuntimeRoot, strconv.Itoa(uid))); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(linuxWorkerRuntimeRoot, "1001")); err != nil {
		t.Fatal(err)
	}
	if workerStartMayRepair(1001, os.ErrNotExist) {
		t.Fatal("symlinked runtime root must not be trusted")
	}
	linuxWorkerIsRoot = func() bool { return false }
	if workerStartMayRepair(uid, os.ErrNotExist) {
		t.Fatal("non-root agent must not spawn another UID worker")
	}
}

func TestWorkerStartMayRepairStaleSocketRefused(t *testing.T) {
	withLinuxWorkerTestGlobals(t)
	// The real parent-directory ownership check requires root when this unit runs as UID 1000;
	// this test isolates stale-socket classification, while ownership rejection is covered above.
	linuxWorkerCheckRuntimeOwner = func(string, int) error { return nil }
	uid := os.Getuid()
	dir := makeWorkerRuntimeDir(t, uid, 0700)
	sockPath := filepath.Join(dir, fileWorkerSocketName)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	// Closing a Unix listener removes the test path; recreate an unconnected socket node to model
	// a crashed worker's stale endpoint without starting another process.
	if err := syscall.Mknod(sockPath, syscall.S_IFSOCK|0600, 0); err != nil {
		t.Fatal(err)
	}
	if !workerStartMayRepair(uid, syscall.ECONNREFUSED) {
		st, statErr := os.Lstat(sockPath)
		owner, ownerOK := linuxWorkerFileUID(st)
		probe, dialErr := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if probe != nil {
			_ = probe.Close()
		}
		t.Fatalf("stale socket should be replaceable: stat=%v err=%v owner=%d/%v dial=%T %#v refused=%v", st.Mode(), statErr, owner, ownerOK, dialErr, dialErr, errors.Is(dialErr, syscall.ECONNREFUSED))
	}
	if err := os.Remove(sockPath); err != nil {
		t.Fatal(err)
	}
	active, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	if err := os.Chmod(sockPath, 0600); err != nil {
		t.Fatal(err)
	}
	if workerStartMayRepair(uid, errors.New("secret mismatch")) {
		t.Fatal("listening socket with failed authentication must not be restarted")
	}
}

func TestDialLinuxWorkerUIDWithStartSpawnsOnlyEligibleTarget(t *testing.T) {
	withLinuxWorkerTestGlobals(t)
	const uid = 1000
	makeWorkerRuntimeDir(t, uid, 0700)
	var starts []int
	linuxWorkerCanStart = func(int, error) bool { return true }
	linuxWorkerStart = func(target int) error {
		starts = append(starts, target)
		return nil
	}
	calls := 0
	linuxWorkerCanStart = func(int, error) bool { return calls < 3 }
	linuxWorkerDial = func(targets []int) (net.Conn, *workerAuth, error) {
		if len(targets) != 1 || targets[0] != uid {
			t.Fatalf("dial targets=%v", targets)
		}
		calls++
		if calls < 3 {
			return nil, nil, syscall.ECONNREFUSED
		}
		server, client := net.Pipe()
		_ = server.Close()
		return client, &workerAuth{}, nil
	}
	conn, _, err := dialLinuxWorkerUIDWithStart(uid)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if len(starts) != 1 || starts[0] != uid || calls != 3 {
		t.Fatalf("starts=%v calls=%d, want one start and two retries", starts, calls)
	}

	calls = 0
	before := len(starts)
	linuxWorkerCanStart = func(int, error) bool { return false }
	linuxWorkerDial = func([]int) (net.Conn, *workerAuth, error) {
		calls++
		return nil, nil, errors.New("HMAC mismatch")
	}
	if _, _, err := dialLinuxWorkerUIDWithStart(uid); err == nil {
		t.Fatal("HMAC failure unexpectedly succeeded")
	}
	if len(starts) != before || calls != 1 {
		t.Fatalf("authentication failure caused restart: starts=%v calls=%d", starts, calls)
	}
}

func TestStartLinuxWorkerForUIDCredentialEnvironmentAndCooldown(t *testing.T) {
	withLinuxWorkerTestGlobals(t)
	const uid = 1000
	linuxWorkerExecutable = func() (string, error) { return "/usr/local/bin/vialync", nil }
	linuxWorkerLookupUser = func(id string) (*user.User, error) {
		return &user.User{Uid: id, Gid: "1000", Username: "alice", HomeDir: "/home/alice"}, nil
	}
	var credential *syscall.Credential
	var env []string
	linuxWorkerStartThread = func(cmd *exec.Cmd, uid, gid int, groups []uint32) {
		credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}
		env = append([]string(nil), cmd.Env...)
	}
	linuxWorkerStartProcess = func(cmd *exec.Cmd) error { return errors.New("exec test blocked") }
	err := startLinuxWorkerForUID(uid)
	if err == nil || !strings.Contains(err.Error(), "exec test blocked") {
		t.Fatalf("start err=%v", err)
	}
	if credential == nil || credential.Uid != uid || credential.Gid != uid {
		t.Fatalf("credential=%+v", credential)
	}
	for _, want := range []string{"HOME=/home/alice", "USER=alice", "XDG_RUNTIME_DIR=" + linuxWorkerRuntimeRoot + "/1000"} {
		found := false
		for _, entry := range env {
			if entry == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("environment %v missing %q", env, want)
		}
	}
	for _, entry := range env {
		if strings.HasPrefix(entry, "DBUS_SESSION_BUS_ADDRESS=") || strings.HasPrefix(entry, "DISPLAY=") {
			t.Fatalf("headless worker inherited graphical variable: %s", entry)
		}
	}
	if err := startLinuxWorkerForUID(uid); err == nil || !strings.Contains(err.Error(), "cooldown") {
		t.Fatalf("second start err=%v, want cooldown", err)
	}
}
