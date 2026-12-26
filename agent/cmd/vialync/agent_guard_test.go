package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func isolateAgentPIDDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// Force per-user layout and isolate its home so tests never touch the real machine config dir.
	t.Setenv("VIALYNC_DATA_DIR", dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	cfgDir := filepath.Join(dir, ".vialync")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatalf("mkdir %s: %v", cfgDir, err)
	}
	return cfgDir
}

func TestIsVialyncAgentArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{"service up", []string{"/usr/local/bin/vialync", "up", "--tunnel=:8443"}, true},
		{"agent alias", []string{"C:\\Program Files\\Vialync\\vialync.exe", "agent"}, true},
		{"uppercase subcommand", []string{"/usr/local/bin/vialync", "UP"}, true},
		{"tray companion", []string{"/usr/local/bin/vialync", "tray"}, false},
		{"link companion", []string{"/usr/local/bin/vialync", "link", "--service"}, false},
		{"test binary flag", []string{"/tmp/vialync.test", "-test.run=TestX"}, false},
		{"unrelated command mentioning vialync", []string{"/usr/bin/python3", "vialync"}, false},
		{"missing subcommand", []string{"/usr/local/bin/vialync"}, false},
		{"empty", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isVialyncAgentArgs(tc.args); got != tc.want {
				t.Fatalf("isVialyncAgentArgs(%q) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

// TestAgentGuardHelperProcess is a sleeping child process used to model a live non-agent process
// that reused the PID recorded in a stale agent.pid. It blocks when the helper env var is set.
func TestAgentGuardHelperProcess(t *testing.T) {
	if os.Getenv("VIALYNC_AGENT_GUARD_HELPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
}

func startNonAgentChild(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestAgentGuardHelperProcess")
	cmd.Env = append(os.Environ(), "VIALYNC_AGENT_GUARD_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return cmd.Process.Pid
}

// TestStaleAgentPIDReusedByNonAgentIsIgnored reproduces the field failure: agent.pid holds a PID
// that is alive but belongs to a non-agent process (PID reuse). The old guard treated that as
// "another vialync agent is running" and fatal-looped forever; it must now ignore and clear it.
func TestStaleAgentPIDReusedByNonAgentIsIgnored(t *testing.T) {
	cfgDir := isolateAgentPIDDir(t)
	pid := startNonAgentChild(t)
	pidPath := filepath.Join(cfgDir, "agent.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(pid)), 0600); err != nil {
		t.Fatalf("write stale pid: %v", err)
	}
	if !pidAlive(pid) {
		t.Fatal("test expects the helper process to be alive")
	}
	if agentPIDFileShowsLiveAgent() {
		t.Fatal("a live non-agent PID in agent.pid must not block startup")
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("stale agent.pid should be removed, stat err=%v", err)
	}
}

func TestStaleAgentPIDSelfPIDIsCleared(t *testing.T) {
	cfgDir := isolateAgentPIDDir(t)
	pidPath := filepath.Join(cfgDir, "agent.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatalf("write stale pid: %v", err)
	}
	if agentPIDFileShowsLiveAgent() {
		t.Fatal("our own PID in a stale agent.pid must not be treated as another agent")
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("stale self-PID agent.pid should be removed, stat err=%v", err)
	}
}

func TestDeadAgentPIDIsNotTreatedAsAgent(t *testing.T) {
	cfgDir := isolateAgentPIDDir(t)
	deadPID := 1<<30 - 1 // well above Linux pid_max / a non-existent Windows PID
	pidPath := filepath.Join(cfgDir, "agent.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(deadPID)), 0600); err != nil {
		t.Fatalf("write stale pid: %v", err)
	}
	if agentPIDFileShowsLiveAgent() {
		t.Fatal("a dead PID in agent.pid must not block startup")
	}
}

func TestWriteAgentPIDOverwritesStaleFile(t *testing.T) {
	cfgDir := isolateAgentPIDDir(t)
	pidPath := filepath.Join(cfgDir, "agent.pid")
	if err := os.WriteFile(pidPath, []byte("1213"), 0600); err != nil {
		t.Fatalf("write stale pid: %v", err)
	}
	if err := writeAgentPID(); err != nil {
		t.Fatalf("writeAgentPID: %v", err)
	}
	got, err := readAgentPID()
	if err != nil {
		t.Fatalf("readAgentPID: %v", err)
	}
	if got != os.Getpid() {
		t.Fatalf("agent.pid = %d, want current pid %d", got, os.Getpid())
	}
}
