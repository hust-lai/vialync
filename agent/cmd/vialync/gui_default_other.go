//go:build !windows

// gui_default_other.go Non-Windows stubs: bare `vialync` keeps printing help (no lightweight-install entry),
// plus root-managed-agent detection/elevation for read-only status queries.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/transport"
)

// runWindowsDefault is only meaningful on Windows (double-click lightweight install); elsewhere return false
// so the root command falls back to printing help.
func runWindowsDefault() bool { return false }

// waitForAnyKey is Windows-only; elsewhere uninstall stops in a normal interactive terminal that already
// stays open, so it's a no-op.
func waitForAnyKey() {}

// elevateMachineWrite is a no-op off-Windows: config/data live under the invoking user's own home
// (~/.vialync) with no %ProgramData% RX-lock, so a normal user already owns their writes and must NOT be asked
// to elevate (that would be an unnecessary sudo/UAC prompt).
func elevateMachineWrite() {}

// stripPasswordStdinOnElevate only has effect on Windows (where login re-execs elevated and loses the pipe);
// kept here so auth.go compiles on every platform.
var stripPasswordStdinOnElevate bool

// stopTrayCompanion is Windows-only (no tray PID mechanism elsewhere).
func stopTrayCompanion() bool { return false }

// processAliveOnWindows is Windows-only; elsewhere os.FindProcess + signal(0) already validates liveness
// (see pidAlive), so this is a stub for cross-platform compilation.
func processAliveOnWindows(int) bool { return false }

// cleanupStableInstall is Windows-only (no managed stable install elsewhere).
func cleanupStableInstall(string) {}

// newInstallCmd on non-Windows: there is no lightweight stable-dir install like Windows; the supported
// install path is the official one-line installer (scripts/install.sh). Point the user to it.
func newInstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "install",
		Short: "在本机安装 vialync",
		Long:  "在 Linux/macOS 上，使用官方一行安装脚本（scripts/install.sh）安装 vialync。",
		Args:  cobra.NoArgs,
		Run: func(_ *cobra.Command, _ []string) {
			statusf("在 Linux/macOS 上，请通过官方安装脚本安装 vialync：")
			statusf("  curl -fsSL --compressed https://download.vialync.cn/install.sh | sudo bash")
		},
	}
}

// rootManagedAgent reports whether this host's agent identity lives under root's home while the current
// invocation is a non-root user (the agent was installed root-managed, e.g. the NAS fallback where the
// system account has no /etc/passwd home).
//
// The key discriminator is WHICH USER the vialyncd service runs as, never merely "the service is active":
// a per-user agent (install.sh User=<user>) also runs under vialyncd, and elevating that would make the
// agent re-exec itself via sudo (no terminal under systemd → "A terminal is required to authenticate" →
// infinite restart). So elevation is triggered only when the identity lives under root's home and the
// caller is not the agent's own per-user user.
func rootManagedAgent() bool {
	if os.Geteuid() == 0 {
		return false // running as root: our own home already is the managed identity
	}

	// Linux system-level single-identity mode: the agent runs as a root systemd service and all machine data
	// (config, identity, logs) live under a root-owned /var/lib/vialync shared by the service and every CLI, so
	// the whole machine is ONE managed identity. A non-root CLI must act on it via sudo, exactly like the NAS
	// root-owned fallback below. macOS never takes this path (it keeps the per-user layout).
	if runtime.GOOS == "linux" && linuxSystemRootManaged() {
		return true
	}

	svcUser := systemdServiceUser("vialyncd") // "" = not a systemd service / default (root)
	cur := strings.TrimSpace(currentUserName())

	// Per-user agent: the service runs as this same non-root user → this IS the user's own agent; never elevate.
	if cur != "" && cur != "root" && svcUser != "" && svcUser != "root" && svcUser == cur {
		return false
	}

	// Root-managed: the identity actually lives under root's home.
	if rootConfigHasDeviceID() {
		return true
	}
	// Final hint for a headless/root-managed host where /root is not readable by the caller: the vialyncd
	// service is active and is not the caller's own per-user service.
	if svcUser == "" || svcUser == "root" {
		if systemdServiceActive("vialyncd") {
			return true
		}
	}
	return false
}

// systemdServiceUser returns the User the given systemd unit runs as ("" = default/root or not a unit).
func systemdServiceUser(name string) string {
	out, err := exec.Command("systemctl", "show", "--property=User", "--value", name).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// rootConfigHasDeviceID reports whether root's home holds a vialync config carrying a device identity.
func rootConfigHasDeviceID() bool {
	for _, home := range []string{"/root", "/var/root"} {
		data, err := os.ReadFile(filepath.Join(home, ".vialync", "config.yaml"))
		if err != nil {
			continue
		}
		var c config.Config
		if yaml.Unmarshal(data, &c) == nil && strings.TrimSpace(c.DeviceID) != "" {
			return true
		}
	}
	return false
}

// linuxSystemRootManaged reports whether this Linux host is actually managed as the system-level single-identity
// agent — i.e. a root-owned system data root (/var/lib/vialync) that the root vialyncd service uses already
// holds a machine identity, so a non-root CLI must operate on it via sudo. An explicit VIALYNC_DATA_DIR override
// defers the layout to the caller (only used for local testing), in which case we don't assume system management.
func linuxSystemRootManaged() bool {
	if os.Getenv("VIALYNC_DATA_DIR") != "" {
		return false
	}
	// The system root holds a DeviceID in its config, or gets created with a machine identity (agent started at
	// least once), signalling a root-owned install. Fall back to "root user service active" for a headless host
	// where the config isn't yet readable by the caller. Use the non-creating root so detection never writes.
	root, err := transport.MachineDataRoot()
	if err != nil {
		if systemdServiceActive("vialyncd") {
			return true
		}
		return false
	}
	if _, err := os.Stat(filepath.Join(root, "config", "config.yaml")); err == nil {
		return true
	}
	if systemdServiceActive("vialyncd") {
		return true
	}
	return false
}

// isWindowsAdmin is Windows-only (UAC elevation token check). Off-Windows it is never consulted
// (the only caller is guarded by runtime.GOOS == "windows"); it exists so cross-platform code compiles.
func isWindowsAdmin() bool { return false }

// isSuperuser reports whether the current process runs with the machine's privileged (root/admin) identity,
// i.e. it can already read the machine-level identity directly. Cross-platform wrapper so shared code
// (e.g. controller dial delegation) can branch without a Windows/Unix split.
func isSuperuser() bool { return os.Geteuid() == 0 }

// shouldElevateToRoot reports whether the current subcommand should be re-executed as root. On a
// root-managed (Linux system-level) host the whole local identity (config, Access Key, agent PID) is owned by
// the root agent service, so commands that WRITE to it — login/bind/rename/down/up/key/authorize/... — must
// re-run via sudo; a non-root user can't write the root-owned config and would otherwise fail confusingly.
// Read-only commands (devices/info/status/doctor/ssh/sftp/scp/forward/sessions/who) run as the invoking user
// when the config is world-readable (config_readable=on), or else re-exec via sudo (config stays root-only).
// help/version/completion and the bare "vialync" help path never elevate. `tray` NEVER elevates: it is a
// graphical desktop process that must run as the invoking desktop user — a root tray has no desktop session
// bus (root is not a desktop user), so it cannot register an icon. If the desktop user needs the tray to reach
// root-owned data, that is handled by world-readable config / the su-spawned script, not by elevating the tray.
func shouldElevateToRoot(cmd *cobra.Command) bool {
	if cmd.Parent() == nil { // bare root command → prints help; never elevate
		return false
	}
	// Children spawned by the desktop tray cannot answer a sudo prompt (no terminal), and the machine-level write
	// they need is delegated to the root link daemon over IPC instead (see updateFilesConfig). They mark
	// themselves so a `files` action never fails with "sudo: a terminal is required to authenticate".
	if os.Getenv(noElevateEnv) != "" {
		return false
	}
	if updateCheckOnly(cmd) {
		return false
	}
	return shouldElevateRootManagedCommand(cmd, rootManagedAgent())
}

// shouldElevateRootManagedCommand applies the command-specific policy after determining whether this is a
// root-managed installation. managed is a parameter so the read-only exceptions can be unit-tested without
// touching the host's systemd or file ownership.
func shouldElevateRootManagedCommand(cmd *cobra.Command, managed bool) bool {
	// `update --check` only fetches latest.json and prints the result. It is safe even when the root-only
	// update config cannot be read because resolveUpdateSource falls back to the built-in source. Actual
	// updates still take the default elevation path below.
	if updateCheckOnly(cmd) {
		return false
	}
	if !managed {
		return false
	}
	// Every `vialync files ...` subcommand has its own delegation ladder: reads go through the root daemon's
	// fileroots query and mutations through filesupdate IPC.
	if filesCommandNeedsNoElevation(cmd, daemonDelegate) {
		return false
	}
	switch cmd.Name() {
	// Never touch local state / only render, or are desktop-bound processes: never elevate.
	// `file-worker` is the user-context companion by definition: it must run as the logged-in desktop user, because
	// its whole point is to open that user's folders under that user's OS permissions (a root worker would listen
	// on root's runtime dir and be invisible to the user agent), and it is started by the tray, which cannot
	// answer a password prompt.
	case "help", "version", "completion", "__complete", "__completeNoDesc", "tray", "file-worker":
		return false
	// Pure read/connect commands. They never elevate: the root link daemon serves them to any identified local
	// user ("local user == device owner", same as Tailscale), which is what makes `vialync devices` and, above
	// all, `vialync ssh` work as an SSH ProxyCommand where a sudo prompt cannot be answered.
	case "devices", "info", "status", "doctor", "sessions", "who":
		if daemonDelegate {
			return false
		}
		return !configReadableByAll()
	// `bind` delegates to the root link daemon in Linux system delegate mode (it performs the CP join + root-config
	// write); otherwise it writes the machine alias/key map and so must elevate on a root-managed host.
	case "bind":
		if daemonDelegate {
			return false
		}
		return true
	// Controller tunnel commands (ssh/sftp/scp/forward): they dial OUT as the initiator and must sign the Noise
	// handshake with THIS machine's identity keypair — the same key used when the box acts as a controlled
	// endpoint. On a root-managed (system) host that identity is root-owned 0600, so a non-root controller must
	// elevate to read it. Gate on IDENTITY readability, not config readability: config being world-readable does
	// not make the identity readable, so keying elevation off the config was wrong (it let ssh run unprivileged
	// and then fail on the unreadable identity).
	// EXCEPTION: in Linux system single-identity mode a non-root controller must NOT be sudo-prompted on every
	// connection. Its dials are delegated to the root link daemon (the only process that reads the root-owned
	// identity), which elevates once on cold start by itself — so the CLI itself never needs root here.
	case "ssh", "sftp", "scp", "forward":
		if linkDaemonNeedsRoot() {
			return false
		}
		return !identityReadable()
	}
	return true
}

// filesCommandNeedsNoElevation reports whether a `vialync files ...` leaf must stay unprivileged because the
// root link daemon handles its read/mutation through IPC. Cobra passes the leaf command (list/read/allow/...),
// so walk the parent chain instead of comparing only cmd.Name() to "files".
func filesCommandNeedsNoElevation(cmd *cobra.Command, delegate bool) bool {
	if !delegate || cmd == nil {
		return false
	}
	for parent := cmd; parent != nil; parent = parent.Parent() {
		if parent.Name() == "files" {
			return true
		}
	}
	return false
}

// identityReadable reports whether the identity file (the device's signing keypair) is readable by the current
// process/user. Controller commands and the controlled endpoint both need it. In system (root-managed) mode it is
// root-owned 0600, so non-root callers get false and elevate; in per-user mode it lives under the user's own home
// and is readable without sudo.
func identityReadable() bool {
	if os.Geteuid() == 0 {
		return true
	}
	dir, err := transport.DataHomeDir()
	if err != nil {
		return false
	}
	f, err := os.Open(filepath.Join(dir, transport.IdentityFile))
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// configReadableByAll reports whether this host's config file is world-readable, i.e. read-only commands can run
// as the invoking user without sudo. On a Linux system-level install this reflects the config_readable option
// (config.yaml 0644 vs 0600 root). It resolves the path without creating anything; if it can't be determined
// (missing file / unsupported layout) it conservatively returns false so a read command elevates rather than
// failing opaque on an unreadable config.
func configReadableByAll() bool {
	if os.Getenv("VIALYNC_DATA_DIR") == "" && runtime.GOOS == "linux" {
		if root, err := transport.MachineDataRoot(); err == nil {
			if st, err := os.Stat(filepath.Join(root, "config", "config.yaml")); err == nil {
				return st.Mode().Perm()&0004 != 0
			}
		}
	}
	return false
}

// elevateToRoot re-runs the current command via sudo so a non-root user on a root-managed host operates on
// the real identity under root's home. Sudo's native tty prompt handles the password; we never print our
// own prompt or error wrapper, so the elevated run's output is exactly a normal unprivileged invocation.
// It never returns: it exits with the child's code. showCmd is ignored off-Windows (sudo wires stdin/stdout
// directly, so there is no separate console window to show or hide).
// elevateHidden is the constant `vialync up` passes to avoid a flashing console; it is a no-op here.
// elevateVisible is the show-command used by interactive install/uninstall flows; also a no-op off-Windows.
const elevateHidden = 0
const elevateVisible = 1

// noElevateEnv marks a child process the desktop tray spawned (see tray_files.go runVialyncHidden): it has no
// terminal to answer sudo's password prompt, so machine-level writes are delegated to the root link daemon.
const noElevateEnv = "VIALYNC_NO_ELEVATE"

func elevateToRoot(showCmd int) {
	prog := os.Args[0]
	if p, err := exec.LookPath(os.Args[0]); err == nil {
		prog = p
	}
	cmd := exec.Command("sudo", append([]string{prog}, os.Args[1:]...)...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
	os.Exit(0)
}
