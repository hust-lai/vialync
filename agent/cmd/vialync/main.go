// Package main is the unified entry point for vialync.
//
// vialync is a peer-to-peer remote-access tool: install the same binary on each
// device, and it can act as a controlled endpoint (agent mode) accepting remote
// connections, as well as a controller connecting to other devices.
//
// Usage examples:
//
//	vialync up                 # bring this machine into the remote-access network (background daemon; makes this device reachable remotely)
//	vialync status             # show this machine's running status (Device ID / Access Key)
//	vialync down               # stop this machine's remote-access daemon
//	vialync ssh <device>       # SSH to a remote device
//	vialync devices            # list online devices
//	vialync version            # show version
package main

import (
	"errors"
	"fmt"
	"io"
	loggo "log"

	"os"
	"path/filepath"

	"runtime"

	"sync"
	"sync/atomic"

	"time"

	"github.com/spf13/cobra"

	"golang.org/x/term"

	"go.uber.org/zap/zapcore"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/cperr"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// diagSessMu serializes appends to the per-connection diagnostic log (shared by clone processes).
var diagSessMu sync.Mutex

// recordDiagSession appends one line to ~/.vialync/diag-sessions.log describing a single tunnel session:
//   - device   the target device code
//   - mode     "mux" = reused the link daemon's main connection (sub-stream), "standalone" = built its own tunnel
//   - route    "direct" = P2P direct / "self" = self-hosted relay / "official" = official relay / "unknown"
//
// This is observation data for diagnosing the VS Code Remote experience (how many separate sessions VSCode
// opens, and whether each walks the rate-limited relay or a direct path). It never affects normal behavior
// and is written regardless of -v so the same binary can be used to collect data on a repro.
func recordDiagSession(device, mode, route string) {
	dir, err := transport.MachineLogDir()
	if err != nil || dir == "" {
		return
	}
	if mode == "" {
		mode = "standalone"
	}
	if route == "" {
		route = "unknown"
	}
	p := filepath.Join(dir, "diag-sessions.log")
	line := fmt.Sprintf("%s | device=%s | mode=%s | route=%s\n",
		time.Now().Format("2006-01-02 15:04:05.000"), device, mode, route)
	diagSessMu.Lock()
	defer diagSessMu.Unlock()
	f, ferr := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if ferr != nil {
		return
	}
	defer f.Close()
	_, _ = io.WriteString(f, line)
}

// Version is the version number; it is injected at build time via `-ldflags "-X main.Version=..."`.
// It MUST stay a var (not a const): the linker's -X only rewrites string VARIABLES, so a const would silently
// keep "0.0.1-dev" in every release build — which also makes `vialync update` refuse to upgrade it (the
// dev-build guard).
var Version = "0.0.1-dev"

// cliVerbose marks whether the client command enables verbose logging (-v).
// Client connection commands (ssh/sftp/forward/doctor) are quiet by default (ERROR level only, no stack),
// to avoid printing large logs and call stacks for normal warnings/failed candidates during a connection;
// adding -v switches back to Debug for troubleshooting.
var cliVerbose bool

// pauseOnError keeps the console window open after a clean failure message. It is set only by the hidden
// --pause-on-error flag, which elevateToRoot() adds to the VISIBLE elevated re-run: without it that console
// vanished the moment the command exited, so a failed `vialync update`/`install` flashed by and the user had no
// way to read why it failed.
var pauseOnError bool

// pauseBeforeExit keeps the console open after a SUCCESSFUL command. Set by the hidden --pause flag, which
// elevateToRoot() adds for commands whose whole point is their output (e.g. `status --reveal`): without it the
// elevated console flashed by and the user could not read the values it printed.
var pauseBeforeExit bool

// elevateKeepOpen asks elevateToRoot() to append --pause to the visible elevated re-run. Set by commands that
// only elevate to show output.
var elevateKeepOpen bool

// applyVerbose sets the log level of client commands according to the -v flag, and updates cliVerbose.
func applyVerbose(cmd *cobra.Command) {
	v, _ := cmd.Flags().GetBool("verbose")
	cliVerbose = v
	if v {
		log.SetLevel(zapcore.DebugLevel)
		loggo.SetOutput(os.Stderr) // with -v, restore third-party library logs for troubleshooting
	} else {
		log.SetLevel(zapcore.ErrorLevel)
	}
}

// statusf prints a user-visible status line to stderr (also shown in quiet mode, without log prefix).
// Any structured CP error-code token is stripped: it exists for agent-side branching, not for the user.
func statusf(format string, args ...any) {
	fmt.Fprintln(os.Stderr, cperr.Strip(fmt.Sprintf(format, args...)))
}

// machineDataLabel returns a user-facing label of the machine data root for prompts and help text, so copy always
// reflects the real layout (e.g. "/var/lib/vialync" on Linux system mode, "%ProgramData%\Vialync" on Windows,
// a per-user dir on macOS). Falls back to "~/.vialync".
func machineDataLabel() string {
	if d, err := transport.MachineDataRoot(); err == nil && d != "" {
		return d
	}
	return "~/.vialync"
}

// conciseErr returns the innermost cause from the error chain, so ordinary output shows the user the
// readable real reason instead of the whole set of outer wrapping prefixes ("dial X: ...", "read: ...").
// It walks %w-wrapped causes down to the leaf — this replaces an earlier heuristic that truncated at the
// last "colon-space", which could mislead (e.g. it would drop "unexpected EOF during handshake" down to
// only the message after a colon it happened to contain). Wrapping prefixes are structurally dropped via
// errors.Unwrap instead of guessed by string splitting.
func conciseErr(err error) string {
	if err == nil {
		return ""
	}
	for {
		u := errors.Unwrap(err)
		if u == nil {
			break
		}
		err = u
	}
	s := err.Error()
	s = cperr.Strip(s) // P3-61: drop any structured CP error-code prefix; it is for branching, not the user
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// spinner is a simple "dot cycle" progress indicator written to os.Stderr.
//
// It is used during wait phases like hole punching that can take several seconds, to avoid the
// terminal having no feedback for a long time.
// Principle:
//   - Only when stderr is a terminal (TTY) does it do `\r` inline refresh animation (direct punch "• • •" loop);
//   - When not a TTY (e.g. captured by a script/CI or some tools) it degrades to a one-off static hint,
//     to avoid `\r`/clear-line control characters polluting logs.
//
// Usage: s := newSpinner("Connecting via P2P"); s.Start(); ... ; s.Stop("connected").
// Note: writes only to stderr, does not touch stdin/stdout (the latter is the SSH/tunnel data stream).

// spinnerTick is the refresh interval of the spinner's dot-cycle animation.
const spinnerTick = 250 * time.Millisecond

type spinner struct {
	msg   string
	width int // terminal columns used by the printed message + dot region (used to clear the line)
	doing atomic.Bool
	quit  chan struct{} // signal the animation goroutine to stop
	done  chan struct{} // closed once the animation goroutine has fully exited
}

func isTTY(f *os.File) bool {
	// P2-48: a character device is not the same as a terminal — /dev/null is a char device too, so a
	// ModeCharDevice probe would mis-report redirections to /dev/null as interactive. Use x/term's ioctl
	// probe, which correctly answers "is this a live terminal?" on every platform.
	return term.IsTerminal(int(f.Fd()))
}

// openControlConsole opens the controlling terminal of the current process so the user can be
// prompted for input even when stdin has been redirected to a data pipe by the system ssh
// (when invoked as ProxyCommand). On GNU/Linux & macOS that is /dev/tty; on Windows it is the
// console devices CONIN$/CONOUT$ (Windows has no /dev/tty, which is why the ProxyCommand re-entry
// previously failed there and fell through to a non-interactive exit).
// Returns an error when no interactable console is reachable (script/headless, no foreground
// terminal), so the caller can fall back to non-interactive error reporting.
func openControlConsole() (io.Reader, io.Writer, func() error, error) {
	switch runtime.GOOS {
	case "windows":
		in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
		if err != nil {
			return nil, nil, nil, err
		}
		out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
		if err != nil {
			in.Close()
			return nil, nil, nil, err
		}
		return in, out, func() error {
			in.Close()
			return out.Close()
		}, nil
	default:
		ctrl, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return nil, nil, nil, err
		}
		return ctrl, ctrl, func() error { return ctrl.Close() }, nil
	}
}

func newSpinner(msg string) *spinner { return &spinner{msg: msg} }

// Start starts the progress hint. After it returns, the caller ends it via Stop.
func (s *spinner) Start() {
	if !isTTY(os.Stderr) || cliVerbose {
		// not a terminal / verbose mode: print only a one-off static hint, no animation.
		statusf("%s...", s.msg)
		return
	}
	s.doing.Store(true)
	s.quit = make(chan struct{})
	s.done = make(chan struct{})
	s.clear()
	// Print the message ONCE; only a fixed-width trailing dot region is reserved and animated. The message
	// text itself is never redrawn, so it does not flicker. (The previous implementation cleared+redrew the
	// whole line every tick with "\r\x1b[2K", which made the message blink on many terminals — e.g. the
	// reported "Establishing tunnel via connection daemon ..." flashing on/off.)
	const dotW = 3
	s.width = len(s.msg) + dotW
	fmt.Fprintf(os.Stderr, "%s%*s", s.msg, dotW, "")
	dots := []string{"", ".", "..", "..."}
	i := 1
	go func() {
		defer close(s.done)
		for {
			select {
			case <-s.quit: // Stop asked us to finish
				return
			default:
			}
			if !s.doing.Load() {
				return
			}
			// backspace over the 3-char dot region and rewrite it (left-aligned, padded); the message above stays put
			fmt.Fprintf(os.Stderr, "\b\b\b%-*s", dotW, dots[i%len(dots)])
			i++
			time.Sleep(spinnerTick)
		}
	}()
}

// Stop ends the progress hint, optionally with a completed status text.
func (s *spinner) Stop(doneMsg string) {
	s.doing.Store(false)
	if s.quit != nil {
		select {
		case <-s.quit: // already asked to stop
		default:
			close(s.quit)
		}
		<-s.done // wait for the animation goroutine to truly exit, so no stray last frame lands in doneMsg
	}
	if isTTY(os.Stderr) {
		s.clear() // clear the animation line, then output the final status, to avoid a leftover "connecting".
	}
	if doneMsg != "" {
		statusf("%s %s", s.msg, doneMsg)
	}
}

// clear clears the current stderr line (effective only on TTY). It overwrites the progress column range with
// spaces rather than emitting "\x1b[2K" (erase line): some terminals/clients fail to interpret the ANSI erase
// — e.g. Termius echoes the raw `ESC[2K` and keeps the old text, so ssh's following password prompt renders as
// "user@ip's password: ection daemon." with the message tail left behind. Space-overwriting + carriage return is
// portable and guarantees the next prompt starts on a clean empty line.
func (s *spinner) clear() {
	if !isTTY(os.Stderr) {
		return
	}
	fmt.Fprintf(os.Stderr, "\r%-*s\r", s.width, "")
}

// failf prints a clean error line to stderr and exits (exit 1).
// Client connection commands (ssh/sftp/forward/doctor) use it instead of log.Fatal,
// to avoid showing the user log lines with timestamps/call locations.
func failf(format string, args ...any) {
	statusf("错误: "+format, args...)
	waitForEnterIfPaused()
	os.Exit(1)
}

// waitForEnterIfPaused blocks until Enter when this process is a VISIBLE elevated re-run, so the window survives
// long enough to show the error. It is a no-op otherwise, and returns immediately when stdin is not a console
// (e.g. a script with redirected input), so it can never hang an automated run.
func waitForEnterIfPaused() {
	if !pauseOnError && !pauseBeforeExit {
		return
	}
	statusf("按回车键关闭此窗口…")
	_, _ = fmt.Scanln()
}

func main() {
	// Switch the Windows console to UTF-8 before any output, so Chinese text the CLI prints is not mangled
	// by the OEM code page (936/GBK). No-op on Linux/macOS, where terminals are UTF-8 already.
	enableUTF8Console()
	log.Init(true)
	defer log.Sync()

	// Silence logs from third-party libraries (quic-go etc.) written to standard stderr.
	// Otherwise the CLI interaction would show noise like
	//   "failed to sufficiently increase receive buffer size ... See https://..." ,
	// these are internal library diagnostics, meaningless to users; to troubleshoot use -v (see applyVerbose).
	silenceStdlibLog()

	// Disable Cobra's Windows "mousetrap": by default, when a cobra CLI is launched by a double-click
	// (started by explorer.exe), cobra prints "This is a command line tool... open cmd.exe" and exits
	// BEFORE our Run handler runs. We want double-click to hit our Windows lightweight-install entry
	// (runWindowsDefault) instead, so clear it.
	cobra.MousetrapHelpText = ""

	// Hand the real build version (injected via -ldflags "-X main.Version=...") to the agent package, so a device
	// registers its ACTUAL version instead of the "0.0.1-dev" placeholder — that placeholder is what made every
	// device show "v0.0.1-dev" in the web console. Set before the service shortcuts so SCM-started runs get it too.
	agent.Version = Version

	// Windows service mode: started by the SCM with binPath="... up --service",
	// running directly in the service context, bypassing Cobra subcommand parsing.
	if runServiceIfRequested() {
		return
	}
	// Windows link-daemon service: started by the SCM with binPath="... link --service".
	if runLinkServiceIfRequested() {
		return
	}

	// Hook panic + fatal so a dying process reports a redacted diagnostic (see diagreport.go).
	installCrashReporting()

	if err := guardedExecute(); err != nil {
		os.Exit(1)
	}
	// Successful elevated re-run that exists only to print values (e.g. `status --reveal`): keep it readable.
	waitForEnterIfPaused()
}

// silenceStdlibLog redirects the Go standard log output to io.Discard, suppressing third-party library stderr noise.
// applyVerbose restores the standard log to os.Stderr with -v, for troubleshooting.
func silenceStdlibLog() {
	loggo.SetOutput(io.Discard)
}

// newRootCmd creates the root command.
func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "vialync",
		Short: "无需端口转发的 SSH 远程访问",
		Long: "vialync —— 零配置的个人远程 SSH 访问网络\n\n" +
			"在每台设备上安装 vialync，即可随时随地访问它们 —— 无需公网 IP、端口转发或 VPN。",
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			// Bare `vialync` with no subcommand:
			//  - Windows (double-click): lightweight-install to a stable dir and start the tray
			//    (the tray brings up the agent + registers login autostart). runWindowsDefault returns
			//    true if it handled it; otherwise fall through to printing help.
			//  - other platforms: print help as before.
			if runWindowsDefault() {
				return
			}
			_ = cmd.Help()
		},
		// On a root-managed host (agent installed as root, e.g. the NAS fallback), every real operation
		// needs root: the whole local identity lives under root's home. Re-exec via sudo before running
		// so a plain `vialync down/status/up/key/...` from a non-root user works instead of failing on an
		// empty config. Display-only commands (help/version/completion/bare) are exempt (no password prompt).
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			// Read the hidden --pause-on-error flag before anything else: the elevated re-run carries it so a
			// failed command in the visible console window waits for Enter instead of the window vanishing.
			if v, _ := cmd.Flags().GetBool("pause-on-error"); v {
				pauseOnError = true
			}
			if v, _ := cmd.Flags().GetBool("pause"); v {
				pauseBeforeExit = true
			}
			if shouldElevateToRoot(cmd) {
				elevateToRoot(elevateVisible) // never returns on success
			}
			return nil
		},
	}

	// Internal (hidden): keep the elevated console open on failure. Added by elevateToRoot() to the visible
	// re-run; never exposed in help.
	root.PersistentFlags().Bool("pause-on-error", false, "内部使用：出错后等待回车再退出，避免提权窗口一闪而过")
	_ = root.PersistentFlags().MarkHidden("pause-on-error")
	root.PersistentFlags().Bool("pause", false, "内部使用：成功后等待回车再退出，避免提权窗口一闪而过")
	_ = root.PersistentFlags().MarkHidden("pause")

	root.AddCommand(
		newVersionCmd(),
		newUpCmd(),     // make this machine reachable remotely (formerly vialync agent start)
		newDownCmd(),   // stop this machine being reachable remotely (formerly vialync agent stop)
		newStatusCmd(), // view local running status (formerly vialync agent status)
		newSSHCmd(),
		newSftpCmd(),
		newScpCmd(),
		newForwardCmd(),
		newLinkCmd(),
		newDevicesCmd(),
		newRelayCmd(),
		newLoginCmd(),
		newLogoutCmd(),
		newAuthorizeCmd(),
		newUnauthorizeCmd(),
		newBindCmd(),
		newUnbindCmd(),
		newKeyCmd(),
		newDeviceCmd(),
		newIdentityCmd(),
		newSessionsCmd(),
		newWhoCmd(),
		newTrayCmd(),
		newFileWorkerCmd(),
		newFilesCmd(),
		newPowerCmd(),
		newTrayAutostartCmd(),
		newUninstallCmd(),
		newInstallCmd(),
		newDoctorCmd(),
		newUpdateCmd(),
		newSvcCmd(),
		newReportCmd(),
		newTrustCmd(),
	)

	applyChineseHelp(root)

	return root
}

// newVersionCmd returns the version subcommand.
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "显示版本信息",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println("vialync", Version)
		},
	}
}
