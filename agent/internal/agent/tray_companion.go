//go:build linux || windows || darwin

// tray_companion.go Cross-platform core for the companion tray process (phase D logic, extended
// to Windows/macOS in phase F0).
//
// Two-process architecture: the core agent runs as a system-level service (headless, no graphical
// session) and is responsible for registration/heartbeat/session handling, so the device stays
// online and SSH-able even when not logged in at boot.
//
// `vialync tray` is a separate companion process that starts as a user-level service (autostart
// after login) and only handles graphical display:
//   - Device ID / Access Key: reads ~/.vialync/config.yaml and access_key written by the core agent
//   - Active sessions: polls the ~/.vialync/sessions/ directory (the core agent writes one file per
//     connection); while connected the icon turns red and blinks slowly; an "活动连接 (N)" submenu lists one
//     flat "disconnect <addr> (N)" action per controller, so a whole controller can be cut off in one click.
//     Controllers are grouped by their key fingerprint, never by the displayed address: on a relay session
//     that address is the RELAY's, so grouping by it would merge every controller behind one relay into a
//     single entry whose disconnect would cut them all. Nothing is nested deeper, and the menu tree is
//     re-registered as a whole on a shape change (trayRecreateOnShapeChange) — the GNOME appindicator panel
//     re-fetches the layout only when AboutToShow asks it to and otherwise diffs subtrees by position, which
//     corrupted the rows following a submenu that had gained children
//   - Connection notifications: polls ~/.vialync/sessions.log (written by the core agent for each
//     session) and sends a desktop notification when a new session is found
//
// Platform differences (provided by the per-platform files):
//   - hasGUI: Linux checks DISPLAY/WAYLAND_DISPLAY; Windows/macOS user sessions always have a desktop
//   - notifyViaCommand: notification fallback when there is no tray (Linux uses notify-send; other
//     platforms stay silent)
//   - ensureAutostart: login autostart registration (Linux handled by install.sh; Windows writes the
//     registry; macOS writes a LaunchAgent plist)
//
// Menu refresh strategy: the systray library does not support dynamically adding/removing menu
// items, so the whole menu is rebuilt via SetMenu only when the "connection structure changes"
// (connections added/removed or reordered); when the structure is unchanged it only updates labels
// in place (online time/count/device ID) to avoid the menu being interrupted while open.
//
// With no graphical session (server with nobody logged in) it returns immediately, without affecting
// the core agent's connection capability.

package agent

import (
	"context"
	"fmt"
	"image/color"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/gogpu/systray"
	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
)

// zapSlogHandler adapts Go's stdlib log/slog (used internally by the gogpu/systray library for its D-Bus
// StatusNotifierItem diagnostics) to forward into vialync's zap logger, so the tray's own failures are not
// silently dropped — e.g. "StatusNotifierWatcher not present / registration failed" would otherwise only
// reach stderr (which the agent discards when it su-spawns the tray).
type zapSlogHandler struct{ attrs []slog.Attr }

func (h *zapSlogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *zapSlogHandler) Handle(_ context.Context, r slog.Record) error {
	fields := make([]zap.Field, 0, len(h.attrs)+r.NumAttrs())
	for _, a := range h.attrs {
		fields = append(fields, zap.Any(a.Key, a.Value.Any()))
	}
	r.Attrs(func(a slog.Attr) bool {
		fields = append(fields, zap.Any(a.Key, a.Value.Any()))
		return true
	})
	log.Warn("tray: "+r.Message, fields...)
	return nil
}
func (h *zapSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &zapSlogHandler{attrs: append(append([]slog.Attr{}, h.attrs...), attrs...)}
}
func (h *zapSlogHandler) WithGroup(string) slog.Handler { return h }

// ensureSessionBus fills DBUS_SESSION_BUS_ADDRESS from the standard per-user systemd bus socket when it is not
// already in the environment (e.g. the shell that launched the tray did not carry the login-session env — a
// terminal on DISPLAY=:0 with no XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS). Without an address the systray
// library cannot connect to the session bus and register its StatusNotifierItem, so the icon never appears.
func ensureSessionBus() {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
		return
	}
	if runtime.GOOS != "linux" {
		return
	}
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		os.Setenv("XDG_RUNTIME_DIR", fmt.Sprintf("/run/user/%d", os.Getuid()))
	}
	bus := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "bus")
	if st, err := os.Stat(bus); err == nil && !st.IsDir() {
		os.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+bus)
	}
}

// logSystrayEnv logs the graphical-session environment the tray will use and, on Linux, whether the session
// bus actually hosts the StatusNotifierWatcher that must pick up the icon. No watcher (GNOME without the
// "AppIndicator and KStatusNotifierItem Support" extension) is exactly why a running tray shows no icon.
func logSystrayEnv() {
	if runtime.GOOS != "linux" {
		return
	}
	log.Info("tray: session env",
		zap.String("DISPLAY", os.Getenv("DISPLAY")),
		zap.String("WAYLAND_DISPLAY", os.Getenv("WAYLAND_DISPLAY")),
		zap.String("XDG_RUNTIME_DIR", os.Getenv("XDG_RUNTIME_DIR")),
		zap.String("DBUS_SESSION_BUS_ADDRESS", os.Getenv("DBUS_SESSION_BUS_ADDRESS")))
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		log.Warn("tray: cannot connect to session bus", zap.Error(err))
		return
	}
	defer conn.Close()
	var names []string
	if err := conn.Object("org.freedesktop.DBus", "/org/freedesktop/DBus").
		Call("org.freedesktop.DBus.ListNames", 0).Store(&names); err != nil {
		log.Warn("tray: list names on session bus failed", zap.Error(err))
		return
	}
	watcher, notifier := false, false
	for _, n := range names {
		watcher = watcher || n == "org.kde.StatusNotifierWatcher"
		notifier = notifier || n == "org.freedesktop.Notifications"
	}
	// watcher=false => the desktop has no StatusNotifier host, so the icon cannot appear no matter what.
	log.Info("tray: desktop StatusNotifier host",
		zap.Bool("StatusNotifierWatcher_present", watcher),
		zap.Bool("Notifications_service_present", notifier))
}

// controllerAddr extracts the display address of a session: the IP part of the source address (multiple
// connections from one controller differ only in port). DISPLAY ONLY — grouping uses sessionGroupKey,
// because on a relay session this address is the relay's, not the controller's.
func controllerAddr(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return remote
}

// sessionGroupKey returns the identity the tray groups a controller's connections by: the fingerprint of the
// controlling end's static key (verified by the handshake and recorded in the session state), falling back to
// the source address only when a path could not supply one.
//
// Deliberately NOT the address itself: on a relay session the address is the RELAY's, so grouping by it would
// merge every controller reached through that relay into a single entry whose disconnect action would cut all
// of them at once.
func sessionGroupKey(s ActiveSessionInfo) string {
	if s.Peer != "" {
		return s.Peer
	}
	return controllerAddr(s.Remote)
}

// groupAddr returns the address to display for a controller group (stable for the group's lifetime).
func groupAddr(g []ActiveSessionInfo) string {
	if len(g) == 0 {
		return ""
	}
	return controllerAddr(g[0].Remote)
}

// disconnectGroup disconnects every active connection belonging to the given controller group.
func disconnectGroup(key string) {
	var failed error
	for _, s := range trayActiveSessions() {
		if sessionGroupKey(s) == key {
			if err := RequestDisconnect(s.ID); err != nil {
				failed = err
			}
		}
	}
	if failed != nil {
		// Security-first: disconnect requires an administrator in system mode; tell the user instead of
		// silently doing nothing.
		notifyViaTray("vialync：断开连接", failed.Error())
	}
}

// ctrlView menu handle for one controller: a single flat "disconnect" action inside the "活动连接" submenu
// (see addCtrlActions for why nothing is nested further).
type ctrlView struct {
	key      string            // grouping identity (see sessionGroupKey)
	addr     string            // address shown for this controller, already disambiguated
	item     *systray.MenuItem // "断开 <addr> 的连接" action
	lastText string            // last label published to the desktop (see setLabelIfChanged)
}

// menuHandles dynamic handles of the current menu, used for in-place updates when the structure is
// unchanged, avoiding rebuild-induced menu flicker. The *Last fields mirror the labels currently published
// to the desktop, so rows that did not change are not re-published on every tick.
type menuHandles struct {
	menu       *systray.Menu
	statusItem *systray.MenuItem // status row (running/stopped)
	statusLast string
	devItem    *systray.MenuItem
	devLast    string
	keyItem    *systray.MenuItem
	keyLast    string
	connCont   *systray.MenuItem // "活动连接 (N)" submenu
	connLast   string
	ctls       []*ctrlView
}

// agentStatusLabel returns the text of the tray "status" row.
// It reflects not just whether some agent process is running, but whether the machine-level system service is
// actually in place. On Windows, when the service is NOT installed the tray may have started an agent process
// (which reports "running") — showing a plain "Running" would mislead the user into thinking the device is
// reachable before login / fully system-managed. We do NOT label that as "portable" (there is no supported
// option to install CLI-only without the agent); we simply state the real gap.
func agentStatusLabel(up bool) string {
	if !up {
		return "状态：已停止（代理未运行）"
	}
	if !serviceInstalled() {
		return "状态：系统服务未安装"
	}
	return "状态：运行中"
}

// deviceIDLabel returns the tray "Device ID" row text. When the system service is NOT installed the device is
// not reliably reachable by others, so the real Device ID / Access Key must not be shown (it would misleadingly
// imply the device is connectable); show a placeholder instead. The status row already states the service gap.
//
// The value comes from the config when this user can read it; otherwise (a Linux system-mode install whose
// root-owned files are not world-readable) it is fetched from the root link daemon, so the row no longer
// depends on file permissions / the config_readable option.
func deviceIDLabel(cfg *config.Config) string {
	if !serviceInstalled() {
		return "设备识别码：—"
	}
	id := currentDeviceID(cfg)
	if id == "" {
		return "设备识别码：—"
	}
	return "设备识别码：" + formatDeviceID(id)
}

// currentDeviceID resolves the local device code without requiring machine-config write access:
//   - the persisted config value (normal case);
//   - the durable identity-change record (a machine whose config never got device_id persisted, or
//     a non-admin tray that cannot read the SYSTEM-owned generation file);
//   - the link daemon as the last resort.
//
// Deriving from transport.IdentityGeneration() is deliberately NOT used here: a non-admin tray cannot
// read the SYSTEM-owned generation file, so it would derive generation 0 and show a stale/wrong code.
func currentDeviceID(cfg *config.Config) string {
	if cfg != nil && cfg.DeviceID != "" {
		return cfg.DeviceID
	}
	if n := LoadIdentityChange(); n != nil && n.NewDeviceID != "" {
		return n.NewDeviceID
	}
	id, _ := daemonIdentity()
	return id
}

// accessKeyLabel returns the tray "Access Key" row text (see deviceIDLabel for why it is blanked without the service).
//
// A direct file read is preferred when this user can read the machine files (per-user install, or a Linux
// system-mode install with config_readable on); it also keeps the "merely viewing the tray counts as querying
// the key" rotation nudge. When the files are not readable, the key is fetched from the root link daemon.
//
// (P3-94) Recorded tradeoff: the plaintext Access Key is shown directly in the tray menu, so it is visible
// on shoulder-surfing. This is an intentional product decision — the tray runs on the machine the key
// controls and is meant to surface the key to that machine's owner for easy copy; it is not a remote or
// low-privilege surface. Kept as-is.
func accessKeyLabel() string {
	if !serviceInstalled() {
		return "临时密码：—"
	}
	// Do not gate the direct read on cfg.DeviceID: a machine can have a readable key while device_id was
	// never persisted (or the tray cannot read the identity files), and the old gate blanked the row even
	// though `vialync status` showed the key.
	if key := ReadAccessKey(); key != "" {
		return "临时密码：" + key
	}
	_, key := daemonIdentity()
	if key == "" {
		// The key file is Administrator-only (P1-03) on a system install, and the link daemon serves key
		// material only to an administrator. Point at the "查看临时密码" menu item instead of a bare dash.
		return "临时密码：需管理员确认"
	}
	return "临时密码：" + key
}

// stateKey builds a fingerprint of the connection structure: an ordered list of session IDs + whether
// the agent is running + whether the autostart service is installed + the authorized browse-root list.
// The menu only needs rebuilding when connections are added/removed, the agent status flips, the
// autostart service is installed/removed, one of the 移动端文件传输 switches (file_read_all / file_write_enabled)
// flips, the receiving folder changes, a folder authorization is added/revoked/flipped, or the recycle-bin
// rows change; duration changes are handled by in-place updates.
func stateKey(sessions []ActiveSessionInfo, agentUp bool, cfg *config.Config) string {
	ids := make([]string, 0, len(sessions))
	for _, s := range sessions {
		ids = append(ids, s.ID)
	}
	sort.Strings(ids)
	prefix := "up"
	if !agentUp {
		prefix = "down"
	}
	auto := "no"
	if serviceInstalled() {
		auto = "yes"
	}
	var roots []config.FileRoot
	readAll := "readall:on"
	writeState := "write:on"
	uploadDir := ""
	powerState := "power:off"
	if cfg != nil {
		roots = cfg.FileRoots
		uploadDir = cfg.FileUploadDir
		if cfg.PowerControlEnabled {
			powerState = "power:on"
		}
		if !cfg.FileReadAllEnabled() {
			readAll = "readall:off"
		}
		if !cfg.FileWriteEnabledOn() {
			writeState = "write:off"
		}
	}
	return prefix + "/" + auto + ":" + strings.Join(ids, ",") + "|" + fileRootsFingerprint(roots) + "|" + readAll + "|" + writeState + "|" + uploadDir + "|" + trashFingerprint(cfg) + "|" + powerState
}

// RunTrayCompanion runs the companion tray process (blocking until the tray exits).
func RunTrayCompanion() {
	// `vialync tray` is a console-subsystem binary launched by login autostart; hide its console on
	// Windows so no stray window appears on user login. Other platforms are no-ops.
	hideTrayConsole()
	initTrayLog()
	if !hasGUI() {
		log.Info("no GUI session, tray companion skipped (server without login)")
		return
	}

	// Route the systray library's own slog diagnostics into our zap logger (they would otherwise go to
	// stderr, which the agent discards for an su-spawned tray), repair the session-bus address if the
	// launching shell did not carry it, then log the graphical env + whether the desktop hosts a
	// StatusNotifierWatcher — the thing that must be present for the icon to appear.
	slog.SetDefault(slog.New(&zapSlogHandler{}))
	ensureSessionBus()
	logSystrayEnv()
	if runtime.GOOS == "linux" && os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		// No session-bus address even after the /run/user/<uid>/bus fallback. This means we are NOT running
		// inside the logged-in desktop user's session (e.g. run as root, or over SSH with only DISPLAY set).
		// A tray icon is tied to that user's session bus, so it can never show in this context — this is a
		// diagnostic confirmation, not a missing-extension bug.
		log.Warn("tray: no session bus found — the tray is running outside the logged-in desktop user's session " +
			"(e.g. as root, or via SSH with only DISPLAY set). The icon can only appear inside the graphical " +
			"desktop login, where the agent spawns the tray for that user")
	}

	// Single-instance guard: a second `vialync tray` must not start while one is already alive.
	// Without it, the installer's [Run] tray + login autostart + a double-click can each spawn their own
	// process and pile up identical icons in the tray. check happens before writeTrayPid so the newcomer
	// exits without ever claiming the PID lock.
	if trayAlreadyRunning() {
		log.Info("tray already running, skipping duplicate companion")
		return
	}

	// Record this tray's PID (Windows only) so the double-click entry can avoid launching a second tray.
	writeTrayPid()
	defer removeTrayPid()

	// login autostart registration (idempotent): Windows writes the registry / macOS writes a
	// LaunchAgent / Linux is already handled by install.sh
	ensureAutostart()

	// keep the user-context file worker up: a privileged agent proxies browse/download reads to it so the
	// root/SYSTEM service never reads this user's folders directly (see file_worker.go).
	ensureFileWorkerRunning()

	// unified entry point: on Windows the core agent has no system-service management, so if the
	// agent is not running when the tray starts it auto-launches a hidden background `up`;
	// "clicking the tray" = both the agent and the tray are ready.
	// On Linux/macOS it is managed by the system service, so this is a no-op.
	ensureAgentRunning()

	cfg, err := LoadConfigForDisplay()
	cfgUnreadable := err != nil
	if err != nil {
		log.Warn("load config failed (using the public config for display)", zap.Error(err))
		cfg = mergeTrayFileState(cfg, daemonTrayFileState())
	}

	// icons: idle state uses the brand logo in its original color; connected state shows a breathing red dot.
	// The active-connection count is displayed in the tray menu ("Active Connections (n)"), not on the icon.
	redIcon := color.RGBA{R: 235, G: 60, B: 60, A: 255}

	// createTray builds a tray icon whose menu reflects the given state and shows it. It is called once for
	// the initial icon and, on Linux, again for every menu *shape* change: see trayRecreateOnShapeChange.
	// SetMenu precedes Show() so the desktop's first fetch of the item already sees the complete tree.
	createTray := func(c *config.Config, up bool, sessions []ActiveSessionInfo) (*systray.SystemTray, *menuHandles) {
		t := systray.New()
		currentTray.Store(t)
		h := buildTrayMenu(c, up, sessions)
		t.SetMenu(h.menu)
		t.SetIcon(trayIconBytes()).SetTooltip(tooltipFor(up, sessions)).Show()
		return t, h
	}

	// initial agent run state, so the tray reports truthfully (rather than a fixed "online").
	agentUp := AgentProcessRunning()

	tray, handles := createTray(cfg, agentUp, nil) // initial build (no active sessions)
	trayRunning.Store(true)
	log.Info("tray companion started")

	// initialize with the currently active sessions so historical sessions are not flagged as
	// "new connection" notifications at startup.
	knownActive := map[string]ActiveSessionInfo{}
	for _, s := range trayActiveSessions() {
		knownActive[s.ID] = s
	}
	lastState := stateKey(nil, agentUp, cfg)

	// Icons: the idle state uses the brand logo; while actively connected the red dot "appears" (solid) then
	// "disappears" (back to the logo) in a clean two-state loop. A tray icon can't paint a visible gradient on a
	// 16px dot, so a deliberate on/off toggle reads far better than a faint gradient that looks like stutter.
	blinkOn := false
	wasActive := false
	// Windows and Linux panels can be light or dark; the tray mark must flip with them (a black core on a
	// dark bar is invisible). Polled with the rest of the tray state, not registered as a system listener.
	lightIcon := trayPrefersLightIcon()
	log.Info("tray icon theme", zap.Bool("light_panel", lightIcon))

	// An automatic identity change (device-code bump) must not pass silently: when it happens while this tray
	// is running, pop a notification once. Notices from before this tray started are NOT re-notified (a tray
	// restart, e.g. after an update, would otherwise repeat old news); they stay visible in the 设备识别码 row
	// and in `vialync status`.
	trayStartedAt := time.Now().Unix()
	var notifiedIdentityAt int64

	// background polling: refresh device ID/Key/active sessions + new-session notifications + icon
	// appearing/disappearing.
	// stopCh lets the loop exit on the platforms where a returning tray.Run() ends the companion, so the
	// tickers (and the goroutine) are not left running against a removed tray (P3-93).
	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		blinkTicker := time.NewTicker(700 * time.Millisecond)
		defer ticker.Stop()
		defer blinkTicker.Stop()

		// P2-23: within a single polling goroutine, reuse caches to avoid high-frequency waste —
		//   · YAML is only re-parsed when config's mtime changes (the core agent rewrites it only on
		//     registration, rotation, or policy push).
		var cfg2 *config.Config
		var prevCfgMod time.Time
		var prevDaemonFileState *trayFileState
		var cfgLastErr string

		// Hand over to a newly installed binary: `vialync update` can only restart the root agent service from the
		// outside, so an already-running tray would otherwise keep serving the menu code it loaded at login (and keep
		// reusing the old worker) until the user logged out. One stat every tick; a failed restart is tried once only.
		exe, snap := selfBinary()
		restartTried := false

		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if !restartTried && installedBinaryChanged(exe, snap) {
					restartTried = true
					reexecSelf(exe) // returns only when the restart failed; the image is replaced otherwise
				}
				// Re-ensure the worker: it exits after an idle timeout, and authorized roots may be added
				// while the tray is running (the call is cheap: an idle ping, spawn throttled by cooldown).
				ensureFileWorkerRunning()

				// refresh device ID/Access Key (the core agent updates the files after registration
				// or rotation). buildTrayMenu/updateInPlace read the Key through ReadAccessKey, which
				// triggers an expiry check — so merely viewing the tray counts as "querying the key"
				// and a due key is rotated without the tray reasoning about it.
				var daemonState *trayFileState
				if cfgUnreadable {
					daemonState = daemonTrayFileState()
				}
				if mt, err := config.FileModTime(); err != nil || cfg2 == nil || !mt.Equal(prevCfgMod) || daemonState != prevDaemonFileState {
					if err == nil {
						prevCfgMod = mt
					}
					var loadErr error
					cfg2, loadErr = LoadConfigForDisplay()
					if loadErr != nil {
						// The root-owned config is unreadable on Linux system installs. Ask the root daemon for
						// the authoritative non-secret file menu state so toggles and roots do not render as
						// "off" merely because this desktop user cannot read config.yaml.
						cfg2 = mergeTrayFileState(cfg2, daemonTrayFileState())
						if msg := loadErr.Error(); msg != cfgLastErr {
							cfgLastErr = msg
							log.Warn("load config failed (using daemon file state for display)", zap.Error(loadErr))
						}
					} else {
						cfgLastErr = ""
						cfgUnreadable = false
					}
					prevDaemonFileState = daemonState
				}

				sessions := trayActiveSessions()
				up := AgentProcessRunning()

				// Taskbar/panel theme flipped: swap the mark unless the blinking connection dot currently owns the
				// slot (it is re-derived below on the next transition anyway). Logged so a user can confirm which
				// side of the light/dark choice was detected on their desktop.
				if now := trayPrefersLightIcon(); now != lightIcon {
					lightIcon = now
					log.Info("tray icon theme changed", zap.Bool("light_panel", now))
					if t := getTray(); t != nil && !(up && len(sessions) > 0) {
						t.SetIcon(trayIconBytes())
					}
				}

				// connection structure changed or agent status flipped -> rebuild the whole menu;
				// otherwise update in place
				st := stateKey(sessions, up, cfg2)
				if st != lastState {
					if trayRecreateOnShapeChange() {
						// Re-register the SNI item with the new menu (see createTray) instead of
						// mutating the current one, and retire the previous item afterwards; the new
						// icon is up before the old one goes away.
						old := getTray()
						newTray, h := createTray(cfg2, up, sessions)
						handles = h
						go func() { _ = newTray.Run() }()
						if old != nil {
							old.Remove()
						}
					} else {
						handles = buildTrayMenu(cfg2, up, sessions)
						if t := getTray(); t != nil {
							t.SetMenu(handles.menu)
						}
					}
					lastState = st
				} else {
					updateInPlace(handles, cfg2, up, sessions)
				}

				// icon + tooltip: agent stopped -> show "Stopped"; running with active sessions ->
				// show the red dot (starts "appeared"); no active sessions -> plain online icon
				if !up {
					if t := getTray(); t != nil {
						t.SetIcon(trayIconBytes())
						t.SetTooltip("Vialync - 已停止")
					}
					wasActive = false
				} else if len(sessions) > 0 {
					if t := getTray(); t != nil {
						t.SetTooltip(fmt.Sprintf("Vialync - %d 个活动连接", len(sessions)))
					}
					if !wasActive {
						wasActive = true
						blinkOn = true // dot starts visible, then toggles off on the next blink tick
						if t := getTray(); t != nil {
							t.SetIcon(trayIconConnBadge(redIcon, 255))
						}
					}
				} else if wasActive {
					wasActive = false
					if t := getTray(); t != nil {
						t.SetIcon(trayIconBytes())
						t.SetTooltip("Vialync - 在线")
					}
				}

				// session add/remove -> desktop notification (consistent with the icon: based on
				// active-session file additions/removals, not log line counts):
				//   · active session added -> "Someone is connecting to your device"
				//   · active session removed -> "Someone disconnected"
				// Comparing by session ID naturally supports multiple controllers connected at once,
				// each triggering independently with clear direction.
				// (The old logic judged by sessions.log line counts, but EndSession appends a line to
				// that file, so a disconnect was also misjudged as a new connection and popped
				// "Someone is connecting to your device".)
				cur := map[string]ActiveSessionInfo{}
				for _, s := range sessions {
					cur[s.ID] = s
				}
				for id, s := range cur {
					if _, ok := knownActive[id]; !ok {
						notifyViaTray("vialync：有新设备正在连接",
							fmt.Sprintf("模式：%s | 来源：%s", s.Mode, s.Remote))
						log.Info("tray companion notify connect",
							zap.String("session", id), zap.String("remote", s.Remote))
					}
				}
				for id, s := range knownActive {
					if _, ok := cur[id]; !ok {
						notifyViaTray("vialync：连接已断开",
							fmt.Sprintf("模式：%s | 来源：%s | 已连接 %s", s.Mode, s.Remote, time.Since(s.StartedAt).Round(time.Second)))
						log.Info("tray companion notify disconnect",
							zap.String("session", id), zap.String("remote", s.Remote))
					}
				}
				knownActive = cur

				// Identity change (automatic device-code bump): notify once per notice. The durable record also
				// feeds the 设备识别码 row (deviceIDLabel) and `vialync status`.
				if n := LoadIdentityChange(); n != nil && n.At >= trayStartedAt && n.At != notifiedIdentityAt {
					notifiedIdentityAt = n.At
					notifyViaTray("vialync：设备识别码已变更",
						"旧码 "+formatDeviceID(n.OldDeviceID)+" → 新码 "+formatDeviceID(n.NewDeviceID)+
							"；旧识别码可在 Web 设备管理器删除")
					log.Info("tray companion notify identity change",
						zap.String("old_device_id", n.OldDeviceID), zap.String("new_device_id", n.NewDeviceID))
				}

			case <-blinkTicker.C:
				// red dot "appear → disappear": a clean two-state loop while there are active sessions — solid
				// red dot, then nothing (fully transparent icon), no intermediate alpha. A tray icon can't show
				// a visible gradient on a 16px dot; deliberate on/empty reads better than stutter.
				if wasActive {
					blinkOn = !blinkOn
					if t := getTray(); t != nil {
						if blinkOn {
							t.SetIcon(trayIconConnBadge(redIcon, 255))
						} else {
							t.SetIcon(trayIconEmpty())
						}
					}
				}
			}
		}
	}()

	if err := tray.Run(); err != nil {
		log.Warn("tray companion run error", zap.Error(err))
	}
	// This Run() loop belongs to the first tray instance only. On Linux, returning here means the polling
	// goroutine already re-registered the item (see trayRecreateOnShapeChange) and retired this instance —
	// it owns the live one, so keep blocking to hold the process (and thereby the poller and its tickers)
	// up. Serving stops for good when the deferred close(stopCh) runs on the other platforms' exit path.
	if trayRecreateOnShapeChange() {
		select {}
	}
	trayRunning.Store(false)
}

// rotateAccessKeyFromTray rotates the local Access Key once manually, called from the tray menu;
// platform implementations live in tray_manage_windows.go / tray_manage_other.go.
func rotateAccessKeyFromTray(cfg *config.Config) string { return rotateAccessKeyFromTrayImpl(cfg) }

// trayRecreateOnShapeChange reports whether a menu *shape* change (connections appearing/disappearing)
// must be presented to the desktop as a brand-new StatusNotifierItem instead of an in-place SetMenu.
//
// Linux panels (the GNOME appindicator extension and other dbusmenu hosts) keep the menu model they
// already fetched and merge a re-published subtree into it rather than re-reading the whole tree; as soon
// as the "活动连接" subtree gained children that surfaced as duplicated, greyed-out and misplaced entries.
// Re-registering the item makes the panel fetch the complete tree exactly once. Windows/macOS rebuild
// their native menu wholesale on SetMenu, so they keep the cheaper in-place path.
func trayRecreateOnShapeChange() bool { return runtime.GOOS == "linux" }

// notifyViaTray pops a tray notification on the tray instance that is currently registered. The instance is
// replaced on a menu-shape change (see trayRecreateOnShapeChange), so menu callbacks must look the current
// one up instead of capturing it.
func notifyViaTray(title, message string) {
	if t := getTray(); t != nil {
		t.ShowNotification(title, message)
	}
}

// buildTrayMenu builds the full tray menu (status + static items + active-connection groups +
// preferences + quit).
// Called via SetMenu to rebuild when the connection structure changes or the agent status flips;
// returns handles for in-place updates when the structure is unchanged.
func buildTrayMenu(cfg *config.Config, agentUp bool, sessions []ActiveSessionInfo) *menuHandles {
	h := &menuHandles{}
	menu := systray.NewMenu()
	h.menu = menu

	h.statusLast = agentStatusLabel(agentUp)
	h.statusItem = menu.Add(h.statusLast, nil)
	h.devLast = deviceIDLabel(cfg)
	h.devItem = menu.Add(h.devLast, nil)
	h.keyLast = accessKeyLabel()
	h.keyItem = menu.Add(h.keyLast, nil)
	menu.AddSeparator()

	// Active connections: grouped under an "活动连接 (N)" submenu, one flat "disconnect ..." action per
	// controller inside it; grouping is by controller identity, not by the displayed address, and the whole
	// tree is re-registered on a shape change — see addCtrlActions and trayRecreateOnShapeChange.
	connSub := systray.NewMenu()
	h.connLast = fmt.Sprintf("活动连接 (%d)", len(sessions))
	h.connCont = menu.AddSubmenu(h.connLast, connSub)
	h.ctls = addCtrlActions(connSub, sessions)

	// Mobile file transfer: exactly two permission switches (read = whole-machine read-only browsing, write = the single
	// receiving folder) plus the folder actions that only make sense while receiving files. Every row shells out to
	// the same CLI verbs the terminal uses (see tray_files.go), so config rules stay in one place.
	// stateKey() carries both switches and the folder path, so a toggle rebuilds the menu.
	menu.AddSeparator()
	transferSub := systray.NewMenu()
	readOn := cfg.FileReadAllEnabled()  // opt-in: nil config / missing key => off
	writeOn := cfg.FileWriteEnabledOn() // opt-in: nil config / missing key => off
	readLabel := "开启读权限"
	if readOn {
		readLabel = "关闭读权限"
	}
	transferSub.Add(readLabel, func() {
		notifyViaTray("vialync：移动端文件传输", setReadPermissionFromTray(!readOn))
	})
	writeLabel := "开启写权限"
	if writeOn {
		writeLabel = "关闭写权限"
	}
	transferSub.Add(writeLabel, func() {
		notifyViaTray("vialync：移动端文件传输", setWritePermissionFromTray(!writeOn))
	})
	if writeOn {
		transferSub.AddSeparator()
		transferSub.Add("打开文件接收目录", func() {
			notifyViaTray("vialync：移动端文件传输", openUploadDirFromTray(cfg))
		})
		transferSub.Add("修改文件接收目录…", func() {
			notifyViaTray("vialync：移动端文件传输", changeUploadDirFromTray())
		})
	}
	menu.AddSubmenu("移动端文件传输", transferSub)

	// Remote power: OFF by default and destructive, so it is a single explicit switch. stateKey() carries it, so
	// the label flips after a toggle; the row shells out to `vialync power on|off` like the file switches do.
	powerOn := cfg != nil && cfg.PowerControlEnabled
	powerSub := systray.NewMenu()
	powerLabel := "开启电源操作"
	if powerOn {
		powerLabel = "关闭电源操作"
	}
	powerSub.Add(powerLabel, func() {
		notifyViaTray("vialync：电源操作", setPowerControlFromTray(!powerOn))
	})
	powerSub.Add("开启后手机可重启/关机本机", nil)
	menu.AddSubmenu("电源操作", powerSub)

	// Recycle bin: remote deletes are permanent by default, so this submenu stays hidden unless the bin was
	// explicitly enabled (`file_trash_disabled: false` / `vialync files trash on`). When shown, each row restores
	// one entry to the path it was deleted from (through the same helper as `files trash restore`); the row set is
	// part of the menu shape, so stateKey() carries a trash fingerprint and a deletion rebuilds the menu.
	menu.AddSeparator()
	if cfg != nil && !cfg.FileTrashOff() {
		trashEntries, trashTotal := loadTrayTrash(cfg)
		trashSub := systray.NewMenu()
		menu.AddSubmenu(fmt.Sprintf("回收站 (%d)", trashTotal), trashSub)
		if trashTotal == 0 {
			trashSub.Add("没有可恢复的已删除文件", nil)
		}
		multiRoot := len(writableRoots(cfg)) > 1
		for _, e := range trashEntries {
			row := e
			trashSub.Add("恢复："+trayTrashLabel(row, multiRoot), func() {
				notifyViaTray("vialync：回收站", restoreTrashFromTray(row.RootPath, row.Entry))
			})
		}
		if trashTotal > len(trashEntries) {
			trashSub.Add(fmt.Sprintf("…另有 %d 项（vialync files trash list）", trashTotal-len(trashEntries)), nil)
		}
	}

	// View the Access Key: the key file is Administrator-only (P1-03), so the tray cannot read it. This
	// spawns an elevated child that shows the key in a message box and copies it to the clipboard — one
	// UAC confirmation instead of asking the user to open an elevated terminal.
	menu.Add("查看临时密码（需管理员确认）", func() {
		if msg := revealKeyFromTray(); msg != "" {
			notifyViaTray("vialync：临时密码", msg)
		}
	})

	// manually rotate the local Access Key: spawns a child process running `vialync key rotate
	// <local device id>`, which goes through the CLI -> CP push to have the local core agent rotate
	// immediately. The companion process itself has no CP connection.
	menu.Add("轮换临时密码", func() {
		notifyViaTray("vialync：轮换临时密码", rotateAccessKeyFromTray(cfg))
	})

	// Agent start/stop is intentionally not exposed as toggle menu items: the tray and the core agent
	// are now managed as one unit, and the agent's lifecycle belongs to the system service / platform
	// service manager (the tray cannot meaningfully toggle a root-level service). Quit below handles
	// stopping the managed end where the tray has the capability.

	// Windows: optional boot autostart. Once installed as a system service, the core agent is run by
	// the SCM before login and can be SSH-ed without logging in (aligned with todesk/rustdesk);
	// on non-Windows platforms the menu notes it is managed by the system service.
	// Single toggle item: shows "Install as autostart service" when not installed and "Remove
	// autostart service" when installed, so the current state is always obvious.
	menu.AddSeparator()
	if serviceInstalled() {
		menu.Add("移除开机自启服务", func() {
			notifyViaTray("vialync：开机自启", removeAgentService())
		})
	} else {
		menu.Add("安装为开机自启服务", func() {
			notifyViaTray("vialync：开机自启", installAgentService())
		})
	}
	menu.AddSeparator()

	// Console: jump to the web console device detail page for this device. Opening the device
	// page without a login is redirected to /login by the web server's auth gate, satisfying the
	// "go to the login page when not logged in" behavior.
	menu.Add("控制台", func() {
		openURL(consoleURL(cfg))
	})
	menu.AddSeparator()
	menu.Add("退出", func() {
		// Exiting the tray is meant to shut down the whole managed end. The tray itself cannot stop the
		// root/systemd-managed agent directly (pkexec is unreliable from a process with no controlling
		// terminal), so it writes a stop request file; the privileged core agent polls that file and,
		// on seeing it, stops itself (systemctl/sc stop). The tray then exits — the agent follows it down.
		if err := RequestAgentExit(); err != nil {
			// Security-first: a non-admin tray cannot stop the machine-wide service. Exiting the tray is still
			// useful, but the user must be told the agent keeps running.
			notifyViaTray("vialync：代理", "无法停止系统代理（需要管理员权限）；托盘已退出，代理继续运行。")
		} else {
			notifyViaTray("vialync：代理", "正在停止代理…")
		}
		// (P3-92) os.Exit bypasses RunTrayCompanion's deferred removeTrayPid, which would leave tray.pid on
		// disk; a later restart then misreads it as "another tray running" and never opens. Remove it here.
		removeTrayPid()
		if t := getTray(); t != nil {
			t.Remove()
		}
		os.Exit(0)
	})

	return h
}

// consoleURL derives the web console URL for this device from the Control Plane address.
// Returns the device detail page (https://host/device/<id>) when a device ID is known; if the user is
// not logged in (no token) or the device hasn't been registered yet, it falls back to the login page,
// which the web server also redirects to when authentication is required.
func consoleURL(cfg *config.Config) string {
	host := ""
	if cfg != nil && cfg.ControlPlane != "" {
		if h, _, err := net.SplitHostPort(cfg.ControlPlane); err == nil {
			host = h
		} else {
			host = cfg.ControlPlane
		}
	}
	if host == "" {
		host = "vialync.cn"
	}
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		// local web console defaults to HTTP on the management port
		return fmt.Sprintf("http://%s:4244/device/%s", host, cfg.DeviceID)
	}
	if cfg.DeviceID != "" && cfg.Token != "" {
		return fmt.Sprintf("https://%s/device/%s", host, cfg.DeviceID)
	}
	return fmt.Sprintf("https://%s/login", host)
}

// ctrlActionLabel builds the label of a controller's disconnect action from the address to display and its
// connections. It folds the connection detail the tray used to show on a separate (disabled) info line —
// online time and mode — into the action label, since the menu no longer nests a per-controller submenu. The
// oldest connection's duration is the one shown, so the displayed time keeps growing while that controller
// stays connected.
func ctrlActionLabel(addr string, g []ActiveSessionInfo) string {
	oldest := g[0]
	for _, s := range g[1:] {
		if s.StartedAt.Before(oldest.StartedAt) {
			oldest = s
		}
	}
	if len(g) == 1 {
		return fmt.Sprintf("断开 %s 的连接 · 在线 %s · %s",
			addr, time.Since(oldest.StartedAt).Round(time.Second), oldest.Mode)
	}
	return fmt.Sprintf("断开 %s 的全部 %d 条连接", addr, len(g))
}

// addCtrlActions appends one disconnect action per controller to the "活动连接" submenu, with no disabled
// filler rows and nothing nested deeper.
//
// Grouping is by sessionGroupKey (the controller's key fingerprint) rather than by the displayed address, so
// controllers reached through the same relay stay separate entries.
//
// Nothing is nested deeper because the GNOME appindicator panel (a dbusmenu client) mis-renders the rows that
// follow a submenu carrying children: that client diffs children by position, while gogpu/systray assigns
// dbusmenu item ids by depth-first position — so such a submenu takes the id right after its parent and leaves
// a numbering gap in the parent's child list. The tree is therefore also re-registered as a whole on a shape
// change instead of being mutated (see trayRecreateOnShapeChange).
func addCtrlActions(menu *systray.Menu, sessions []ActiveSessionInfo) []*ctrlView {
	var order []string
	groups := make(map[string][]ActiveSessionInfo)
	for _, s := range sessions {
		k := sessionGroupKey(s)
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], s)
	}

	// Controllers reached through the same relay share one displayed address, so append the short group key
	// to keep their rows tellable apart (until the address itself carries the controller's).
	addrCount := map[string]int{}
	for _, k := range order {
		addrCount[groupAddr(groups[k])]++
	}

	var out []*ctrlView
	for _, k := range order {
		key := k
		g := groups[k]
		addr := groupAddr(g)
		if addrCount[addr] > 1 {
			addr = fmt.Sprintf("%s (%s)", addr, key)
		}
		lbl := ctrlActionLabel(addr, g)
		item := menu.Add(lbl, func() {
			disconnectGroup(key)
		})
		out = append(out, &ctrlView{key: k, addr: addr, item: item, lastText: lbl})
	}
	return out
}

// setLabelIfChanged publishes a label to the desktop only when it actually differs from the last one sent.
// Each change becomes a D-Bus property update, and re-publishing identical text (status/device id/key on
// every 2s tick) is pure traffic — and, on Linux, extra chances for the panel's incremental menu handling
// to misbehave.
func setLabelIfChanged(item *systray.MenuItem, last *string, label string) {
	if label == *last {
		return
	}
	*last = label
	item.SetLabel(label)
}

// updateInPlace refreshes dynamic labels in place when the structure is unchanged
// (status/device ID/Key/online time).
func updateInPlace(h *menuHandles, cfg *config.Config, agentUp bool, sessions []ActiveSessionInfo) {
	setLabelIfChanged(h.statusItem, &h.statusLast, agentStatusLabel(agentUp))
	setLabelIfChanged(h.devItem, &h.devLast, deviceIDLabel(cfg))
	setLabelIfChanged(h.keyItem, &h.keyLast, accessKeyLabel())
	setLabelIfChanged(h.connCont, &h.connLast, fmt.Sprintf("活动连接 (%d)", len(sessions)))

	for _, c := range h.ctls {
		var g []ActiveSessionInfo
		for _, s := range sessions {
			if sessionGroupKey(s) == c.key {
				g = append(g, s)
			}
		}
		if len(g) > 0 {
			setLabelIfChanged(c.item, &c.lastText, ctrlActionLabel(c.addr, g))
		}
	}
}

// tooltipFor generates the tray hover tooltip text.
func tooltipFor(agentUp bool, sessions []ActiveSessionInfo) string {
	if !agentUp {
		return "Vialync - 已停止"
	}
	if n := len(sessions); n > 0 {
		return fmt.Sprintf("Vialync - %d 个活动连接", n)
	}
	return "Vialync - 在线"
}
