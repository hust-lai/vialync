// notify.go Controlled-session connection indicator (phase D): session notification + recent connection audit.
//
// Responsibilities:
//   - Record the recent connection (time/source/mode/duration) when a session ends, for display
//     in the tray and CLI
//     (each session writes one line only at end, with real duration, to avoid duplicates caused
//     by recording the same connection twice; at connect time only the active-session file is
//     written, see sessions.go)
//   - Trigger a desktop notification when a session is established (tray notification preferred,
//     otherwise notifyViaCommand as fallback)
//   - With no GUI (headless), fall back to log-only output, producing no dependencies
//
// Trigger points: StartTunnel (P2P) and handleRelay (Relay) call NotifySession after establishing
// a session.
// Cross-platform: hasGUI / notifyViaCommand are platform-specific implementations, see
// notify_linux.go / notify_gui.go.

package agent

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// ===== recent session records =====

type recentSession struct {
	Time     time.Time
	Mode     string        // p2p / relay
	Kind     string        // ssh / sftp / forward / relay / unknown
	Remote   string        // source address
	Duration time.Duration // session duration
}

// SessionKind connection type constants (used to distinguish business types in sessions.log and
// in the display layer).
const (
	SessionKindSSH     = "ssh"
	SessionKindSFTP    = "sftp"
	SessionKindSCP     = "scp"
	SessionKindRSync   = "rsync"
	SessionKindForward = "forward"
	SessionKindFile    = "file"
	// SessionKindKeyInstall is its own authorization kind: a session admitted only to write one public key to
	// authorized_keys. It never implies ssh/sftp/forward reach (AGENT-P1-01).
	SessionKindKeyInstall = "keyinstall"
	SessionKindRelay      = "relay"
	SessionKindUnknown    = "unknown"
)

const maxRecentSessions = 20

var (
	recentMu   sync.Mutex
	recentSess []recentSession
)

// sessionLogPath returns the recent-connection audit file (~/.vialync/sessions.log).
// It is read by standalone processes (e.g. `vialync sessions`); each line:
// unix-seconds|mode|type|source|duration-seconds.
// Compatible with the old format used before 2026-08-19 (no type column):
// unix-seconds|mode|source|duration-seconds -> type = unknown.
func sessionLogPath() string {
	dir, err := transport.MachineLogDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "sessions.log")
}

// appendSessionLog appends a session record to the audit file.
// (P3-86) All writes here are intentionally best-effort: an unwritable session log must never break the
// session/session-display path it is only decorating, so every error is a silent return / write-ignored.
func appendSessionLog(s recentSession) {
	path := sessionLogPath()
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	if s.Kind == "" {
		s.Kind = SessionKindUnknown
	}
	line := fmt.Sprintf("%d|%s|%s|%s|%d\n",
		s.Time.Unix(), s.Mode, s.Kind, s.Remote, int(s.Duration.Seconds()))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

func recordSession(s recentSession) {
	recentMu.Lock()
	defer recentMu.Unlock()
	recentSess = append([]recentSession{s}, recentSess...)
	if len(recentSess) > maxRecentSessions {
		recentSess = recentSess[:maxRecentSessions]
	}
	// persist for query by standalone processes
	appendSessionLog(s)
}

// RecentSessionInfo session info exported to the display layer.
type RecentSessionInfo struct {
	Time     time.Time
	Mode     string
	Kind     string
	Remote   string
	Duration time.Duration
}

// RecentSessions returns a snapshot of recent sessions (newest first).
func RecentSessions() []RecentSessionInfo {
	recentMu.Lock()
	defer recentMu.Unlock()
	out := make([]RecentSessionInfo, 0, len(recentSess))
	for _, s := range recentSess {
		out = append(out, RecentSessionInfo{
			Time:     s.Time,
			Mode:     s.Mode,
			Kind:     s.Kind,
			Remote:   s.Remote,
			Duration: s.Duration,
		})
	}
	return out
}

// SessionsFromLog reads all sessions from the audit file (newest first).
// Used by the `vialync sessions` command; returns empty when the file is absent.
// Compatible with the old format (4 columns, no Kind): when the 3rd column is numeric (duration)
// it is treated as the old format and Kind is filled with unknown.
func SessionsFromLog() []RecentSessionInfo {
	path := sessionLogPath()
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []RecentSessionInfo
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "|")
		if len(parts) < 4 {
			continue
		}
		ts, err1 := strconv.ParseInt(parts[0], 10, 64)
		if err1 != nil {
			continue
		}
		mode := parts[1]
		var kind, remote, durStr string
		// distinguish old vs new format:
		// new format 5 columns: ts|mode|kind|remote|dur
		// old format 4 columns: ts|mode|remote|dur  -> old-format 3rd column remote always contains ":",
		// 4th column is pure digits
		if len(parts) == 4 {
			kind = SessionKindUnknown
			remote = parts[2]
			durStr = parts[3]
		} else {
			kind = parts[2]
			remote = parts[3]
			durStr = parts[4]
		}
		dur, err2 := strconv.ParseInt(durStr, 10, 64)
		if err2 != nil {
			continue
		}
		out = append(out, RecentSessionInfo{
			Time:     time.Unix(ts, 0),
			Mode:     mode,
			Kind:     kind,
			Remote:   remote,
			Duration: time.Duration(dur) * time.Second,
		})
	}
	// newest first
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out
}

// ===== notifications =====

// logAndNotify notification entry point: writes a log line + attempts a desktop notification.
// When the tray is running (trayRunning set by tray.go) it also sends a tray notification.
func logAndNotify(title, body string) {
	log.Info(title, zap.String("detail", body))
	if trayRunning.Load() {
		if t := getTray(); t != nil {
			t.ShowNotification(title, body)
			return
		}
	}
	notifyViaCommand(title, body)
}

// ===== public API =====

// NotifySession called when a session is established: registers the active session + records +
// sends a desktop notification.
// Returns the session ID (used by EndSession and "disconnect by session"; may be empty to
// indicate registration failure).
// kind: business type (ssh/sftp/forward/relay), empty falls back to unknown.
// peer: stable identity of the controlling end (peer static-key fingerprint), used to group the tray menu
// by controller instead of by the (relay-substituted) transport address — see ActiveSessionInfo.Peer.
func NotifySession(mode, remote, peer, kind string) string {
	if kind == "" {
		kind = SessionKindUnknown
	}
	sid := startSession(mode, remote, peer)
	// Note: no audit log is written here. sessions.log records once at session end with the real
	// duration, to avoid a duplicate entry being appended at both connect and end (see EndSession).
	logAndNotify("vialync：有新设备正在连接",
		"类型："+kind+" | 模式："+mode+" | 来源："+remote)
	return sid
}

// EndSession called when a session ends, back-fills the duration and ends the active session.
func EndSession(sid, mode, remote, kind string, startedAt time.Time) {
	if kind == "" {
		kind = SessionKindUnknown
	}
	d := time.Since(startedAt)
	recordSession(recentSession{Time: startedAt, Mode: mode, Kind: kind, Remote: remote, Duration: d})
	endSession(sid)
	logAndNotify("vialync：会话已结束",
		"类型："+kind+" | 模式："+mode+" | 来源："+remote+" | 时长："+d.Round(time.Second).String())
}

// KeyRotated called after manually rotating the Key, sends a notification.
func KeyRotated() {
	logAndNotify("vialync：临时密码已轮换", "新密钥已生效，旧密钥立即失效")
}

// NotifyIdentityChanged surfaces an automatic device-code change on the desktop (tray notification, with
// notify-send as the fallback). It complements the durable notice written by RecordIdentityChange: the
// agent's stderr only reaches journald/Session-0, so without this the user learns about the change only by
// spotting a same-name duplicate in `vialync devices`.
func NotifyIdentityChanged(oldID, newID string) {
	logAndNotify("vialync：设备识别码已变更",
		"旧识别码 "+oldID+" → 新识别码 "+newID+"；旧识别码可在 Web 设备管理器删除")
}

// NotifyUpgradeRequired surfaces a Control Plane version-floor rejection on the desktop. The agent's own output
// goes to journald/Session-0, so without this the user would only ever see "offline" and have no idea that an
// upgrade is what unblocks the device.
func NotifyUpgradeRequired(detail string) {
	logAndNotify("vialync：客户端版本过旧，已被服务器拒绝", detail+"\n升级后会自动重连。")
}
