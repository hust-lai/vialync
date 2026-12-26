package agent

import (
	"encoding/json"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// traySessionWire is the JSON shape served by the link daemon's "active-sessions" read kind.
type traySessionWire struct {
	ID        string `json:"id"`
	StartedAt int64  `json:"started_at"`
	Mode      string `json:"mode"`
	Remote    string `json:"remote"`
	Peer      string `json:"peer"`
}

// trayActiveSessions returns the active sessions for the tray icon/menu/notifications.
//
// The session state dir is restricted to the agent's account (LocalSystem / root unless config_readable is
// on), so the unprivileged desktop tray cannot list it directly in system-service mode. When the local read
// fails, ask the privileged link daemon over its local IPC — the same source `vialync who` delegates to.
func trayActiveSessions() []ActiveSessionInfo {
	sessions, err := readActiveSessions()
	if err == nil {
		noteTraySessionsError("")
		return sessions
	}
	sessions, qerr := queryDaemonActiveSessions()
	if qerr != nil {
		noteTraySessionsError("local: " + err.Error() + " | daemon: " + qerr.Error())
		return nil
	}
	noteTraySessionsError("")
	return sessions
}

func queryDaemonActiveSessions() ([]ActiveSessionInfo, error) {
	msg, err := queryLinkDaemonRead("active-sessions")
	if err != nil {
		return nil, err
	}
	return decodeActiveSessionsJSON(msg)
}

func decodeActiveSessionsJSON(raw string) ([]ActiveSessionInfo, error) {
	var rows []traySessionWire
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return nil, err
	}
	out := make([]ActiveSessionInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, ActiveSessionInfo{
			ID:        r.ID,
			StartedAt: time.Unix(r.StartedAt, 0),
			Mode:      r.Mode,
			Remote:    r.Remote,
			Peer:      r.Peer,
		})
	}
	return out, nil
}

var (
	traySessionsErrMu      sync.Mutex
	traySessionsErrLastMsg string
)

// noteTraySessionsError logs only when the combined failure reason changes, so a persistent permission/IPC
// problem does not flood the tray log every 2-second poll.
func noteTraySessionsError(msg string) {
	traySessionsErrMu.Lock()
	prev := traySessionsErrLastMsg
	traySessionsErrLastMsg = msg
	traySessionsErrMu.Unlock()
	if msg != "" && msg != prev {
		log.Warn("tray: cannot read active sessions and daemon fallback failed", zap.String("detail", msg))
	}
}
