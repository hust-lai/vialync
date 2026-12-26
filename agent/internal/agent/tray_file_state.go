package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// trayFileState is the non-secret file/power menu snapshot served by the root link daemon when the desktop
// tray cannot read config.yaml itself. Pointer booleans preserve the persisted opt-in semantics.
type trayFileState struct {
	FileReadAll         *bool             `json:"file_read_all"`
	FileWriteEnabled    *bool             `json:"file_write_enabled"`
	FileUploadDir       string            `json:"file_upload_dir"`
	FileRoots           []config.FileRoot `json:"file_roots"`
	FileTrashDisabled   *bool             `json:"file_trash_disabled"`
	PowerControlEnabled bool              `json:"power_control_enabled"`
}

var (
	trayFileStateMu    sync.Mutex
	trayFileStateValue *trayFileState
	trayFileStateNext  time.Time
	trayFileStateFetch bool
	trayFileStateErr   string
)

// mergeTrayFileState overlays the daemon's authoritative file settings on the display fallback. It must never
// copy credentials or unrelated config fields. A nil state leaves cfg unchanged.
func mergeTrayFileState(cfg *config.Config, state *trayFileState) *config.Config {
	if state == nil {
		return cfg
	}
	if cfg == nil {
		cfg = config.Default()
	} else {
		clone := *cfg
		cfg = &clone
	}
	cfg.FileReadAll = state.FileReadAll
	cfg.FileWriteEnabled = state.FileWriteEnabled
	cfg.FileUploadDir = state.FileUploadDir
	cfg.FileRoots = state.FileRoots
	cfg.FileTrashDisabled = state.FileTrashDisabled
	cfg.PowerControlEnabled = state.PowerControlEnabled
	return cfg
}

// daemonTrayFileState returns a cached snapshot and starts a bounded background fetch when stale. The tray
// never blocks its 2s UI poll on local IPC; the next tick picks up a completed fetch.
func daemonTrayFileState() *trayFileState {
	trayFileStateMu.Lock()
	defer trayFileStateMu.Unlock()
	if !trayFileStateFetch && time.Now().After(trayFileStateNext) {
		trayFileStateFetch = true
		go fetchTrayFileState()
	}
	return trayFileStateValue
}

func fetchTrayFileState() {
	state, err := queryTrayFileState()
	trayFileStateMu.Lock()
	defer trayFileStateMu.Unlock()
	trayFileStateFetch = false
	if err != nil {
		if msg := err.Error(); msg != trayFileStateErr {
			trayFileStateErr = msg
			log.Warn("tray: daemon file state unavailable", zap.Error(err))
		}
		trayFileStateNext = time.Now().Add(identityRetryTTL)
		return
	}
	trayFileStateErr = ""
	trayFileStateValue = state
	trayFileStateNext = time.Now().Add(2 * time.Second)
}

func queryTrayFileState() (*trayFileState, error) {
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "link.info"))
	if err != nil {
		return nil, err
	}
	var info struct {
		Port   int    `json:"port"`
		Token  string `json:"token"`
		Socket string `json:"socket"`
		Pipe   string `json:"pipe"`
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, err
	}
	var conn net.Conn
	switch {
	case info.Socket != "":
		conn, err = net.DialTimeout("unix", info.Socket, 2*time.Second)
	case info.Port > 0:
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", info.Port), 2*time.Second)
	default:
		return nil, fmt.Errorf("link daemon has no usable file-state transport")
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(map[string]string{"t": "read", "token": info.Token, "kind": "filestate"}); err != nil {
		return nil, err
	}
	var rep struct {
		T   string `json:"t"`
		Msg string `json:"msg"`
	}
	if err := json.NewDecoder(conn).Decode(&rep); err != nil {
		return nil, err
	}
	if rep.T != "ok" {
		return nil, fmt.Errorf("link daemon: %s", strings.TrimSpace(rep.Msg))
	}
	var state trayFileState
	if err := json.Unmarshal([]byte(rep.Msg), &state); err != nil {
		return nil, err
	}
	return &state, nil
}
