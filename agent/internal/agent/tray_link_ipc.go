package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hust-lai/vialync/core/transport"
)

// trayLinkInfo mirrors the subset of link.info the tray needs to reach the link daemon's local IPC.
type trayLinkInfo struct {
	Port   int    `json:"port"`
	Token  string `json:"token"`
	Socket string `json:"socket"`
	Pipe   string `json:"pipe"`
}

// queryLinkDaemonRead asks the local link daemon to answer a read-only query (kind) and returns the reply
// text. It supports every IPC transport the daemon may publish (Unix socket, loopback TCP, Windows pipe),
// because the tray fallback is used exactly when the tray cannot read the daemon-owned files itself.
func queryLinkDaemonRead(kind string) (string, error) {
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(dir, "link.info"))
	if err != nil {
		return "", err
	}
	var info trayLinkInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return "", err
	}
	conn, err := dialTrayLinkIPC(info)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	// The connection may be a named pipe without deadline support; closing it from the timer unblocks any
	// stuck Read/Write consistently across transports.
	timer := time.AfterFunc(5*time.Second, func() { _ = conn.Close() })
	defer timer.Stop()

	if err := json.NewEncoder(conn).Encode(map[string]string{"t": "read", "token": info.Token, "kind": kind}); err != nil {
		return "", err
	}
	var rep struct {
		T   string `json:"t"`
		Msg string `json:"msg"`
	}
	if err := json.NewDecoder(conn).Decode(&rep); err != nil {
		return "", fmt.Errorf("等待连接守护进程回复：%w", err)
	}
	if rep.T != "ok" {
		return "", fmt.Errorf("link daemon: %s", strings.TrimSpace(rep.Msg))
	}
	return rep.Msg, nil
}

func dialTrayLinkIPC(info trayLinkInfo) (io.ReadWriteCloser, error) {
	switch {
	case info.Socket != "":
		conn, err := net.DialTimeout("unix", info.Socket, 2*time.Second)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case info.Port > 0:
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", info.Port), 2*time.Second)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case info.Pipe != "":
		return dialTrayLinkPipe(info.Pipe)
	default:
		return nil, fmt.Errorf("link daemon published no usable IPC transport (port=%d socket=%q pipe=%q)",
			info.Port, info.Socket, info.Pipe)
	}
}
