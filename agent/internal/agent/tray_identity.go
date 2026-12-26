// tray_identity.go: resolve the machine identity (device id + Access Key) for the tray WITHOUT depending on
// file permissions.
//
// On a Linux system-mode install config.yaml / access_key are owned by root (0600) unless the install enabled
// config_readable, so the non-root desktop tray cannot read them and its "Device ID" / "Access Key" menu rows
// came up empty. The root link daemon already answers read-only queries for any local user over its local IPC
// (see cmd/vialync/link_read.go), so the tray asks the daemon as a fallback and caches the answer. The IPC
// transport is resolved from link.info: a Unix-domain socket in Linux system mode, loopback TCP on a portable
// install.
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

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// The tray polls this every couple of seconds, so the daemon is asked at most once per TTL (the device id is
// stable and the Access Key rotates at most once a day). A failure retries sooner, so a daemon that starts
// after the tray does not leave the rows blank for long.
const (
	identityRefreshTTL = 60 * time.Second
	identityRetryTTL   = 15 * time.Second
)

var (
	daemonIdentityMu    sync.Mutex
	daemonIdentityID    string
	daemonIdentityKey   string
	daemonIdentityNext  time.Time
	daemonIdentityFetch bool   // a background fetch is in flight
	daemonIdentityErr   string // last failure, so a repeated failure logs once instead of every retry
)

// daemonIdentity returns the machine identity served by the root link daemon (device id + current Access Key).
// It never blocks: the first call kicks off a background fetch and returns whatever is cached (empty until the
// fetch lands, which the tray's periodic menu refresh then picks up).
func daemonIdentity() (string, string) {
	daemonIdentityMu.Lock()
	defer daemonIdentityMu.Unlock()
	if !daemonIdentityFetch && time.Now().After(daemonIdentityNext) {
		daemonIdentityFetch = true
		go fetchDaemonIdentity()
	}
	return daemonIdentityID, daemonIdentityKey
}

func fetchDaemonIdentity() {
	id, key, err := queryDaemonIdentity()
	daemonIdentityMu.Lock()
	defer daemonIdentityMu.Unlock()
	daemonIdentityFetch = false
	if err != nil {
		// Log once per distinct failure: the retry runs every identityRetryTTL, and an unreadable/absent
		// daemon must not flood the tray log (which is the first place to look when the rows stay blank).
		if msg := err.Error(); msg != daemonIdentityErr {
			daemonIdentityErr = msg
			log.Warn("tray: daemon identity unavailable", zap.Error(err))
		}
		daemonIdentityNext = time.Now().Add(identityRetryTTL)
		return
	}
	daemonIdentityErr = ""
	daemonIdentityID, daemonIdentityKey = id, key
	daemonIdentityNext = time.Now().Add(identityRefreshTTL)
}

// queryDaemonIdentity asks the local link daemon for the machine identity as JSON, discovering it through the
// link.info record the daemon publishes (socket path, or loopback port + IPC token on a portable install).
// Windows' named-pipe transport is not handled here on purpose: there the tray can already read the machine
// files directly, so this fallback is not needed.
func queryDaemonIdentity() (string, string, error) {
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return "", "", err
	}
	data, err := os.ReadFile(filepath.Join(dir, "link.info"))
	if err != nil {
		return "", "", err
	}
	var info struct {
		Port   int    `json:"port"`
		Token  string `json:"token"`
		Socket string `json:"socket"`
		Pipe   string `json:"pipe"`
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return "", "", err
	}
	// The daemon publishes whichever transport it actually serves. Linux/macOS system mode uses a Unix-domain
	// socket (link.info carries "socket", port is 0); the per-user portable fallback publishes a loopback TCP
	// port + token; Windows prefers a named pipe, but there the tray can read the machine files directly and
	// never reaches this fallback. Only supporting TCP left the Linux tray permanently blank after the IPC
	// moved to a socket.
	var conn net.Conn
	switch {
	case info.Socket != "":
		conn, err = net.DialTimeout("unix", info.Socket, 2*time.Second)
	case info.Port > 0:
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", info.Port), 2*time.Second)
	case info.Pipe != "":
		return "", "", fmt.Errorf("link daemon serves a named pipe (%s); this fallback is unused on Windows", info.Pipe)
	default:
		return "", "", fmt.Errorf("link daemon published no usable IPC transport (port=%d socket=%q pipe=%q)",
			info.Port, info.Socket, info.Pipe)
	}
	if err != nil {
		return "", "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if err := json.NewEncoder(conn).Encode(map[string]string{"t": "read", "token": info.Token, "kind": "identity"}); err != nil {
		return "", "", err
	}
	var rep struct {
		T   string `json:"t"`
		Msg string `json:"msg"`
	}
	if err := json.NewDecoder(conn).Decode(&rep); err != nil {
		return "", "", err
	}
	if rep.T != "ok" {
		return "", "", fmt.Errorf("link daemon: %s", strings.TrimSpace(rep.Msg))
	}

	var ident struct {
		DeviceID  string `json:"device_id"`
		AccessKey string `json:"access_key"`
	}
	if err := json.Unmarshal([]byte(rep.Msg), &ident); err != nil {
		return "", "", err
	}
	return ident.DeviceID, ident.AccessKey, nil
}
