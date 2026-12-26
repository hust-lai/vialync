//go:build !windows

// link_socket_unix.go implements the link daemon's local IPC transport on Unix as a Unix-domain socket.
//
// A loopback TCP listener can only authenticate with a shared token published in link.info — which every
// local user could read. A Unix socket lets the server resolve the peer's UID (SO_PEERCRED on Linux,
// LOCAL_PEERCRED on macOS), so:
//   - link.info no longer needs to carry a credential (it is just the socket path);
//   - machine-wide operations can require root/an administrator instead of "anyone who read the token".
package main

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hust-lai/vialync/core/transport"
)

// linkSocketPath returns the machine-wide IPC socket path (inside the config dir, next to link.info).
func linkSocketPath() (string, error) {
	dir, err := transport.MachineConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "link.sock"), nil
}

// newSocketListener creates the Unix-domain socket listener, replacing a stale socket left by a crashed
// daemon. The socket is world-connectable (0666) on purpose: every local user is treated as a device owner,
// so reads and connections (status/devices/ssh/sftp/scp/forward) must work without sudo — a ProxyCommand-based
// SSH client cannot answer a password prompt. Authorization is NOT the file mode: each request is checked
// against the peer UID read from the connection, and machine-wide writes still require root or the admin group.
func newSocketListener() (net.Listener, string, error) {
	p, err := linkSocketPath()
	if err != nil {
		return nil, "", err
	}
	// A leftover socket file from a previous run would make Listen fail with "address already in use".
	_ = os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, "", err
	}
	if err := restrictSocketPermission(p); err != nil {
		_ = ln.Close()
		_ = os.Remove(p)
		return nil, "", err
	}
	return ln, p, nil
}

// restrictSocketPermission makes the machine IPC socket reachable by every local user (0666). This is safe
// because reachability alone grants nothing: the daemon identifies the caller via SO_PEERCRED and enforces the
// operation matrix (data operations for any identified local user; machine writes for root/admin only).
func restrictSocketPermission(path string) error {
	return os.Chmod(path, 0666)
}

// adminGroupGID returns the gid of the first conventional administrator group (sudo/wheel/admin), if any.
// Used only to grant that group access to the machine IPC socket; it never decides authorization on its
// own (authorization is per-connection from SO_PEERCRED in unixUIDAllowed).
func adminGroupGID() (int, bool) {
	for _, name := range []string{"sudo", "wheel", "admin"} {
		g, err := user.LookupGroup(name)
		if err != nil {
			continue
		}
		gid, err := strconv.Atoi(g.Gid)
		if err != nil {
			continue
		}
		return gid, true
	}
	return 0, false
}

// dialLinkSocket connects to the daemon's Unix-domain socket.
func dialLinkSocket(path string) (net.Conn, error) {
	return net.DialTimeout("unix", path, 2*time.Second)
}

// removeLinkSocket removes the socket file when the daemon stops.
func removeLinkSocket(path string) { _ = os.Remove(path) }

// platformPeerCaller resolves the identity of a Unix-socket IPC caller from SO_PEERCRED / LOCAL_PEERCRED.
// It returns ok=false when the peer UID cannot be read (non-Unix connection or a failed socket option), so
// handleIPC can fail closed instead of treating an unknown caller as trusted.
func platformPeerCaller(c net.Conn) (linkCaller, bool) {
	uid, ok := unixPeerUID(c)
	if !ok {
		return linkCaller{}, false
	}
	return linkCaller{
		identified: true,
		admin:      unixUIDAllowed(uid),
		self:       uid == uint32(os.Getuid()),
	}, true
}

// unixUIDAllowed is the pure authorization decision: uid 0, or an account in an administrator group.
// Factored out for unit testing.
func unixUIDAllowed(uid uint32) bool {
	if uid == 0 {
		return true
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range gids {
		g, gerr := user.LookupGroupId(gid)
		if gerr != nil {
			continue
		}
		switch strings.ToLower(g.Name) {
		case "sudo", "wheel", "admin":
			return true
		}
	}
	return false
}
