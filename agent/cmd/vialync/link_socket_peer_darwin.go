//go:build darwin

package main

import (
	"net"

	"golang.org/x/sys/unix"
)

// unixPeerUID reads the peer UID on macOS via LOCAL_PEERCRED (struct xucred).
func unixPeerUID(c net.Conn) (uint32, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var (
		cred *unix.Xucred
		cerr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, false
	}
	if cerr != nil || cred == nil {
		return 0, false
	}
	return cred.Uid, true
}
