//go:build linux

package main

import (
	"net"
	"syscall"
)

// unixPeerUID reads the peer UID from SO_PEERCRED.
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
		cred *syscall.Ucred
		cerr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, false
	}
	if cerr != nil || cred == nil {
		return 0, false
	}
	return cred.Uid, true
}
