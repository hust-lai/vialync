//go:build windows

package agent

import (
	"io"
	"os"
	"syscall"
)

// dialTrayLinkPipe opens the link daemon's named pipe as an ordinary local user. The pipe's DACL admits
// Authenticated Users read/write; per-request authorization happens inside the daemon from the caller SID.
func dialTrayLinkPipe(path string) (io.ReadWriteCloser, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
