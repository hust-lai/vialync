//go:build !windows

package main

import (
	"errors"
	"net"
)

// dialLinkPipe never runs on non-Windows (link.info.Pipe is only ever set in Windows
// SYSTEM-service mode); it is a safety stub so dialLinkIPC can compile everywhere.
func dialLinkPipe() (net.Conn, error) {
	return nil, errors.New("此平台不支持命名管道")
}

// linkPipeName and linkServiceName are Windows-only constants; give them values here so the
// cross-platform link.go (which references them inside runtime.GOOS-guarded branches, but the
// compiler still requires the identifiers to resolve) compiles everywhere. They are never used on
// non-Windows as pipe/service identifiers.
const (
	linkPipeName    = `\\.\pipe\vialync-link`
	linkServiceName = "vialynclink"
)

// newPipeListener is Windows-only; never called on non-Windows (runtime.GOOS guard in d.run()).
// It is a stub so link.go compiles everywhere.
func newPipeListener() (net.Listener, error) {
	return nil, errors.New("此平台不支持命名管道监听器")
}
