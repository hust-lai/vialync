//go:build !windows && !linux

// file_worker_unsupported.go no worker transport on this platform. macOS keeps the agent in the user's own
// context, so bindReadOps always uses the in-process backend and these are never called.

package agent

import (
	"errors"
	"net"
)

func listenFileWorker() (net.Listener, string, []byte, error) {
	return nil, "", nil, errors.New("此平台不需要文件 worker")
}

func dialFileWorkerConn([]*fileRoot) (net.Conn, *workerAuth, error) {
	return nil, nil, errors.New("此平台不需要文件 worker")
}

func dialPrivilegedFileWorker(*fileService) ([]*fileRoot, fileOps, error) {
	return nil, nil, errors.New("此平台不需要文件 worker")
}

// dialOwnFileWorker is never used on a platform without a worker transport.
func dialOwnFileWorker() (net.Conn, *workerAuth, error) {
	return nil, nil, errors.New("此平台不需要文件 worker")
}

// workerSelfIdentity is never used on a platform without a worker transport.
func workerSelfIdentity() workerPeerIdentity { return workerPeerIdentity{} }
