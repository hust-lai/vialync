//go:build !linux

package agent

func sessionFileServiceForBackend(base *fileService, _ fileOps, _ []*fileRoot) *fileService {
	return base
}
