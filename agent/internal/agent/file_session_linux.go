//go:build linux

package agent

// sessionFileServiceForBackend re-indexes roots using the paths canonicalized by each worker.
func sessionFileServiceForBackend(base *fileService, ops fileOps, served []*fileRoot) *fileService {
	if routed, ok := ops.(*linuxRoutedOps); ok {
		return routed.servedFileService(base, served)
	}
	return base
}
