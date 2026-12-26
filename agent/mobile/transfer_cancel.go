package mobile

import "time"

// transferCloseTimeout bounds Close/AwaitDone so Kotlin never blocks forever on a stuck tunnel
// (ANDROID-P2-01). Callers may pass an explicit value in milliseconds.
const transferCloseTimeout = 5 * time.Second

// waitTransferDone waits for a transfer's done channel; false means the timeout expired first.
func waitTransferDone(done <-chan struct{}, timeoutMs int32) bool {
	timeout := transferCloseTimeout
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}
