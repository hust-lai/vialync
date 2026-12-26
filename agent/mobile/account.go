// account.go: the account-session registry (ANDROID-P1-06).
//
// Every cancelable data handle created for the logged-in account — uploaders, path uploaders,
// downloaders and connected browse sessions — registers here. Logout calls CloseAllSessions, which
// aborts them all (closing dial-in-flight descriptors and tunnels) and then waits a bounded time for
// their goroutines to exit, so a late worker cannot keep using an account that already logged out.
package mobile

import (
	"sync"
	"time"
)

// accountSession is one data handle owned by the current account. abort must be safe to call
// concurrently with the handle's normal lifecycle and must unblock a goroutine stuck in a read or
// dial; doneCh is closed once that goroutine has exited (or immediately when it never started).
type accountSession interface {
	abort()
	doneCh() <-chan struct{}
}

var (
	accountSessionsMu sync.Mutex
	accountSessions   = map[accountSession]struct{}{}
	// closeEpoch changes on every Logout snapshot. Registration paths compare it after registering
	// so a handle created concurrently with CloseAllSessions cannot escape the abort sweep.
	closeEpoch uint64
)

func accountCloseEpoch() uint64 {
	accountSessionsMu.Lock()
	defer accountSessionsMu.Unlock()
	return closeEpoch
}

// registerAccountSession tracks s until logout or until the returned release function runs.
func registerAccountSession(s accountSession) func() {
	if s == nil {
		return func() {}
	}
	accountSessionsMu.Lock()
	accountSessions[s] = struct{}{}
	accountSessionsMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			accountSessionsMu.Lock()
			delete(accountSessions, s)
			accountSessionsMu.Unlock()
		})
	}
}

// CloseAllSessions aborts every registered handle and waits up to wait for the underlying goroutines.
// Handles that never started are aborted (and their descriptors released) before being waited on, so
// they return immediately instead of pinning the caller for the whole budget.
func CloseAllSessions(wait time.Duration) {
	accountSessionsMu.Lock()
	sessions := make([]accountSession, 0, len(accountSessions))
	for s := range accountSessions {
		sessions = append(sessions, s)
	}
	accountSessions = map[accountSession]struct{}{}
	closeEpoch++
	accountSessionsMu.Unlock()
	for _, s := range sessions {
		s.abort()
	}
	deadline := time.Now().Add(wait)
	for _, s := range sessions {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return
		}
		select {
		case <-s.doneCh():
		case <-time.After(remaining):
			return
		}
	}
}

// sessionCount reports how many handles are still registered (tests/diagnostics).
func sessionCount() int {
	accountSessionsMu.Lock()
	defer accountSessionsMu.Unlock()
	return len(accountSessions)
}

// closedChan is returned by synchronous handles, whose abort already completed all work.
var closedChan = func() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()
