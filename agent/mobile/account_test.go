package mobile

import (
	"errors"
	"testing"
	"time"
)

// fakeAccountSession stands in for an uploader/downloader/browse handle in registry tests.
type fakeAccountSession struct {
	aborted bool
	done    chan struct{}
}

func newFakeAccountSession() *fakeAccountSession {
	return &fakeAccountSession{done: make(chan struct{})}
}

func (f *fakeAccountSession) abort() {
	f.aborted = true
	close(f.done)
}

func (f *fakeAccountSession) doneCh() <-chan struct{} { return f.done }

func TestCloseAllSessionsAbortsRegisteredHandles(t *testing.T) {
	a, b := newFakeAccountSession(), newFakeAccountSession()
	registerAccountSession(a)
	registerAccountSession(b)

	CloseAllSessions(500 * time.Millisecond)

	if !a.aborted || !b.aborted {
		t.Fatalf("handles not aborted: a=%v b=%v", a.aborted, b.aborted)
	}
	if n := sessionCount(); n != 0 {
		t.Fatalf("registry not drained: %d entries", n)
	}
}

func TestCloseAllSessionsReleasesUnstartedUploader(t *testing.T) {
	u := NewUploader(nil)
	CloseAllSessions(500 * time.Millisecond)
	select {
	case <-u.done:
	case <-time.After(2 * time.Second):
		t.Fatal("unstarted uploader was not released by logout")
	}
	if n := sessionCount(); n != 0 {
		t.Fatalf("registry not drained: %d entries", n)
	}
}

func TestCloseAllSessionsDisablesBrowseHandle(t *testing.T) {
	s := NewFileSession(&FileSessionOptions{DeviceID: "123456789", ControlPlane: "127.0.0.1:1"})
	CloseAllSessions(500 * time.Millisecond)
	if _, err := s.ListRootsJSON(); !errors.Is(err, errAccountSessionClosed) {
		t.Fatalf("want errAccountSessionClosed after logout, got %v", err)
	}
}
