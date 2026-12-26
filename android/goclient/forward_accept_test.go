package goclient

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

// errorListener returns a canned Accept error until closed; it records the call count.
type errorListener struct {
	mu     sync.Mutex
	err    error
	calls  int
	closed bool
	done   chan struct{}
	once   sync.Once
}

func newErrorListener(err error) *errorListener {
	return &errorListener{err: err, done: make(chan struct{})}
}

func (l *errorListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	select {
	case <-l.done:
		l.mu.Unlock()
		return nil, net.ErrClosed
	default:
	}
	l.calls++
	err := l.err
	l.mu.Unlock()
	return nil, err
}

func (l *errorListener) Close() error {
	l.once.Do(func() { close(l.done) })
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return nil
}

func (l *errorListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *errorListener) callCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

func (l *errorListener) isClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// ANDROID-P2-12: only pressure/timeout errors retry; unknown errors are permanent.
func TestAcceptErrorClassification(t *testing.T) {
	temporary := []error{
		syscall.EINTR, syscall.EAGAIN, syscall.ECONNABORTED,
		syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		timeoutError{},
	}
	for _, err := range temporary {
		if !temporaryAcceptError(err) {
			t.Fatalf("%v must be treated as temporary", err)
		}
	}
	permanent := []error{errors.New("listener broken"), net.ErrClosed, syscall.EINVAL}
	for _, err := range permanent {
		if temporaryAcceptError(err) {
			t.Fatalf("%v must be treated as permanent", err)
		}
	}
}

func TestAcceptBackoffIsBoundedAndJittered(t *testing.T) {
	for failures := 1; failures <= 40; failures++ {
		delay := acceptBackoffDelay(failures)
		if delay <= 0 || delay > acceptBackoffMax {
			t.Fatalf("failures=%d delay=%v outside (0,%v]", failures, delay, acceptBackoffMax)
		}
		if failures >= 12 && delay < acceptBackoffMax/2 {
			t.Fatalf("failures=%d delay=%v must approach the jittered cap", failures, delay)
		}
	}
}

func TestPermanentAcceptErrorClosesAndRemovesForward(t *testing.T) {
	ln := newErrorListener(errors.New("permanent listener failure"))
	client := &Client{forwards: make(map[string]*fwd)}
	f, err := newForward(client, "dev-1", 12022, ln)
	if err != nil {
		t.Fatalf("newForward: %v", err)
	}
	client.forwards["dev-1"] = f
	f.wg.Add(1)
	go f.acceptLoop()

	waitUntil(t, 2*time.Second, func() bool {
		client.mu.Lock()
		defer client.mu.Unlock()
		_, still := client.forwards["dev-1"]
		return !still
	})
	if got := f.snapshot().State; got != StateError {
		t.Fatalf("state=%q, want %q", got, StateError)
	}
	if !ln.isClosed() {
		t.Fatal("permanent failure must close the listener")
	}
	select {
	case <-f.stopCh:
	default:
		t.Fatal("permanent failure must close the stop signal")
	}
}

func TestTemporaryAcceptErrorsBackOffThenStop(t *testing.T) {
	ln := newErrorListener(syscall.EMFILE)
	client := &Client{forwards: make(map[string]*fwd)}
	f, err := newForward(client, "dev-2", 12023, ln)
	if err != nil {
		t.Fatalf("newForward: %v", err)
	}
	f.acceptDelay = func(int) time.Duration { return time.Millisecond }
	client.forwards["dev-2"] = f

	done := make(chan struct{})
	f.wg.Add(1)
	go func() {
		defer close(done)
		f.acceptLoop()
	}()

	waitUntil(t, 2*time.Second, func() bool { return ln.callCount() >= 5 })
	f.shutdown()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("accept loop must exit after stop")
	}

	client.mu.Lock()
	_, still := client.forwards["dev-2"]
	client.mu.Unlock()
	if !still {
		t.Fatal("temporary errors must not detach the forward")
	}
	if ln.callCount() < 5 {
		t.Fatalf("accept calls=%d, want at least 5", ln.callCount())
	}
}

func waitUntil(t *testing.T, budget time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(budget)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within budget")
}
