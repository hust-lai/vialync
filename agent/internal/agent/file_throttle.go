// file_throttle.go per-session read rate limiting (stage-2 read path).
//
// Reads are client-paced (one FILE_READ → one ACK), so the only unbounded resource a controller can consume is
// bandwidth and disk throughput. When the operator sets file_read_rate (bytes/second, 0 = unlimited, the
// default) the session enforces it with a token bucket shared by every open handle, so two concurrent
// downloads inside one session cannot each get the full rate. Sleeping happens in the session's request loop
// on purpose: the client is the only party that queues work, and pacing the ACK is exactly the backpressure
// the protocol needs.

package agent

import (
	"context"
	"sync"
	"time"
)

// readThrottle is a byte-per-second token bucket with a one-second burst ceiling.
type readThrottle struct {
	mu        sync.Mutex
	rate      float64 // bytes per second
	allowance float64 // current budget, capped at one second of bytes
	last      time.Time
}

// newReadThrottle returns nil for an unlimited rate, which keeps the default read path free of locks and
// allocations.
func newReadThrottle(rate int64) *readThrottle {
	if rate <= 0 {
		return nil
	}
	return &readThrottle{rate: float64(rate), allowance: float64(rate)}
}

// reserve charges n bytes at now and returns how long the caller must wait before the bytes may be sent.
// Time that passed since the last call refills the budget (capped at one second's worth), so an idle session
// may burst briefly, exactly like a real token bucket.
func (t *readThrottle) reserve(n int, now time.Time) time.Duration {
	if t == nil || n <= 0 {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.last.IsZero() {
		t.last = now
	} else if elapsed := now.Sub(t.last); elapsed > 0 {
		t.allowance += elapsed.Seconds() * t.rate
		if t.allowance > t.rate {
			t.allowance = t.rate
		}
		t.last = now
	}
	want := float64(n)
	if t.allowance >= want {
		t.allowance -= want
		return 0
	}
	need := want - t.allowance
	t.allowance = 0
	wait := time.Duration(need / t.rate * float64(time.Second))
	// The caller pays for the deficit by waiting. Move the bucket clock to the end of that wait so the sleep
	// itself is not counted again as fresh allowance on the next call (which would nearly double the rate).
	t.last = now.Add(wait)
	return wait
}

// take reserves n bytes and waits for the deficit, so the ACK leaves at the configured pace.
func (t *readThrottle) take(n int) {
	if d := t.reserve(n, time.Now()); d > 0 {
		time.Sleep(d)
	}
}

// takeContext is the cancellable form of take. The reservation is made before waiting, exactly like take;
// cancellation therefore cannot return reserved bytes or allow a parallel hash to overspend the bucket.
// Hashing checks the context before each chunk and calls this before reading that chunk, so a cancelled
// request stops instead of sleeping through the whole deficit.
func (t *readThrottle) takeContext(ctx context.Context, n int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d := t.reserve(n, time.Now())
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
