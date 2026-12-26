// file_throttle_test.go unit tests for the read-rate token bucket.

package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestReadThrottleUnlimited(t *testing.T) {
	var th *readThrottle
	if d := th.reserve(1<<20, time.Now()); d != 0 {
		t.Fatalf("nil throttle delayed %v", d)
	}
	th.take(1 << 20) // must not panic or block
	if got := newReadThrottle(0); got != nil {
		t.Fatal("rate 0 must mean unlimited")
	}
	if got := newReadThrottle(-5); got != nil {
		t.Fatal("a negative rate must mean unlimited")
	}
}

func TestReadThrottleReserve(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	th := newReadThrottle(1000) // 1 KB/s, one-second burst

	if d := th.reserve(1000, now); d != 0 {
		t.Fatalf("first second should come out of the burst budget, got %v", d)
	}
	if d := th.reserve(1000, now); d != time.Second {
		t.Fatalf("budget exhausted: want 1s wait, got %v", d)
	}
	// The 1s wait pays the deficit; a full second AFTER that wait completes refills 1000 bytes.
	if d := th.reserve(1000, now.Add(2*time.Second)); d != 0 {
		t.Fatalf("a full second after the paid wait refills 1000 bytes: got %v", d)
	}
}

// TestReadThrottleSustainedPaceAccountsForWait simulates callers that actually sleep for the returned wait.
// Sleeping must not credit the bucket a second time: N reads of 1 KB at 1 KB/s take 1s burst + (N-1)s pace.
func TestReadThrottleSustainedPaceAccountsForWait(t *testing.T) {
	const (
		rate  = 1000
		chunk = 1000
		reads = 10
	)
	th := newReadThrottle(rate)
	now := time.Unix(4_000_000, 0)
	var waited time.Duration
	for i := 0; i < reads; i++ {
		d := th.reserve(chunk, now)
		waited += d
		now = now.Add(d)
	}
	want := time.Duration(reads-1) * time.Second // first chunk comes from the one-second burst
	if waited != want {
		t.Fatalf("sustained pace waited %v for %d chunks, want %v", waited, reads, want)
	}
}

func TestReadThrottlePartialBudget(t *testing.T) {
	now := time.Unix(2_000_000, 0)
	th := newReadThrottle(1000)

	// Ask for more than the burst: 1500 bytes with 1000 available waits for the missing 500 at 1 KB/s.
	if d := th.reserve(1500, now); d != 500*time.Millisecond {
		t.Fatalf("want 500ms, got %v", d)
	}
	if d := th.reserve(500, now); d != 500*time.Millisecond {
		t.Fatalf("empty budget: want 500ms, got %v", d)
	}
}

func TestReadThrottleTakeContextCancel(t *testing.T) {
	th := newReadThrottle(1000)
	// Consume the initial one-second burst, then ask for another block whose deficit would otherwise wait 1s.
	th.take(1000)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := th.takeContext(ctx, 1000)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("takeContext = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("cancellable throttle wait took %v", elapsed)
	}
}

func TestReadThrottleBurstIsCapped(t *testing.T) {
	now := time.Unix(3_000_000, 0)
	th := newReadThrottle(1000)

	// 10 seconds idle must not accumulate a 10-second burst: the ceiling is one second of bytes.
	if d := th.reserve(5000, now.Add(10*time.Second)); d != 4*time.Second {
		t.Fatalf("want 4s (5000 bytes with a 1000-byte burst), got %v", d)
	}
}
