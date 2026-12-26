package mobile

import (
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ANDROID-P2-01: Cancel/Close races must never be lost and must never wait forever.

type countingCallback struct {
	progress atomic.Int32
	done     atomic.Int32
}

func (c *countingCallback) OnProgress(int32, int64, int64) { c.progress.Add(1) }
func (c *countingCallback) OnDone()                        { c.done.Add(1) }

// waitDone waits for OnDone to land. The terminal goroutine deliberately closes `done` BEFORE calling
// OnDone (so a Kotlin callback that calls Close() cannot deadlock), so AwaitDone returning does not yet
// guarantee the callback ran; polling here keeps the exactly-once assertion while tolerating that gap.
func (c *countingCallback) waitDone(t *testing.T, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.done.Load() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("OnDone count = %d, want %d", c.done.Load(), want)
}

// finalizerFreeFiles pins test files whose descriptor was handed to Go for the whole process lifetime.
//
// The descriptor belongs to the transfer from then on, so Go closing it is correct. The hazard is the
// *os.File wrapper: its finalizer lives on os.File's internal `file` struct (os/file_unix.go), so a test
// cannot clear it with runtime.SetFinalizer(f, nil). Once the wrapper is unreachable the finalizer runs
// and closes the same number again — by then it may belong to an unrelated file (a history temp file),
// which is exactly the flaky EBADF seen under -race. Keeping the wrapper reachable prevents that.
var finalizerFreeFiles []*os.File

// tempOwnedFile creates a temp file and hands its descriptor to Go. The returned *os.File must stay
// reachable (it is kept in finalizerFreeFiles); do not Close it.
func tempOwnedFile(t *testing.T) (*os.File, int32) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "owned")
	if err != nil {
		t.Fatal(err)
	}
	finalizerFreeFiles = append(finalizerFreeFiles, f)
	return f, int32(f.Fd())
}

func tempTransferFd(t *testing.T) int32 {
	t.Helper()
	_, fd := tempOwnedFile(t)
	return fd
}

func TestDownloadCancelBeforeStartSkipsNetwork(t *testing.T) {
	initHistoryDir(t)
	d, err := NewDownloader(&DownloadOptions{
		ControlPlane: "127.0.0.1:1",
		DeviceID:     "dev-1",
		Path:         "a.bin",
		Fd:           tempTransferFd(t),
		Size:         -1,
	})
	if err != nil {
		t.Fatalf("NewDownloader: %v", err)
	}

	d.Cancel()
	cb := &countingCallback{}
	if err := d.Start(cb); err != nil {
		t.Fatalf("Start after Cancel: %v", err)
	}
	if !d.AwaitDoneTimeout(2_000) {
		t.Fatal("Cancel before Start left done open")
	}
	if got := cb.done.Load(); got != 1 {
		t.Fatalf("OnDone count = %d, want exactly 1", got)
	}
	if got := cb.progress.Load(); got != 0 {
		t.Fatalf("no progress may be reported, got %d", got)
	}
	res := d.Result()
	if res.State != StateCancelled || !res.Cancelled || res.ErrorCode != 0 {
		t.Fatalf("result = %+v, want cancelled", res)
	}
	if n := len(decodeHistory(t).Transfers); n != 0 {
		t.Fatalf("a pre-cancelled download wrote %d history records", n)
	}
	d.Close()
	d.Cancel() // repeated Cancel is a no-op
}

func TestDownloadCloseBeforeStartIsIdempotent(t *testing.T) {
	initHistoryDir(t)
	d, err := NewDownloader(&DownloadOptions{
		ControlPlane: "127.0.0.1:1",
		DeviceID:     "dev-1",
		Path:         "a.bin",
		Fd:           tempTransferFd(t),
		Size:         -1,
	})
	if err != nil {
		t.Fatalf("NewDownloader: %v", err)
	}

	if !d.CloseTimeout(100) {
		t.Fatal("CloseTimeout on an unstarted download must return immediately")
	}
	d.Cancel()
	d.Cancel()
	if !d.CloseTimeout(100) {
		t.Fatal("repeated CloseTimeout must stay idempotent")
	}
	if !d.AwaitDoneTimeout(100) {
		t.Fatal("done must already be closed")
	}
	d.Close()
}

func TestDownloadCancelRacesStart(t *testing.T) {
	initHistoryDir(t)
	for i := 0; i < 25; i++ {
		d, err := NewDownloader(&DownloadOptions{
			ControlPlane: "127.0.0.1:1",
			DeviceID:     "dev-1",
			Path:         "a.bin",
			Fd:           tempTransferFd(t),
			Size:         -1,
		})
		if err != nil {
			t.Fatalf("iteration %d NewDownloader: %v", i, err)
		}
		cb := &countingCallback{}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = d.Start(cb)
		}()
		go func() {
			defer wg.Done()
			d.Cancel()
		}()
		wg.Wait()

		if !d.AwaitDoneTimeout(5_000) {
			t.Fatalf("iteration %d: Start/Cancel race left the download hanging", i)
		}
		cb.waitDone(t, 1)
		if res := d.Result(); res.State != StateCancelled && res.State != StateFailed {
			t.Fatalf("iteration %d: state = %q, want cancelled/failed", i, res.State)
		}
		d.Close()
	}
}

func TestPathUploaderCancelBeforeStartSkipsNetwork(t *testing.T) {
	initHistoryDir(t)
	u, err := NewPathUploader(&PathUploadOptions{
		ControlPlane: "127.0.0.1:1",
		DeviceID:     "dev-1",
		RootID:       "root",
		Path:         "dir/a.bin",
		Name:         "a.bin",
		Size:         0,
		Fd:           tempTransferFd(t),
	})
	if err != nil {
		t.Fatalf("NewPathUploader: %v", err)
	}

	u.Cancel()
	cb := &countingCallback{}
	if err := u.Start(cb); err != nil {
		t.Fatalf("Start after Cancel: %v", err)
	}
	if !u.AwaitDoneTimeout(2_000) {
		t.Fatal("Cancel before Start left done open")
	}
	if got := cb.done.Load(); got != 1 {
		t.Fatalf("OnDone count = %d, want exactly 1", got)
	}
	if res := u.Result(); res.State != StateCancelled || !res.Cancelled {
		t.Fatalf("result = %+v, want cancelled", res)
	}
	u.Close()
}
