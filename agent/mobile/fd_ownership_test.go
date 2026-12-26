package mobile

import (
	"os"
	"testing"
)

// ANDROID-P2-02: a detached fd passed to Go belongs to Go on every path — success, validation error,
// already-started rejection and Close before Start.

func tempFdFile(t *testing.T) *os.File {
	t.Helper()
	// Pinned for the process lifetime: the descriptor is closed by Go, and a late os.File finalizer
	// would close a recycled number (see tempOwnedFile).
	f, _ := tempOwnedFile(t)
	return f
}

// assertClosedByGo fails when the descriptor is still usable after Go reported an error.
func assertClosedByGo(t *testing.T, f *os.File, what string) {
	t.Helper()
	if _, err := f.Stat(); err == nil {
		t.Fatalf("%s: the descriptor is still open (Go must close every rejected fd)", what)
	}
}

func TestNewDownloaderClosesFdOnValidationError(t *testing.T) {
	emptyPath := tempFdFile(t)
	if _, err := NewDownloader(&DownloadOptions{Fd: int32(emptyPath.Fd()), Path: ""}); err == nil {
		t.Fatal("empty path must be rejected")
	}
	assertClosedByGo(t, emptyPath, "empty path")

	negativeOffset := tempFdFile(t)
	if _, err := NewDownloader(&DownloadOptions{
		Fd: int32(negativeOffset.Fd()), Path: "a.bin", StartOffset: -1,
	}); err == nil {
		t.Fatal("negative start offset must be rejected")
	}
	assertClosedByGo(t, negativeOffset, "negative start offset")
}

func TestNewPathUploaderClosesFdOnValidationError(t *testing.T) {
	missingRoot := tempFdFile(t)
	if _, err := NewPathUploader(&PathUploadOptions{
		Fd: int32(missingRoot.Fd()), Path: "dir/a.bin", Size: 0,
	}); err == nil {
		t.Fatal("missing root id must be rejected")
	}
	assertClosedByGo(t, missingRoot, "missing root")

	negativeSize := tempFdFile(t)
	if _, err := NewPathUploader(&PathUploadOptions{
		Fd: int32(negativeSize.Fd()), RootID: "root", Path: "dir/a.bin", Size: -1,
	}); err == nil {
		t.Fatal("negative size must be rejected")
	}
	assertClosedByGo(t, negativeSize, "negative size")
}

func TestUploaderAddFileAfterStartClosesFd(t *testing.T) {
	u := NewUploader(&Options{})
	u.Cancel()
	u.Start(&countingCallback{}) // pre-cancelled: Start finishes immediately, started=true

	late := tempFdFile(t)
	if err := u.AddFile(&FileEntry{Fd: int32(late.Fd()), Name: "late.bin"}); err == nil {
		t.Fatal("AddFile after Start must be rejected")
	}
	assertClosedByGo(t, late, "already started")
	u.Close()
}
