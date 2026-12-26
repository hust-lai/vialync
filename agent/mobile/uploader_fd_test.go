// uploader_fd_test.go covers ANDROID-P1-13 fd ownership: the uploader owns every descriptor handed to it,
// including on validation errors and when a batch is aborted before Start.

package mobile

import (
	"os"
	"testing"
)

// tempFD creates a temp file and hands its descriptor to the uploader. The *os.File is pinned by
// tempOwnedFile: clearing its finalizer is not possible (it lives on os.File's internal struct), and a
// late finalizer would double-close a recycled descriptor.
func tempFD(t *testing.T) (*os.File, int32) {
	t.Helper()
	return tempOwnedFile(t)
}

// TestAddFileClosesFdOnValidationError pins that a rejected AddFile still closes the Kotlin-detached fd.
func TestAddFileClosesFdOnValidationError(t *testing.T) {
	f, fd := tempFD(t)
	u := NewUploader(&Options{DeviceID: "dev-1"})

	// An empty name fails validation AFTER the descriptor is wrapped, so AddFile must close it.
	if err := u.AddFile(&FileEntry{Fd: fd}); err == nil {
		t.Fatal("an empty name must be rejected")
	}
	if _, werr := f.Write([]byte("x")); werr == nil {
		t.Fatal("the descriptor must be closed after a rejected AddFile")
	}
	if len(u.files) != 0 || len(u.entries) != 0 {
		t.Fatalf("rejected file was registered: files=%d entries=%d", len(u.files), len(u.entries))
	}
}

// TestUploaderCloseReleasesUnstartedFiles pins the abort path used when a later file in a batch fails: Close
// on a never-started uploader releases every descriptor already opened for it.
func TestUploaderCloseReleasesUnstartedFiles(t *testing.T) {
	f, fd := tempFD(t)
	u := NewUploader(&Options{DeviceID: "dev-1"})
	if err := u.AddFile(&FileEntry{Name: "a.txt", Size: 1, Fd: fd}); err != nil {
		t.Fatalf("AddFile: %v", err)
	}

	u.Close() // never started: must close the open descriptors and return immediately

	if _, werr := f.Write([]byte("x")); werr == nil {
		t.Fatal("Close on an unstarted uploader must release the fd")
	}
	u.AwaitDone() // no-op after Close, must not block
}
