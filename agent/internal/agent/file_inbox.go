// file_inbox.go inbox writer primitives for the stage-1 file drop.
//
// Everything the client supplies is untrusted: the file name is validated against path traversal, Windows
// reserved names, ADS, control characters and trailing spaces/dots; every filesystem operation goes through
// an os.Root so a crafted name or a pre-existing symlink/reparse point cannot escape the inbox. Partial data
// lives in <inbox>/.parts as <content-key>.part with a JSON sidecar, and only a verified transfer is renamed
// into the inbox root (atomic finalization).

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// errInvalidInboxName marks a client-supplied name that failed validation (mapped to ERR_FILE_INVALID_NAME).
var errInvalidInboxName = errors.New("invalid file name")

// partSidecar is the on-disk resume record for an in-progress transfer. Name/Size/PromisedSHA identify the
// transfer (the resume key is (name,size) plus an optional promised SHA); Received is the last offset whose
// bytes were persisted to the .part file and is used to truncate away a torn tail after a crash.
type partSidecar struct {
	Name        string `json:"name"`
	Size        uint64 `json:"size"`
	PromisedSHA string `json:"promised_sha256,omitempty"`
	Received    uint64 `json:"received"`
}

// windowsReservedNames are device names Windows refuses (with or without an extension). Validation applies
// on every platform: a file dropped on Linux/macOS may later be copied to Windows, and a name that silently
// fails there is a bad user experience.
var windowsReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// sanitizeInboxName validates a client-provided basename. It deliberately does NOT rewrite the name (other
// than rejecting it): silently changing a user's file name is worse than a clear error. Conflict handling
// happens separately when the file is finalized.
func sanitizeInboxName(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: empty", errInvalidInboxName)
	}
	if len(name) > 200 {
		return "", fmt.Errorf("%w: longer than 200 bytes", errInvalidInboxName)
	}
	if name == "." || name == ".." {
		return "", fmt.Errorf("%w: reserved path component", errInvalidInboxName)
	}
	// '/' and '\' are path separators everywhere; ':' is a Windows Alternate Data Stream separator.
	if strings.ContainsAny(name, "/\\:") {
		return "", fmt.Errorf("%w: contains a path/ADS separator", errInvalidInboxName)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: contains control characters", errInvalidInboxName)
		}
	}
	if strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") {
		return "", fmt.Errorf("%w: trailing space or dot", errInvalidInboxName)
	}
	stem := name
	if i := strings.IndexByte(name, '.'); i >= 0 {
		stem = name[:i]
	}
	if windowsReservedNames[strings.ToUpper(stem)] {
		return "", fmt.Errorf("%w: Windows reserved device name", errInvalidInboxName)
	}
	return name, nil
}

// contentKey derives the stable .part basename from the resume key (target name, size). transferID is not
// used: it dies with the client process and must not decide whether a previous partial file can be resumed.
func contentKey(name string, size uint64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", name, size)))
	return hex.EncodeToString(sum[:8])
}

// inboxUsage sums the regular files under dir (final files, *.part files and sidecars). Symlinks are not
// followed. Used only for quota accounting, so a read error is treated as "nothing extra" and retried later.
func inboxUsage(dir string) uint64 {
	var total uint64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > 0 {
			total += uint64(info.Size())
		}
		return nil
	})
	return total
}

// readPartSidecar loads a sidecar; a missing or malformed sidecar means "no resumable transfer".
func readPartSidecar(root *os.Root, path string) (partSidecar, bool) {
	f, err := root.Open(path)
	if err != nil {
		return partSidecar{}, false
	}
	defer f.Close()
	var sc partSidecar
	if err := json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&sc); err != nil {
		return partSidecar{}, false
	}
	return sc, true
}

// writePartSidecar persists the sidecar atomically (temp + rename inside the root). Best effort by design:
// losing a sidecar only costs resume progress, never data integrity.
func writePartSidecar(root *os.Root, path string, sc partSidecar) error {
	data, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, werr := f.Write(data); werr != nil {
		f.Close()
		_ = root.Remove(tmp)
		return werr
	}
	if cerr := f.Close(); cerr != nil {
		_ = root.Remove(tmp)
		return cerr
	}
	return root.Rename(tmp, path)
}

// resolveFinalName returns a name that does not exist yet, appending " (n)" before the extension on conflict.
// Lstat (not Stat) is used so a symlink squatting on the name is never followed or overwritten.
func resolveFinalName(root *os.Root, name string) (string, error) {
	exists := func(n string) (bool, error) {
		_, err := root.Lstat(n)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	taken, err := exists(name)
	if err != nil || !taken {
		return name, err
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= 999; i++ {
		cand := fmt.Sprintf("%s (%d)%s", stem, i, ext)
		taken, err := exists(cand)
		if err != nil {
			return "", err
		}
		if !taken {
			return cand, nil
		}
	}
	return "", errors.New("too many name collisions")
}

// partLocks serializes transfers that share a resume key, so two concurrent sessions cannot interleave writes
// into the same .part. A second session is told to retry later instead of blocking on a long transfer.
var partLocks sync.Map // content key → *sync.Mutex

func tryLockPart(key string) (unlock func(), ok bool) {
	m, _ := partLocks.LoadOrStore(key, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	if !mu.TryLock() {
		return nil, false
	}
	return mu.Unlock, true
}

// inboxFinalizeMu serializes final-name selection + rename, so two transfers finalizing the same name at the
// same moment cannot pick the same suffix.
var inboxFinalizeMu sync.Mutex

// Quota reservations: a META promises bytes that are not on disk yet, so two concurrent sessions could each
// pass the usage check and together exceed the quota. quotaReserved tracks the un-written remainder of every
// active transfer; it is decremented as chunks land and released when a transfer ends or is dropped.
var (
	quotaReservedMu sync.Mutex
	quotaReserved   uint64
)

// tryReserveQuota admits a transfer if the on-disk usage (minus this transfer's existing part) plus all other
// outstanding promises plus this transfer's own future bytes stay within quota. Returns the reserved amount.
func tryReserveQuota(used, oldPartSize, size, quota uint64) (uint64, bool) {
	future := uint64(0)
	if size > oldPartSize {
		future = size - oldPartSize
	}
	base := used
	if oldPartSize <= base {
		base -= oldPartSize
	} else {
		base = 0
	}
	quotaReservedMu.Lock()
	defer quotaReservedMu.Unlock()
	if base+quotaReserved+future > quota {
		return 0, false
	}
	quotaReserved += future
	return future, true
}

// releaseQuota decrements the outstanding reservation (chunks written or a transfer ended).
func releaseQuota(n uint64) {
	if n == 0 {
		return
	}
	quotaReservedMu.Lock()
	if n <= quotaReserved {
		quotaReserved -= n
	} else {
		quotaReserved = 0
	}
	quotaReservedMu.Unlock()
}

// formatFileSize renders a byte count for the arrival notification.
func formatFileSize(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
