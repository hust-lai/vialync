// file_service.go file-service configuration and capability advertising.
//
// The file service is the agent-side half of the "phone → PC file drop": it writes incoming files into a
// single inbox directory over the existing Noise tunnel, with no sshd/SSH credentials involved. It is off
// unless the operator enables `file_access` in config.yaml; while off the agent neither advertises
// "inbox.write" nor accepts a file session, so clients hide the entry instead of failing at connect time.

package agent

import (
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
	"github.com/hust-lai/vialync/core/transport"
)

// Stage-1 inbox constants.
const (
	// fileChunkSize is the payload budget for one FILE_WRITE data block. It mirrors the ~60KB Envelope
	// decision (wire caps a marshalled Envelope at 65515 bytes), leaving room for the framing fields.
	fileChunkSize = 60 * 1024
	// fileDefaultMaxSize is the per-file cap when config leaves file_max_size unset (10 GiB).
	fileDefaultMaxSize int64 = 10 << 30
	// fileDefaultQuota is the whole-inbox cap when config leaves file_quota unset (2 GiB). In-progress
	// *.part files count against it, so a half-sent huge file can never grow the inbox without bound.
	fileDefaultQuota int64 = 2 << 30
	// filePartTTL bounds how long an orphan *.part (interrupted transfer) is kept before cleanup.
	filePartTTL = 24 * time.Hour
	// filePartDir is the hidden subdirectory holding in-progress transfers and their sidecars. Keeping
	// partial data out of the inbox root means a user never mistakes a half-written file for a real one.
	filePartDir = ".parts"
	// CapabilityInboxWrite is advertised when (and only when) the inbox is enabled.
	CapabilityInboxWrite = "inbox.write"
	// CapabilityFileRO is advertised when at least one browse root is authorized (stage 2 read-only browsing).
	CapabilityFileRO = "file.ro"
	// CapabilityFileRW is advertised when at least one browse root explicitly granted write access (stage 3).
	CapabilityFileRW = "file.rw"
)

// FileServiceConfig is the file-service configuration resolved from config.yaml at agent startup.
type FileServiceConfig struct {
	Enabled     bool
	InboxDir    string // absolute path; empty = <machine data root>/inbox
	MaxFileSize int64  // bytes; <=0 = default
	Quota       int64  // bytes; <=0 = default
	// ReadRate caps one file session's read throughput in bytes/second (<=0 = unlimited).
	ReadRate int64
	// Roots are the authorized browse roots (stage 2 read-only, stage 3 writable when explicitly granted).
	// Independent of Enabled: the inbox is a write-only drop directory, while roots open browsing; either can be
	// enabled alone.
	Roots []FileRootConfig
	// DenyPaths are extra absolute paths to refuse on top of the built-in system locations (config
	// file_deny_paths). A path that hits the merged list is answered with ERR_FILE_PATH_FORBIDDEN.
	DenyPaths []string
	// AllowAnyWrite makes every authorized root writable (config file_allow_any_write). It does not override the
	// exclusion list: a forbidden path stays refused even when writes are allowed everywhere.
	AllowAnyWrite bool
	// TrashDisabled skips the recycle bin for deletes through writable roots (config file_trash_disabled).
	TrashDisabled bool
}

// fileService is an immutable snapshot of the enabled file settings.
type fileService struct {
	dir           string // inbox directory; empty = inbox (write path) disabled
	maxFileSize   int64
	quota         int64
	readRate      int64    // bytes/second; 0 = unlimited
	trashDisabled bool     // true = delete removes outright instead of moving to <root>/.vialync-trash
	allowAnyWrite bool     // true = every authorized root is writable (file_allow_any_write)
	deny          *denySet // merged exclusion list; nil = nothing extra denied (CLI helpers)
	roots         []*fileRoot
	rootByID      map[string]*fileRoot
}

// writable reports whether writes are served for one root. A root is writable when it explicitly granted write
// access, or when the device-wide file_allow_any_write switch is on.
func (s *fileService) writable(r *fileRoot) bool {
	if s.allowAnyWrite {
		return true
	}
	return !r.readOnly
}

// pathForbidden reports whether a validated client path inside r hits the device's exclusion list.
func (s *fileService) pathForbidden(r *fileRoot, rel string) bool {
	if s.deny == nil {
		return false
	}
	return s.deny.match(filepath.Join(r.path, filepath.FromSlash(rel)))
}

// recheckRealPath re-validates an EXISTING path after resolving every symlink with the OS itself. The pre-open
// checks compare client-supplied strings, which a case-insensitive volume (macOS APFS/HFS+) can defeat: a
// request for ".VIALYNC/config.yaml" names the same file as the denied ".vialync/config.yaml". Resolving the
// path first returns the on-disk spelling, and the deny list then folds case on those platforms. Used by read
// open, delete and rename-source, where the target must exist.
func (s *fileService) recheckRealPath(r *fileRoot, rel string) error {
	abs := filepath.Join(r.path, filepath.FromSlash(rel))
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		// The path was just stat'ed successfully, so a resolution failure means the filesystem is behaving
		// unexpectedly: fail closed rather than skipping the check.
		return errPathForbidden
	}
	return s.policyCheckResolved(r, real, abs)
}

// recheckTargetPath validates a path that may not exist yet (a new file or a rename destination). The parent
// directory is resolved and checked, and the final component is checked joined onto the resolved parent.
func (s *fileService) recheckTargetPath(r *fileRoot, rel string) error {
	abs := filepath.Join(r.path, filepath.FromSlash(rel))
	if _, err := os.Lstat(abs); err == nil {
		return s.recheckRealPath(r, rel)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return errPathForbidden
	}
	if err := s.policyCheckResolved(r, parent, parent); err != nil {
		return err
	}
	return s.policyCheckResolved(r, filepath.Join(parent, filepath.Base(abs)), abs)
}

// policyCheckResolved applies root containment and the deny list to an OS-resolved path (real) and to the
// client-supplied spelling (original).
func (s *fileService) policyCheckResolved(r *fileRoot, real, original string) error {
	if !pathWithin(r.path, real) {
		return errPathForbidden
	}
	if s.deny != nil && (s.deny.match(real) || s.deny.match(original)) {
		return errPathForbidden
	}
	return nil
}

// writablePath reports whether a validated relative path inside r may be written. Writes are authorised per
// path, not per root, so it agrees with what ListDirJSON already tells the client: a read-only drive root that
// contains an independently writable folder (Downloads/Documents/Desktop, or an explicit read_write root)
// accepts writes inside that folder too. rel is already validated, so joining it into the root is safe.
func (s *fileService) writablePath(r *fileRoot, rel string) bool {
	if rel == "" {
		return s.writable(r)
	}
	return s.writableAt(r, filepath.Join(r.path, filepath.FromSlash(rel)))
}

// hasWritablePath reports whether r itself is writable or contains an independently writable root. The recycle
// bin is located at the root's own level, so operations that address it (listing) are allowed whenever some
// location inside the root may be written — a delete performed through the parent root lands in the parent's bin
// and must stay listable.
func (s *fileService) hasWritablePath(r *fileRoot) bool {
	if s.writable(r) {
		return true
	}
	for _, w := range s.roots {
		if w.readOnly {
			continue
		}
		if pathWithin(r.path, w.path) {
			return true
		}
	}
	return false
}

// writableAt reports whether the absolute path abs is currently writable. It is answered entirely inside the
// agent because absolute paths are never sent to the client: abs must not hit the exclusion list, and the
// MOST SPECIFIC root containing it decides (AGENT-P2-02):
//   - a read-only root nested inside a writable parent refuses writes below it (the parent's grant must not
//     silently widen a folder the operator authorized read-only);
//   - a writable root nested inside a read-only parent allows writes below it (the narrower grant wins);
//   - on two roots with the same canonical path, the read-only one wins (conservative).
//
// file_allow_any_write remains an explicit device-wide opt-in that makes every authorized root writable after
// the deny check. Comparison is pure string work; roots are already canonical.
func (s *fileService) writableAt(rootCfg *fileRoot, abs string) bool {
	if s.deny != nil && s.deny.match(abs) {
		return false
	}
	var best *fileRoot
	bestLen := -1
	for _, r := range s.roots {
		if !pathWithin(r.path, abs) {
			continue
		}
		l := len(pathMatchKey(r.path))
		if l > bestLen || (l == bestLen && best != nil && !best.readOnly && r.readOnly) {
			best, bestLen = r, l
		}
	}
	if best == nil {
		// The caller's root was not part of the snapshot (only possible for synthetic tests); fall back to it.
		return s.writable(rootCfg)
	}
	return s.writable(best)
}

var (
	fileSvcMu sync.RWMutex
	fileSvc   *fileService

	fileCleanupOnce sync.Once
)

// ConfigureFileService installs the file-service configuration. It is called once at agent startup, before
// registration (capability advertising depends on it). A failure to create the inbox disables only the write
// path, and an invalid browse root is skipped: the SSH path must keep working regardless.
func ConfigureFileService(cfg FileServiceConfig) {
	roots := resolveFileRoots(cfg.Roots)
	if !cfg.Enabled && len(roots) == 0 {
		fileSvcMu.Lock()
		fileSvc = nil
		fileSvcMu.Unlock()
		return
	}

	// Machine-wide installs (Windows service / Linux root service) use 0755 so a desktop user can open the
	// dropped files; the per-user layout (macOS, portable override) stays owner-only.
	perm := os.FileMode(0700)
	if transport.SystemMachineMode() {
		perm = 0755
	}

	inboxDir := ""
	if cfg.Enabled {
		dir := cfg.InboxDir
		if dir == "" {
			base, err := transport.MachineDataDir()
			if err != nil {
				log.Error("inbox: resolve machine data dir failed; inbox disabled", zap.Error(err))
			} else {
				dir = filepath.Join(base, "inbox")
			}
		}
		if dir != "" {
			if err := os.MkdirAll(filepath.Join(dir, filePartDir), perm); err != nil {
				log.Error("inbox: create directory failed; inbox disabled", zap.String("dir", dir), zap.Error(err))
			} else {
				inboxDir = dir
			}
		}
	}
	if inboxDir == "" && len(roots) == 0 {
		fileSvcMu.Lock()
		fileSvc = nil
		fileSvcMu.Unlock()
		return
	}

	maxSize := cfg.MaxFileSize
	if maxSize <= 0 {
		maxSize = fileDefaultMaxSize
	}
	quota := cfg.Quota
	if quota <= 0 {
		quota = fileDefaultQuota
	}

	svc := &fileService{
		dir:           inboxDir,
		maxFileSize:   maxSize,
		quota:         quota,
		readRate:      cfg.ReadRate,
		trashDisabled: cfg.TrashDisabled,
		allowAnyWrite: cfg.AllowAnyWrite,
		deny:          newDenySet(cfg.DenyPaths),
		roots:         roots,
		rootByID:      rootMap(roots),
	}
	fileSvcMu.Lock()
	fileSvc = svc
	fileSvcMu.Unlock()

	log.Info("file service enabled",
		zap.String("inbox_dir", inboxDir),
		zap.Int("roots", len(roots)),
		zap.Int64("max_file_size", maxSize),
		zap.Int64("quota", quota),
		zap.Int64("read_rate", svc.readRate),
		zap.Bool("allow_any_write", svc.allowAnyWrite),
		zap.Int("deny_paths", len(svc.deny.entries())),
	)
	if inboxDir != "" {
		cleanupOrphanParts(inboxDir, filePartTTL)
		fileCleanupOnce.Do(func() { go orphanCleanupLoop(inboxDir) })
	}
}

// rootMap indexes roots by id for O(1) lookup while handling a FILE_LIST/STAT/OPEN request.
func rootMap(roots []*fileRoot) map[string]*fileRoot {
	m := make(map[string]*fileRoot, len(roots))
	for _, r := range roots {
		m[r.id] = r
	}
	return m
}

// ReloadFileRoots replaces the authorized browse roots, the exclusion list, the write switch, the recycle-bin
// setting and the per-session read rate without restarting the agent, so a `vialync files allow/deny/trash` edit,
// a `file_deny_paths`/`file_allow_any_write` edit or a `file_read_rate` change takes effect for the next file
// session. The snapshot is swapped wholesale (copy-on-write): file sessions hold the pointer they started with,
// so an in-flight browse never observes a half-updated policy and keeps the rate it opened with. The inbox,
// per-file cap and quota are preserved. An invalid root is skipped exactly like at startup.
func ReloadFileRoots(cfgs []FileRootConfig, trashDisabled bool, readRate int64, denyPaths []string, allowAnyWrite bool) {
	roots := resolveFileRoots(cfgs)
	deny := newDenySet(denyPaths)
	fileSvcMu.Lock()
	defer fileSvcMu.Unlock()
	cur := fileSvc
	if len(roots) == 0 {
		if cur == nil || cur.dir == "" {
			fileSvc = nil // no inbox and no roots: stop advertising the file service entirely
			return
		}
		fileSvc = &fileService{
			dir: cur.dir, maxFileSize: cur.maxFileSize, quota: cur.quota,
			readRate: readRate, trashDisabled: trashDisabled, allowAnyWrite: allowAnyWrite, deny: deny,
		}
		return
	}
	next := &fileService{
		maxFileSize:   fileDefaultMaxSize,
		quota:         fileDefaultQuota,
		readRate:      readRate,
		trashDisabled: trashDisabled,
		allowAnyWrite: allowAnyWrite,
		deny:          deny,
		roots:         roots,
		rootByID:      rootMap(roots),
	}
	if cur != nil {
		next.dir, next.maxFileSize, next.quota = cur.dir, cur.maxFileSize, cur.quota
	}
	fileSvc = next
}

// currentFileService returns the enabled file-service snapshot, or nil when both inbox and roots are off.
func currentFileService() *fileService {
	fileSvcMu.RLock()
	defer fileSvcMu.RUnlock()
	return fileSvc
}

// FileServiceEnabled reports whether the file service is enabled on this device (inbox and/or browse roots).
func FileServiceEnabled() bool { return currentFileService() != nil }

// Capabilities returns the business capability set this agent build advertises at registration. The CP
// stores it and returns it in LIST_DEVICES, so clients can hide features this agent cannot serve (e.g. the
// file entry on an agent that predates the file service, or one that has file_access off). Keep it in sync
// with supportedSessionKind: advertising a kind this build rejects is worse than under-advertising.
func Capabilities() []string {
	caps := []string{SessionKindSSH, SessionKindSFTP, SessionKindSCP, SessionKindRSync, SessionKindForward}
	caps = append(caps, powerCaps()...)
	if svc := currentFileService(); svc != nil {
		if svc.dir != "" {
			caps = append(caps, CapabilityInboxWrite)
		}
		if visible := svc.visibleRoots(svc.roots); len(visible) > 0 {
			caps = append(caps, CapabilityFileRO)
			if anyWritableRoot(visible) || svc.allowAnyWrite {
				caps = append(caps, CapabilityFileRW)
			}
		}
	}
	return caps
}

// anyWritableRoot reports whether at least one authorized root explicitly granted write access.
func anyWritableRoot(roots []*fileRoot) bool {
	for _, r := range roots {
		if !r.readOnly {
			return true
		}
	}
	return false
}

// visibleRoots drops roots that lie entirely inside the device's exclusion list. Every operation addressed
// inside such a root answers ERR_FILE_PATH_FORBIDDEN, so advertising it (or its capability) would only invite
// failed clicks; an explicitly authorized root that is also on the deny list is therefore hidden, and if none
// remain the browse capability is not advertised at all.
func (s *fileService) visibleRoots(roots []*fileRoot) []*fileRoot {
	if len(roots) == 0 || s.deny == nil {
		return roots
	}
	out := make([]*fileRoot, 0, len(roots))
	for _, r := range roots {
		if s.deny.match(r.path) {
			continue
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// orphanCleanupLoop periodically removes abandoned *.part transfers so they cannot pin the inbox quota.
func orphanCleanupLoop(dir string) {
	ticker := time.NewTicker(filePartTTL / 4)
	defer ticker.Stop()
	for range ticker.C {
		cleanupOrphanParts(dir, filePartTTL)
	}
}

// cleanupOrphanParts deletes *.part files (and their sidecars) last modified before cutoff. Best effort:
// an unreadable directory only means the cleanup retries later.
func cleanupOrphanParts(dir string, ttl time.Duration) {
	partDir := filepath.Join(dir, filePartDir)
	entries, err := os.ReadDir(partDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-ttl)
	removed := 0
	for _, e := range entries {
		info, ierr := e.Info()
		if ierr != nil || !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			continue
		}
		if rerr := os.Remove(filepath.Join(partDir, e.Name())); rerr == nil {
			removed++
		}
	}
	if removed > 0 {
		log.Info("inbox: removed orphan partial transfers", zap.Int("count", removed))
	}
}
