// file_roots_policy.go platform-independent parts of the file-access policy: merging the automatically
// generated read-all roots with the explicit `file_roots`, and the path exclusion list shared by the agent and
// the user-context worker. The platform-specific enumerations (fixed disks, built-in system locations) live in
// file_roots_windows.go / file_roots_other.go so this logic can be unit-tested on any OS.

package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// mergeFileRootConfigs merges explicit roots with the automatically generated read-all roots. Entries are
// de-duplicated by their canonical (symlink-resolved) absolute path, and a root id that already appeared keeps
// its FIRST definition. Explicit roots are added first, so an operator-authored entry always wins over the
// generated one for the same path or id (in particular a `read_write: true` root keeps its write access).
func mergeFileRootConfigs(explicit, auto []FileRootConfig) []FileRootConfig {
	if len(auto) == 0 {
		return explicit
	}
	out := make([]FileRootConfig, 0, len(explicit)+len(auto))
	seenPath := make(map[string]bool, len(explicit)+len(auto))
	seenID := make(map[string]bool, len(explicit)+len(auto))
	add := func(c FileRootConfig) {
		key := canonicalPolicyPath(c.Path)
		if key == "" || seenPath[key] {
			return
		}
		id := strings.TrimSpace(c.RootID)
		if id != "" && seenID[id] {
			return
		}
		seenPath[key] = true
		if id != "" {
			seenID[id] = true
		}
		out = append(out, c)
	}
	for _, c := range explicit {
		add(c)
	}
	for _, c := range auto {
		add(c)
	}
	return out
}

// The single folder every phone upload lands in: <home>/Downloads/Vialync. One stable destination means the
// client needs no target picker, and the user always knows where a received file went. Downloads exists by
// convention on Windows, Linux and macOS; the folder is created on demand rather than skipped when absent.
const (
	uploadRootID   = "vialync"
	uploadRootName = "Vialync"
)

// defaultUploadRoot returns <home>/Downloads/Vialync, or "" when the home directory cannot be resolved.
func defaultUploadRoot(home string) string {
	home = strings.TrimSpace(home)
	if home == "" {
		return ""
	}
	return filepath.Join(home, "Downloads", uploadRootName)
}

// uploadRootPath resolves the configured single upload folder. An empty override means the default
// <home>/Downloads/Vialync; `~/...` and relative paths are anchored at home too, so a home-relative setting is
// re-expanded in the worker's own account instead of the agent's (root/SYSTEM) one. fromHome reports that
// anchoring; an absolute path is used verbatim by the worker.
func uploadRootPath(home, uploadDir string) (path string, fromHome bool) {
	home = strings.TrimSpace(home)
	p := strings.TrimSpace(uploadDir)
	if p == "" {
		return defaultUploadRoot(home), true
	}
	if p == "~" {
		return home, true
	}
	if strings.HasPrefix(p, "~"+string(filepath.Separator)) || strings.HasPrefix(p, "~/") {
		if home == "" {
			return "", true
		}
		return filepath.Clean(filepath.Join(home, p[2:])), true
	}
	if !filepath.IsAbs(p) {
		if home == "" {
			return "", true
		}
		return filepath.Clean(filepath.Join(home, p)), true
	}
	return filepath.Clean(p), false
}

// autoWritableRoots returns the single default upload folder as the device's only automatic WRITABLE root.
// uploadDir overrides the destination (config file_upload_dir); "" keeps <home>/Downloads/Vialync. A home-relative
// path is computed from the home directory this process sees, so a privileged agent gets its own root/SYSTEM
// path, which the user-context worker overrides with the logged-in user's real home thanks to FromHome.
func autoWritableRoots(home, uploadDir string) []FileRootConfig {
	p, fromHome := uploadRootPath(home, uploadDir)
	if p == "" {
		return nil
	}
	name := uploadRootName
	if uploadDir != "" {
		if base := filepath.Base(p); base != "" && base != string(filepath.Separator) {
			name = base
		}
	}
	homeRel := ""
	if fromHome {
		homeRel = uploadRootRel(uploadDir)
	}
	return []FileRootConfig{{
		RootID:      uploadRootID,
		Path:        p,
		DisplayName: name,
		Writable:    true,
		AutoUpload:  true,
		FromHome:    fromHome,
		HomeRel:     homeRel,
	}}
}

// uploadRootRel returns the home-relative suffix of a home-derived upload folder ("" means the built-in
// <home>/Downloads/Vialync). It lets the user-context worker re-anchor the folder under the login user's home
// without losing a `~/Drop` style override.
func uploadRootRel(uploadDir string) string {
	d := strings.TrimSpace(uploadDir)
	if d == "" {
		return ""
	}
	if d == "~" {
		return "."
	}
	d = strings.TrimPrefix(d, "~"+string(filepath.Separator))
	d = strings.TrimPrefix(d, "~/")
	if d == "" || filepath.IsAbs(d) {
		return ""
	}
	return filepath.Clean(d)
}

// ensureAutoUploadDirs creates the automatic upload folder for a per-user install (or macOS), where this
// process already runs as the account that owns the folder. A privileged agent must NOT do this: its path is
// root/SYSTEM-owned and unused; the user-context worker creates the real one.
func ensureAutoUploadDirs(cfgs []FileRootConfig) {
	for _, c := range cfgs {
		if !c.AutoUpload {
			continue
		}
		if err := os.MkdirAll(c.Path, 0755); err != nil {
			log.Warn("file root: create default upload folder failed", zap.String("path", c.Path), zap.Error(err))
		}
	}
}

// resolveAutoUploadRoots rewrites home-derived AutoUpload entries to THIS account's own upload folder and creates
// every AutoUpload folder. The user-context file worker calls this before canonicalizing the roots: it runs as the
// logged-in user, so <home>/Downloads/Vialync here is the folder the user actually wants, unlike the root/SYSTEM
// path the privileged agent computed. An absolute file_upload_dir is left untouched (the user chose it).
func resolveAutoUploadRoots(cfgs []FileRootConfig, home string) []FileRootConfig {
	for i := range cfgs {
		if !cfgs[i].AutoUpload && !cfgs[i].UserScoped {
			continue
		}
		// Only a home-derived path is recomputed: the agent's root/SYSTEM home must not leak into the user's
		// home or upload destination. An absolute file_upload_dir is kept exactly as configured.
		if cfgs[i].FromHome && home != "" {
			rel := cfgs[i].HomeRel
			if rel == "" && cfgs[i].AutoUpload {
				rel = filepath.Join("Downloads", uploadRootName)
			}
			if rel == "" {
				rel = "."
			}
			cfgs[i].Path = filepath.Clean(filepath.Join(home, rel))
		}
		if cfgs[i].AutoUpload {
			ensureAutoUploadDirs(cfgs[i : i+1])
		}
	}
	return cfgs
}

// policyCaseFoldFor reports whether file-policy path comparisons must be case-insensitive on the given GOOS.
// Windows (NTFS) and macOS (APFS/HFS+ are case-insensitive by default) fold case; Linux compares exactly
// (AGENT-P2-03). Folding conservatively can reject a few case variants on a case-sensitive volume, which is the
// accepted security trade-off.
func policyCaseFoldFor(goos string) bool {
	return goos == "windows" || goos == "darwin"
}

// policyCaseFold is this platform's path-comparison folding rule.
var policyCaseFold = policyCaseFoldFor(runtime.GOOS)

// pathWithin reports whether abs is outer itself or a descendant of it, using plain string comparison (no
// EvalSymlinks: this runs once per listed entry, and the roots are already canonicalized). Case is folded on
// Windows and macOS, where the default filesystems treat "C:\Users" / "c:\users" (or "/Users/Me" /
// "/users/me") as the same directory. Equality is included on purpose: when a read-only root contains a
// writable root at its top level, that entry must count as writable.
func pathWithin(outer, abs string) bool {
	return pathWithinFold(outer, abs, policyCaseFold)
}

// pathWithinFold is pathWithin with an explicit folding rule (unit-tested for both platforms on any host).
func pathWithinFold(outer, abs string, fold bool) bool {
	o := pathMatchKey(outer)
	a := pathMatchKey(abs)
	if fold {
		o = strings.ToLower(o)
		a = strings.ToLower(a)
	}
	if a == o {
		return true
	}
	prefix := o
	sep := string(filepath.Separator)
	if !strings.HasSuffix(prefix, sep) {
		prefix += sep
	}
	return strings.HasPrefix(a, prefix)
}

// denySet is the merged path exclusion list: the built-in system locations of this platform plus the
// operator's `file_deny_paths`. Entries are canonical absolute paths; a client path is forbidden when it is an
// entry or lies underneath one.
type denySet struct {
	paths    []string
	caseFold bool
}

// newDenySet builds the merged exclusion list. Canonicalization happens once here (symlinks resolved, trailing
// separators dropped) so every later check is a plain string comparison. An empty result is still a non-nil
// set: the built-in locations always apply.
func newDenySet(userPaths []string) *denySet {
	raw := make([]string, 0, len(userPaths)+8)
	raw = append(raw, builtinDenyPaths()...)
	raw = append(raw, userPaths...)
	paths := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, p := range raw {
		key := canonicalPolicyPath(p)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		paths = append(paths, key)
	}
	return &denySet{paths: paths, caseFold: policyCaseFold}
}

// entries returns the canonical entry list, e.g. for shipping to the user-context worker in its init frame.
func (d *denySet) entries() []string {
	if d == nil {
		return nil
	}
	return d.paths
}

// match reports whether absPath (an absolute OS path) is excluded, either exactly or because it lies below an
// excluded directory. Comparison folds case on Windows, where NTFS resolves "C:\WINDOWS" and "c:\windows" to
// the same directory.
func (d *denySet) match(absPath string) bool {
	if d == nil || len(d.paths) == 0 {
		return false
	}
	key := pathMatchKey(absPath)
	if d.caseFold {
		key = strings.ToLower(key)
	}
	sep := string(filepath.Separator)
	for _, p := range d.paths {
		if key == p {
			return true
		}
		prefix := p
		if !strings.HasSuffix(prefix, sep) {
			prefix += sep
		}
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// canonicalPolicyPath normalizes a configured path for storage/comparison: absolute, symlink-resolved when the
// target exists (a missing path keeps its absolute spelling), cleaned and case-folded on platforms whose
// filesystems are case-insensitive (Windows, macOS).
func canonicalPolicyPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	key := pathMatchKey(p)
	if policyCaseFold {
		key = strings.ToLower(key)
	}
	return key
}

// pathMatchKey cleans p and drops a trailing separator, while keeping a bare root ("/" on Unix, "C:\" on
// Windows) intact so prefix matching works for a root that is itself the excluded location.
func pathMatchKey(p string) string {
	p = filepath.Clean(p)
	p = strings.TrimRight(p, string(filepath.Separator))
	if p == "" {
		return string(filepath.Separator)
	}
	if vol := filepath.VolumeName(p); vol != "" && p == vol {
		return vol + string(filepath.Separator)
	}
	return p
}
