// file_roots.go authorization roots and path resolution for stage-2 read-only browsing.
//
// A controlling end never sees an absolute path: every read operation is addressed as (root_id, relative
// path). Each configured root is canonicalized once at startup (symlinks resolved), then every client path is
// validated syntactically and walked component by component inside an os.Root. Any symlink/reparse point is
// rejected outright, as is any absolute path, "..", ADS separator or control character. os.Root is what
// guarantees that a swapped path cannot escape the root between the check and the open.

package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strings"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
)

// FileRootConfig describes one authorized browse root passed in by the agent startup code. Writable is the
// explicit stage-3 write opt-in; the zero value is read-only, so a caller that forgets the field never grants
// write access by accident (it also travels verbatim in the worker's init frame, where the same default holds).
type FileRootConfig struct {
	RootID      string `json:"root_id"`
	Path        string `json:"path"`
	DisplayName string `json:"display_name,omitempty"`
	Writable    bool   `json:"writable,omitempty"`
	// AutoUpload marks the single upload folder. A privileged agent (root/LocalSystem) resolves that path under its
	// OWN account, which is not the user's home, so the user-context file worker recomputes it
	// from os.UserHomeDir() and creates it as the logged-in user before opening it.
	AutoUpload bool `json:"auto_upload,omitempty"`
	// FromHome marks a Path that was derived from THIS process's home (the default upload folder or a `~/...`
	// override). The worker replaces it with its own home; an absolute file_upload_dir keeps the path verbatim.
	FromHome bool `json:"from_home,omitempty"`
	// HomeRel is the home-relative suffix of a FromHome path ("" = the built-in Downloads/Vialync), so the worker
	// can re-anchor a `~/Drop` style override under the logged-in user's home instead of the agent's.
	HomeRel string `json:"home_rel,omitempty"`
	// UserScoped marks an automatic per-user root (the generated home entry) rather than an explicit
	// operator-authored directory. The Linux root agent anchors it to the selected active UID; an explicit
	// path is routed by its owner and is never silently moved to another account's home.
	UserScoped bool `json:"user_scoped,omitempty"`
}

// FileRootConfigs converts persisted config entries into the agent's root configuration. Shared by the startup
// path and the live reload watcher so both always interpret config.yaml the same way. The automatically generated
// roots are merged in after the explicit entries: the read-only read-all roots when `file_read_all` is on, and the
// single upload folder when `file_write_enabled` is on (the two switches are independent, so a device can accept
// uploads with browsing turned off). See autoWritableRoots / config.FileUploadDir and mergeFileRootConfigs for the
// de-duplication rules. home is the user's home directory (os.UserHomeDir() in production); a nil cfg means
// defaults.
func FileRootConfigs(cfg *config.Config, home string) []FileRootConfig {
	var explicit []FileRootConfig
	// Opt-in defaults: a nil/absent configuration serves NO automatic roots and NO upload folder. Exposing the
	// machine's disks must be an explicit user decision (file_read_all / file_write_enabled).
	readAll, writeOn, uploadDir := false, false, ""
	if cfg != nil {
		readAll, writeOn, uploadDir = cfg.FileReadAllEnabled(), cfg.FileWriteEnabledOn(), cfg.FileUploadDir
		if len(cfg.FileRoots) > 0 {
			explicit = make([]FileRootConfig, 0, len(cfg.FileRoots))
			for _, r := range cfg.FileRoots {
				explicit = append(explicit, FileRootConfig{
					RootID:      r.RootID,
					Path:        r.Path,
					DisplayName: r.DisplayName,
					Writable:    r.ReadWrite,
				})
			}
		}
	}
	if !readAll && !writeOn {
		return explicit
	}
	var auto []FileRootConfig
	if readAll {
		auto = append(auto, autoReadAllRoots()...)
	}
	if writeOn {
		// The upload folder is independent of reading: with read-all off the controller still gets exactly this
		// one writable drop folder (and no browsing).
		auto = append(auto, autoWritableRoots(home, uploadDir)...)
	}
	return mergeFileRootConfigs(explicit, auto)
}

// EffectiveFileRoot is one root the agent actually serves, shaped the way the tray menu and `vialync files list`
// present it: explicit entries first, then the automatically generated ones, already de-duplicated.
type EffectiveFileRoot struct {
	RootID      string
	Path        string
	DisplayName string
	Writable    bool
	// Auto is true when file_read_all generated the entry instead of config.yaml.
	Auto bool
	// Override is true for an explicit read-only entry that covers a folder the automatic rules would otherwise
	// make writable — i.e. the user's way of switching the default write access off for that folder.
	Override bool
}

// EffectiveFileRoots returns the served root set for display, using the real home directory.
func EffectiveFileRoots(cfg *config.Config) []EffectiveFileRoot {
	return effectiveFileRoots(cfg, UserHomeDir())
}

// UploadRootPath returns the single upload folder this process serves plus the built-in default, both computed
// from the caller's home directory. The CLI and tray use it to show the destination without re-deriving config.
func UploadRootPath(cfg *config.Config) (path, def string) {
	home := UserHomeDir()
	uploadDir := ""
	if cfg != nil {
		uploadDir = cfg.FileUploadDir
	}
	p, _ := uploadRootPath(home, uploadDir)
	return p, defaultUploadRoot(home)
}

// effectiveFileRoots mirrors FileRootConfigs' merge rules and resolveFileRoots' "nested writable root is clamped
// to read-only" rule, so a menu row never promises more than the agent enforces.
func effectiveFileRoots(cfg *config.Config, home string) []EffectiveFileRoot {
	if cfg == nil {
		return nil
	}
	entries := FileRootConfigs(cfg, home)
	autoByPath := make(map[string]FileRootConfig)
	if cfg.FileReadAllEnabled() {
		for _, a := range autoReadAllRoots() {
			autoByPath[pathMatchKey(a.Path)] = a
		}
	}
	if cfg.FileWriteEnabledOn() {
		for _, a := range autoWritableRoots(home, cfg.FileUploadDir) {
			autoByPath[pathMatchKey(a.Path)] = a
		}
	}
	out := make([]EffectiveFileRoot, 0, len(entries))
	explicitPaths := make(map[string]bool, len(cfg.FileRoots))
	for _, r := range cfg.FileRoots {
		explicitPaths[pathMatchKey(r.Path)] = true
	}
	for _, e := range entries {
		// The merge keeps the explicit entry when both name the same path, so "explicit" is decided from
		// config.yaml itself; an explicit read-only entry over a default writable folder is an override.
		a, samePath := autoByPath[pathMatchKey(e.Path)]
		explicit := explicitPaths[pathMatchKey(e.Path)]
		out = append(out, EffectiveFileRoot{
			RootID:      e.RootID,
			Path:        e.Path,
			DisplayName: e.DisplayName,
			Writable:    e.Writable,
			Auto:        !explicit && e.Writable,
			Override:    explicit && samePath && !e.Writable && a.Writable,
		})
	}
	for i := range out {
		if !out[i].Writable {
			continue
		}
		for j := range out {
			if i == j || !out[j].Writable {
				continue
			}
			if rootContains(out[j].Path, out[i].Path) {
				out[i].Writable = false
				out[i].Auto = false
				break
			}
		}
	}
	return out
}

// currentUserHome is injectable only in tests that must not depend on the host passwd database.
var currentUserHome = func() string {
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.HomeDir) != "" {
		if st, serr := os.Stat(u.HomeDir); serr == nil && st.IsDir() {
			return u.HomeDir
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// UserHomeDir returns the home directory of the account this process actually runs as.
func UserHomeDir() string { return currentUserHome() }

// fileRoot is a validated, canonical browse root.
type fileRoot struct {
	id          string
	path        string
	displayName string
	readOnly    bool
	// autoUpload survives the privileged-agent → worker handoff (rootConfigsOf), so the worker knows it must
	// create this folder under its own account; fromHome additionally tells it to swap the agent's root/SYSTEM
	// home for the logged-in user's home.
	autoUpload bool
	fromHome   bool
	homeRel    string
	userScoped bool
}

// Path-level failures, mapped to structured ErrorCodes by pathErrorCode.
var (
	errRelPathEscape  = errors.New("path escapes the authorized root")
	errPathSymlink    = errors.New("path contains a symlink or reparse point")
	errPathNotFound   = errors.New("path not found")
	errPathNotDir     = errors.New("not a directory")
	errPathNotRegular = errors.New("not a regular file")
	// errPathForbidden is returned when an otherwise valid in-root path hits the device's exclusion list
	// (built-in system locations plus `file_deny_paths`).
	errPathForbidden = errors.New("path is excluded by device policy")
)

// resolveFileRoots canonicalizes the configured roots. Invalid roots are skipped (with a warning) instead of
// failing the agent: a typo in one entry must not take down SSH.
func resolveFileRoots(cfgs []FileRootConfig) []*fileRoot {
	var roots []*fileRoot
	seen := make(map[string]bool, len(cfgs))
	for _, c := range cfgs {
		p := strings.TrimSpace(c.Path)
		if p == "" {
			log.Warn("file root skipped: empty path")
			continue
		}
		if c.AutoUpload {
			if st, err := os.Stat(p); c.FromHome || err != nil || !st.IsDir() {
				// A privileged agent computes the default upload path from its OWN home (root/SYSTEM), where the
				// folder usually does not exist; a custom absolute path may not exist yet either. Keep the entry
				// unresolved so it still reaches the user-context worker, which creates it under its own account
				// (and, for FromHome, re-derives <home>/Downloads/Vialync) before opening.
				id := strings.TrimSpace(c.RootID)
				if id == "" {
					id = uploadRootID
				}
				if seen[id] {
					log.Warn("file root skipped: duplicate root id", zap.String("root_id", id))
					continue
				}
				seen[id] = true
				name := strings.TrimSpace(c.DisplayName)
				if name == "" {
					name = uploadRootName
				}
				roots = append(roots, &fileRoot{id: id, path: filepath.Clean(p), displayName: name, readOnly: !c.Writable,
					autoUpload: true, fromHome: c.FromHome, homeRel: c.HomeRel, userScoped: c.UserScoped})
				continue
			}
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			log.Warn("file root skipped: cannot resolve path", zap.String("path", p), zap.Error(err))
			continue
		}
		// Canonicalize once so later traversal starts from the real directory even if the configured path
		// itself was a symlink (an operator-authored root may be a symlink; a client path may never be).
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			log.Warn("file root skipped: cannot canonicalize path", zap.String("path", abs), zap.Error(err))
			continue
		}
		st, err := os.Stat(real)
		if err != nil || !st.IsDir() {
			log.Warn("file root skipped: not a directory", zap.String("path", real), zap.Error(err))
			continue
		}
		id := strings.TrimSpace(c.RootID)
		if id == "" {
			id = derivedRootID(real)
		}
		if seen[id] {
			log.Warn("file root skipped: duplicate root id", zap.String("root_id", id))
			continue
		}
		seen[id] = true
		name := strings.TrimSpace(c.DisplayName)
		if name == "" {
			name = filepath.Base(real)
		}
		roots = append(roots, &fileRoot{id: id, path: real, displayName: name, readOnly: !c.Writable,
			autoUpload: c.AutoUpload, fromHome: c.FromHome, homeRel: c.HomeRel, userScoped: c.UserScoped})
	}
	// A writable root nested inside another writable root would grant write access to a folder the operator
	// authorized read-only (or to a subtree they meant to isolate), so the inner root is clamped to read-only.
	for _, inner := range roots {
		if inner.readOnly {
			continue
		}
		for _, outer := range roots {
			if outer == inner || outer.readOnly || !rootContains(outer.path, inner.path) {
				continue
			}
			log.Warn("file root clamped to read-only: nested inside a writable root",
				zap.String("root_id", inner.id), zap.String("outer_root_id", outer.id))
			inner.readOnly = true
			break
		}
	}
	return roots
}

// rootContains reports whether inner is a strict descendant of outer. Both paths are already canonicalized, so a
// plain relative walk is enough; "." (the same directory under two ids) does not count as containment.
func rootContains(outer, inner string) bool {
	rel, err := filepath.Rel(outer, inner)
	if err != nil || rel == "." {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// derivedRootID gives an entry without an explicit root_id a stable audit key derived from its canonical path.
func derivedRootID(canonicalPath string) string { return config.DeriveFileRootID(canonicalPath) }

// validateRelPath accepts only a relative, "/"-separated path below a root. The empty string addresses the
// root itself. "..", ".", empty components, absolute paths, backslashes, ":" (Windows ADS/drive) and control
// characters are rejected rather than normalized, so a client can never express anything but a child path.
func validateRelPath(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if len(p) > 4096 {
		return "", fmt.Errorf("%w: path longer than 4096 bytes", errRelPathEscape)
	}
	if strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\:") {
		return "", fmt.Errorf("%w: absolute or non-/ separator", errRelPathEscape)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: control character", errRelPathEscape)
		}
	}
	for _, comp := range strings.Split(p, "/") {
		if comp == "" || comp == "." || comp == ".." {
			return "", fmt.Errorf("%w: invalid path component", errRelPathEscape)
		}
		// The recycle bin is internal to the agent: no client path may name it, on read or write. Checking it
		// here (not only in the write handlers) is what keeps LIST/STAT/OPEN out of .vialync-trash as well.
		if isReservedName(comp) {
			return "", fmt.Errorf("%w: %s is reserved", errRelPathEscape, comp)
		}
	}
	return path.Clean(p), nil
}

// isReservedName reports whether one path component names the internal trash directory. The comparison folds
// case and ignores trailing dots/spaces because NTFS and case-insensitive APFS resolve ".VIALYNC-TRASH" and
// ".vialync-trash." to the same directory, which would otherwise let a client reach the bin through an alias.
func isReservedName(comp string) bool {
	return strings.EqualFold(strings.TrimRight(comp, ". "), fileTrashDir)
}

// statNoSymlink walks rel component by component inside root and returns the final component's info. Every
// intermediate component must be a directory; any symlink or reparse point (including ModeIrregular, which
// Windows uses for non-symlink reparse points) is refused. Walking each prefix means an intermediate symlink
// is caught when it appears as the final component of its own prefix.
func statNoSymlink(root *os.Root, rel string) (fs.FileInfo, error) {
	return statNoSymlinkCtx(context.Background(), root, rel, nil)
}

// statNoSymlinkCtx is the cancellable form used by STAT. check runs before each path component and may impose
// a wall-clock budget in addition to ctx; nil check preserves the original fast metadata helpers.
func statNoSymlinkCtx(ctx context.Context, root *os.Root, rel string, check func() error) (fs.FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if check != nil {
		if err := check(); err != nil {
			return nil, err
		}
	}
	if rel == "" {
		info, err := root.Lstat(".")
		if err != nil {
			return nil, normalizePathErr(err)
		}
		return info, nil
	}
	cur := ""
	parts := strings.Split(rel, "/")
	for i, comp := range parts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if check != nil {
			if err := check(); err != nil {
				return nil, err
			}
		}
		if cur == "" {
			cur = comp
		} else {
			cur += "/" + comp
		}
		info, err := root.Lstat(cur)
		if err != nil {
			return nil, normalizePathErr(err)
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, errPathSymlink
		}
		if i == len(parts)-1 {
			return info, nil
		}
		if !info.IsDir() {
			return nil, errPathNotFound
		}
	}
	return nil, errPathNotFound
}

// normalizePathErr turns "does not exist" into a sentinel so handlers can answer NOT_FOUND without exposing
// raw OS errors.
func normalizePathErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return errPathNotFound
	}
	return err
}

// pathErrorCode maps a resolution failure to a structured ErrorCode plus a client-safe message.
func pathErrorCode(err error) (pb.ErrorCode, string) {
	switch {
	case errors.Is(err, errRelPathEscape):
		return pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, err.Error()
	case errors.Is(err, errPathSymlink):
		return pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, err.Error()
	case errors.Is(err, errPathForbidden):
		return pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, err.Error()
	case errors.Is(err, errPathNotFound):
		return pb.ErrorCode_ERR_FILE_NOT_FOUND, err.Error()
	case errors.Is(err, errPathNotDir):
		return pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, err.Error()
	case errors.Is(err, errPathNotRegular):
		return pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, err.Error()
	case errors.Is(err, fs.ErrPermission):
		return pb.ErrorCode_ERR_FILE_NOT_FOUND, "path not accessible"
	default:
		return pb.ErrorCode_ERR_FILE_IO, "cannot access path"
	}
}
