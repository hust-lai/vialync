// file_write.go stage-3 write path: write handles, sequential writes, mkdir/rename/delete, recycle bin.
//
// Every write operation is only served for a root that explicitly granted write access (`vialync files allow
// <dir> --rw`); any other root answers ERR_FILE_READ_ONLY. Like reads, all paths are (root_id, relative path)
// and are walked inside an os.Root with symlink/reparse points refused, so a client can never express anything
// outside its authorized root. Writes are sequential: FILE_WRITE_AT.offset must equal the handle's current
// position, which makes a resumed/interleaved write fail loudly instead of silently punching a hole.
//
// Deletes are recoverable by default: the entry is renamed into <root>/.vialync-trash/<unixnano>-<name> instead
// of being removed, and entries older than fileTrashTTL are pruned lazily on the next delete. The trash
// directory is hidden from listings and refused as a client path.
//
// FILE_OPEN_WRITE may carry the (size, mtime) version the client saw; when it does, the open is refused with
// ERR_FILE_CONFLICT if the file changed or disappeared in the meantime, instead of silently overwriting it.

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
)

const (
	// fileTrashDir is the per-root recycle bin. It is internal: listings hide it and client paths may not name it.
	fileTrashDir = ".vialync-trash"
	// fileTrashMetaDir holds one JSON record per trashed entry inside the recycle bin. It records the path the
	// entry was deleted from (the trash name only keeps the basename), so a restore can put it back.
	fileTrashMetaDir = ".meta"
	// fileTrashTTL bounds how long a trashed entry may stay before the next delete prunes it.
	fileTrashTTL = 7 * 24 * time.Hour
	// fileTrashNameMax keeps "<unixnano>-<basename>" comfortably below common 255-byte name limits.
	fileTrashNameMax = 200
)

// trashMeta is the sidecar record written next to a trashed entry.
type trashMeta struct {
	Path string `json:"path"` // relative path inside the root at deletion time
}

// rejectReservedPath refuses any client path that names the internal trash directory. validateRelPath already
// applies the same rule component by component; this stays as a second gate for handlers that walk a path of
// their own, and as documentation of the intent.
func rejectReservedPath(rel string) error {
	if rel == "" {
		return nil
	}
	for _, comp := range strings.Split(rel, "/") {
		if isReservedName(comp) {
			return fmt.Errorf("%w: %s is reserved", errRelPathEscape, fileTrashDir)
		}
	}
	return nil
}

// requireRealParent verifies every parent component of rel exists and is a real (non-symlink) directory, so a
// create/rename never traverses a symlink on the way to its target.
func requireRealParent(root *os.Root, rel string) error {
	parent := path.Dir(rel)
	if parent == "." || parent == "/" {
		return nil
	}
	info, err := statNoSymlink(root, parent)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errPathNotDir
	}
	return nil
}

// ===== localFileOps write methods =====

// rootOpenError names the folder os.OpenRoot failed on, plus the OS reason. A bare rootOpenError(rootCfg.path, err) makes
// remote reports (errorCode 16) unattributable: the usual cause is a path resolved against the wrong account's
// home (privileged agent vs. login-user worker), which only the printed path reveals.
func rootOpenError(path string, err error) string {
	return fmt.Sprintf("cannot open the root %q: %v", path, err)
}

// OpenWrite opens one write handle inside a writable root. The flag combination decides create/truncate/append
// semantics; any existing entry is first walked with statNoSymlink and cross-checked with os.SameFile after the
// open, so a regular file swapped for a symlink between the walk and the open is refused.
func (o *localFileOps) OpenWrite(req *pb.FileOpenWrite) *pb.FileOpenWriteAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id", "", 0, 0, "", false)
	}
	rel, err := validateRelPath(req.Path)
	if err != nil {
		code, msg := pathErrorCode(err)
		return openWriteAck(req, code, msg, "", 0, 0, "", false)
	}
	if rel == "" {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, errPathNotRegular.Error(), "", 0, 0, "", false)
	}
	if err := rejectReservedPath(rel); err != nil {
		code, msg := pathErrorCode(err)
		return openWriteAck(req, code, msg, "", 0, 0, "", false)
	}
	if o.svc.pathForbidden(rootCfg, rel) {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), "", 0, 0, "", false)
	}
	if !o.svc.writablePath(rootCfg, rel) {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_READ_ONLY, "this location is authorized read-only", "", 0, 0, "", false)
	}
	if len(o.handles) >= fileMaxOpenHandles {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_BUSY, "too many open files in this session", "", 0, 0, "", false)
	}
	if (req.Truncate && req.Append) || (req.MustCreate && req.Append) || (req.Truncate && req.MustCreate) {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "conflicting open flags", "", 0, 0, "", false)
	}
	// must_create demands a missing file while expect_version demands the file it saw, so the pair is
	// contradictory rather than a race the client could win.
	if req.ExpectVersion && req.MustCreate {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "expect_version cannot be combined with must_create", "", 0, 0, "", false)
	}

	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err), "", 0, 0, "", false)
	}
	fail := func(code pb.ErrorCode, msg string) *pb.FileOpenWriteAck {
		root.Close()
		return openWriteAck(req, code, msg, "", 0, 0, "", false)
	}
	if err := requireRealParent(root, rel); err != nil {
		code, msg := pathErrorCode(err)
		return fail(code, msg)
	}

	var existing fs.FileInfo
	exInfo, statErr := statNoSymlink(root, rel)
	exists := statErr == nil
	switch {
	case exists:
		if exInfo.IsDir() || !exInfo.Mode().IsRegular() {
			return fail(pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, errPathNotRegular.Error())
		}
		existing = exInfo
		if req.MustCreate {
			return fail(pb.ErrorCode_ERR_FILE_EXISTS, "file already exists")
		}
	case errors.Is(statErr, errPathNotFound):
		if req.ExpectVersion {
			// The client expected a version of a file that has since disappeared: report the race instead of
			// quietly creating an empty file in its place.
			return fail(pb.ErrorCode_ERR_FILE_CONFLICT, "the file no longer exists")
		}
		if !req.Create && !req.Truncate && !req.Append && !req.MustCreate {
			return fail(pb.ErrorCode_ERR_FILE_NOT_FOUND, errPathNotFound.Error())
		}
	default:
		code, msg := pathErrorCode(statErr)
		return fail(code, msg)
	}

	// Resolve the target before opening: on a case-insensitive volume (macOS APFS) the client's spelling may
	// name a denied file. This runs BEFORE O_TRUNC, so a denied file is never truncated even if it exists.
	if err := o.svc.recheckTargetPath(rootCfg, rel); err != nil {
		return fail(pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error())
	}

	flags := os.O_WRONLY
	switch {
	case req.MustCreate:
		flags |= os.O_CREATE | os.O_EXCL
	case req.Truncate:
		flags |= os.O_CREATE
		// With a version check the truncate has to wait until the expected version was confirmed on the very
		// same descriptor, otherwise O_TRUNC would destroy the file before we could notice the conflict.
		if !req.ExpectVersion {
			flags |= os.O_TRUNC
		}
	case req.Create || req.Append:
		flags |= os.O_CREATE
	}
	// O_APPEND makes each write land at the real end atomically, so two appenders (or a local editor writing
	// between our blocks) cannot overwrite each other the way a precomputed offset would.
	if req.Append {
		flags |= os.O_APPEND
	}
	f, err := root.OpenFile(rel, flags, 0600)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrExist):
			return fail(pb.ErrorCode_ERR_FILE_EXISTS, "file already exists")
		case errors.Is(err, fs.ErrNotExist):
			return fail(pb.ErrorCode_ERR_FILE_NOT_FOUND, errPathNotFound.Error())
		case errors.Is(err, fs.ErrPermission):
			return fail(pb.ErrorCode_ERR_FILE_IO, "permission denied")
		default:
			log.Error("file write: open failed", zap.String("root", req.RootId), zap.Error(err))
			return fail(pb.ErrorCode_ERR_FILE_IO, "cannot open the file for writing")
		}
	}
	fst, err := f.Stat()
	// SameFile closes the TOCTOU window: a regular file swapped for a symlink (or a different file) after the
	// component walk is detected here instead of being written through.
	if err != nil || !fst.Mode().IsRegular() || (existing != nil && !os.SameFile(existing, fst)) {
		f.Close()
		root.Close()
		return openWriteAck(req, pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, "path changed while opening", "", 0, 0, "", false)
	}
	// Optimistic version check on the descriptor we already hold: what the client saw (FILE_STAT size + mtime)
	// must still be true, and nothing has been truncated yet, so a lost race leaves the file intact.
	if req.ExpectVersion {
		if fst.Size() < 0 || uint64(fst.Size()) != req.ExpectedSize || fst.ModTime().Unix() != req.ExpectedMtimeUnix {
			f.Close()
			root.Close()
			return openWriteAck(req, pb.ErrorCode_ERR_FILE_CONFLICT, "the file changed since it was read", "", 0, 0, "", false)
		}
		if req.Truncate {
			if err := f.Truncate(0); err != nil {
				f.Close()
				root.Close()
				return openWriteAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot truncate the file", "", 0, 0, "", false)
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				f.Close()
				root.Close()
				return openWriteAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot seek the file", "", 0, 0, "", false)
			}
			// Truncating rewrites the mtime, so report the version the handle really starts from.
			if after, err := f.Stat(); err == nil {
				fst = after
			}
		}
	}

	offset := uint64(0)
	size := uint64(0)
	if fst.Size() > 0 {
		size = uint64(fst.Size())
	}
	if req.Append {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			f.Close()
			root.Close()
			return openWriteAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot seek the file", "", 0, 0, "", false)
		}
		offset = size
	}
	hid := newReadHandleID()
	o.handles[hid] = &fileReadHandle{
		rootID:     rootCfg.id,
		root:       root,
		file:       f,
		size:       size,
		writable:   true,
		offset:     offset,
		deferSync:  req.DeferSync,
		appendMode: req.Append,
	}
	return openWriteAck(req, pb.ErrorCode_ERR_NONE, "", hid, size, fst.ModTime().Unix(), path.Base(rel), req.Append)
}

// WriteAt writes one block at the handle's current position. The ACK is sent only after the block is written and
// (unless the client opened with defer_sync) flushed with fsync, so a successful ACK means "durably stored".
func (o *localFileOps) WriteAt(req *pb.FileWriteAt) *pb.FileWriteAtAck {
	h, ok := o.handles[req.Handle]
	if !ok {
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, "unknown handle", 0, false)
	}
	if !h.writable {
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "handle is not writable", h.offset, false)
	}
	if !h.appendMode && req.Offset != h.offset {
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_OFFSET, "offset does not match the handle position", h.offset, false)
	}
	if len(req.Data) == 0 {
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "empty data block", h.offset, false)
	}
	if len(req.Data) > fileChunkSize {
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "data block exceeds the chunk limit", h.offset, false)
	}

	var n int
	var err error
	if h.appendMode {
		// O_APPEND: the kernel places the block at the real end. The requested offset is advisory (the client
		// tracks our ACKed next_offset), so a concurrent appender cannot be overwritten and cannot stall us.
		n, err = h.file.Write(req.Data)
	} else {
		n, err = h.file.WriteAt(req.Data, int64(req.Offset))
	}
	if err != nil || n != len(req.Data) {
		log.Error("file write: write failed",
			zap.String("root", h.rootID), zap.Int("bytes", n), zap.Error(err))
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_IO, "write failed", h.offset, false)
	}
	if h.appendMode {
		// Ask the OS where the block actually landed; a local writer may have appended in between.
		if pos, perr := h.file.Seek(0, io.SeekCurrent); perr == nil {
			h.offset = uint64(pos)
		} else {
			h.offset += uint64(n)
		}
	} else {
		h.offset += uint64(n)
	}
	if h.offset > h.size {
		h.size = h.offset
	}
	if h.deferSync {
		h.pending += uint64(n)
		return writeAtAck(req, pb.ErrorCode_ERR_NONE, "", h.offset, false)
	}
	if err := h.file.Sync(); err != nil {
		log.Error("file write: sync failed", zap.String("root", h.rootID), zap.Error(err))
		return writeAtAck(req, pb.ErrorCode_ERR_FILE_IO, "flush failed", h.offset, false)
	}
	h.pending = 0
	return writeAtAck(req, pb.ErrorCode_ERR_NONE, "", h.offset, true)
}

// Mkdir creates one directory (optionally with missing parents). Every component is created through the root
// handle one at a time, so a symlink appearing mid-path is caught instead of followed.
func (o *localFileOps) Mkdir(req *pb.FileMkdir) *pb.FileMkdirAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return mkdirAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id")
	}
	rel, err := validateRelPath(req.Path)
	if err != nil {
		code, msg := pathErrorCode(err)
		return mkdirAck(req, code, msg)
	}
	if rel == "" {
		return mkdirAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "mkdir needs a path")
	}
	if err := rejectReservedPath(rel); err != nil {
		code, msg := pathErrorCode(err)
		return mkdirAck(req, code, msg)
	}
	if o.svc.pathForbidden(rootCfg, rel) {
		return mkdirAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error())
	}
	if !o.svc.writablePath(rootCfg, rel) {
		return mkdirAck(req, pb.ErrorCode_ERR_FILE_READ_ONLY, "this location is authorized read-only")
	}

	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		return mkdirAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err))
	}
	defer root.Close()

	if !req.Parents {
		if err := requireRealParent(root, rel); err != nil {
			code, msg := pathErrorCode(err)
			return mkdirAck(req, code, msg)
		}
		return mkdirOne(root, req, rel)
	}

	cur := ""
	parts := strings.Split(rel, "/")
	for i, comp := range parts {
		if cur == "" {
			cur = comp
		} else {
			cur += "/" + comp
		}
		info, err := root.Lstat(cur)
		if err == nil {
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				return mkdirAck(req, pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, errPathSymlink.Error())
			}
			if !info.IsDir() {
				return mkdirAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "a non-directory entry is in the way")
			}
			if i == len(parts)-1 && req.MustCreate {
				return mkdirAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "directory already exists")
			}
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			code, msg := pathErrorCode(normalizePathErr(err))
			return mkdirAck(req, code, msg)
		}
		if merr := root.Mkdir(cur, 0700); merr != nil {
			if errors.Is(merr, fs.ErrExist) {
				return mkdirAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "directory already exists")
			}
			log.Error("file write: mkdir failed", zap.String("root", req.RootId), zap.Error(merr))
			return mkdirAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot create the directory")
		}
	}
	return mkdirAck(req, pb.ErrorCode_ERR_NONE, "")
}

// mkdirOne handles the non-recursive form: the parent must already exist, and an existing target is only an
// error when the client demanded a fresh directory.
func mkdirOne(root *os.Root, req *pb.FileMkdir, rel string) *pb.FileMkdirAck {
	info, err := root.Lstat(rel)
	if err == nil {
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return mkdirAck(req, pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, errPathSymlink.Error())
		}
		if !info.IsDir() {
			return mkdirAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "a non-directory entry is in the way")
		}
		if req.MustCreate {
			return mkdirAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "directory already exists")
		}
		return mkdirAck(req, pb.ErrorCode_ERR_NONE, "") // idempotent
	}
	if !errors.Is(err, fs.ErrNotExist) {
		code, msg := pathErrorCode(normalizePathErr(err))
		return mkdirAck(req, code, msg)
	}
	if err := root.Mkdir(rel, 0700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return mkdirAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "directory already exists")
		}
		log.Error("file write: mkdir failed", zap.String("root", req.RootId), zap.Error(err))
		return mkdirAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot create the directory")
	}
	return mkdirAck(req, pb.ErrorCode_ERR_NONE, "")
}

// Rename moves/renames one entry inside the root. Both endpoints are validated and walked; the destination is
// only replaced when the client explicitly allowed it AND both entries are the same kind.
func (o *localFileOps) Rename(req *pb.FileRename) *pb.FileRenameAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return renameAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id")
	}
	from, err := validateRelPath(req.From)
	if err != nil {
		code, msg := pathErrorCode(err)
		return renameAck(req, code, msg)
	}
	to, err := validateRelPath(req.To)
	if err != nil {
		code, msg := pathErrorCode(err)
		return renameAck(req, code, msg)
	}
	if from == "" || to == "" {
		return renameAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "rename needs a source and a destination")
	}
	if err := rejectReservedPath(from); err != nil {
		code, msg := pathErrorCode(err)
		return renameAck(req, code, msg)
	}
	if err := rejectReservedPath(to); err != nil {
		code, msg := pathErrorCode(err)
		return renameAck(req, code, msg)
	}
	// Both endpoints are checked: moving an allowed entry INTO an excluded location is just as forbidden as
	// touching the excluded location directly.
	if o.svc.pathForbidden(rootCfg, from) || o.svc.pathForbidden(rootCfg, to) {
		return renameAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error())
	}
	// A move removes the source and creates the destination, so both endpoints must be writable locations.
	if !o.svc.writablePath(rootCfg, from) || !o.svc.writablePath(rootCfg, to) {
		return renameAck(req, pb.ErrorCode_ERR_FILE_READ_ONLY, "this location is authorized read-only")
	}

	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		return renameAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err))
	}
	defer root.Close()

	srcInfo, err := statNoSymlink(root, from)
	if err != nil {
		code, msg := pathErrorCode(err)
		return renameAck(req, code, msg)
	}
	if err := requireRealParent(root, to); err != nil {
		code, msg := pathErrorCode(err)
		return renameAck(req, code, msg)
	}
	// AGENT-P2-03: both endpoints are re-checked against the OS-resolved spelling before the rename, because a
	// case-insensitive volume makes a differently-cased destination name the same (possibly denied) entry.
	if err := o.svc.recheckRealPath(rootCfg, from); err != nil {
		return renameAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error())
	}
	if err := o.svc.recheckTargetPath(rootCfg, to); err != nil {
		return renameAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error())
	}
	if dstInfo, derr := root.Lstat(to); derr == nil {
		if dstInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return renameAck(req, pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, errPathSymlink.Error())
		}
		if !req.Overwrite {
			return renameAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "destination already exists")
		}
		if dstInfo.IsDir() != srcInfo.IsDir() {
			return renameAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "destination is a different kind of entry")
		}
	} else if !errors.Is(derr, fs.ErrNotExist) {
		code, msg := pathErrorCode(normalizePathErr(derr))
		return renameAck(req, code, msg)
	}

	if err := root.Rename(from, to); err != nil {
		switch {
		case errors.Is(err, fs.ErrExist):
			return renameAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "destination already exists")
		case errors.Is(err, fs.ErrNotExist):
			return renameAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, errPathNotFound.Error())
		case errors.Is(err, fs.ErrPermission):
			return renameAck(req, pb.ErrorCode_ERR_FILE_IO, "permission denied")
		default:
			log.Error("file write: rename failed", zap.String("root", req.RootId), zap.Error(err))
			return renameAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot rename the entry")
		}
	}
	return renameAck(req, pb.ErrorCode_ERR_NONE, "")
}

// Delete removes one entry. By default it is moved into the root's recycle bin; `permanent` or the device-wide
// file_trash_disabled switch removes it outright. Trashed entries older than fileTrashTTL are pruned on the way.
func (o *localFileOps) Delete(req *pb.FileDelete) *pb.FileDeleteAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id", false, 0, "")
	}
	rel, err := validateRelPath(req.Path)
	if err != nil {
		code, msg := pathErrorCode(err)
		return deleteAck(req, code, msg, false, 0, "")
	}
	if rel == "" {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "cannot delete the root itself", false, 0, "")
	}
	if err := rejectReservedPath(rel); err != nil {
		code, msg := pathErrorCode(err)
		return deleteAck(req, code, msg, false, 0, "")
	}
	if o.svc.pathForbidden(rootCfg, rel) {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), false, 0, "")
	}
	if !o.svc.writablePath(rootCfg, rel) {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_READ_ONLY, "this location is authorized read-only", false, 0, "")
	}

	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err), false, 0, "")
	}
	defer root.Close()

	info, err := statNoSymlink(root, rel)
	if err != nil {
		code, msg := pathErrorCode(err)
		return deleteAck(req, code, msg, false, 0, "")
	}
	// AGENT-P2-03: resolve the on-disk path before deleting so a case variant cannot remove a denied entry.
	if err := o.svc.recheckRealPath(rootCfg, rel); err != nil {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), false, 0, "")
	}
	var size uint64
	if info.Mode().IsRegular() && info.Size() > 0 {
		size = uint64(info.Size())
	}
	if info.IsDir() && !req.Recursive && !dirIsEmpty(root, rel) {
		return deleteAck(req, pb.ErrorCode_ERR_FILE_IO, "directory is not empty", false, 0, "")
	}

	if req.Permanent || o.svc.trashDisabled {
		if info.IsDir() {
			err = root.RemoveAll(rel)
		} else {
			err = root.Remove(rel)
		}
		if err != nil {
			log.Error("file write: delete failed", zap.String("root", req.RootId), zap.Error(err))
			return deleteAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot delete the entry", false, 0, "")
		}
		return deleteAck(req, pb.ErrorCode_ERR_NONE, "", false, size, "")
	}

	trashRel, err := o.trashEntry(root, rel)
	if err != nil {
		log.Error("file write: move to trash failed", zap.String("root", req.RootId), zap.Error(err))
		return deleteAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot move the entry into the recycle bin", false, 0, "")
	}
	pruneTrash(root, time.Now())
	return deleteAck(req, pb.ErrorCode_ERR_NONE, "", true, size, trashRel)
}

// trashEntry renames rel into <root>/.vialync-trash/<unixnano>-<basename> and records the original path in
// <root>/.vialync-trash/.meta/<entry>.json so the entry can be restored later.
func (o *localFileOps) trashEntry(root *os.Root, rel string) (string, error) {
	if err := root.Mkdir(fileTrashDir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	if err := root.Mkdir(fileTrashDir+"/"+fileTrashMetaDir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	base := path.Base(rel)
	if len(base) > fileTrashNameMax {
		base = base[:fileTrashNameMax]
	}
	entry := strconv.FormatInt(time.Now().UnixNano(), 10) + "-" + base
	dest := fileTrashDir + "/" + entry
	meta, err := json.Marshal(trashMeta{Path: rel})
	if err != nil {
		return "", err
	}
	if err := writeRootFile(root, trashMetaPath(entry), meta); err != nil {
		return "", err
	}
	if err := root.Rename(rel, dest); err != nil {
		_ = root.Remove(trashMetaPath(entry))
		return "", err
	}
	return dest, nil
}

// trashMetaPath is the sidecar location of one trashed entry.
func trashMetaPath(entry string) string {
	return fileTrashDir + "/" + fileTrashMetaDir + "/" + entry + ".json"
}

// writeRootFile creates/truncates one file inside the root and writes data into it.
func writeRootFile(root *os.Root, name string, data []byte) error {
	f, err := root.Create(name)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// readTrashMeta loads the sidecar of one trashed entry. A missing or unreadable record reports false: the entry
// exists but cannot be restored, which is how pre-sidecar entries surface.
func readTrashMeta(root *os.Root, entry string) (trashMeta, bool) {
	f, err := root.Open(trashMetaPath(entry))
	if err != nil {
		return trashMeta{}, false
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil {
		return trashMeta{}, false
	}
	var m trashMeta
	if json.Unmarshal(buf, &m) != nil || m.Path == "" {
		return trashMeta{}, false
	}
	return m, true
}

// dirIsEmpty reports whether a directory has no entries. An unreadable directory is treated as non-empty so a
// non-recursive delete never removes something the agent could not inspect.
func dirIsEmpty(root *os.Root, rel string) bool {
	d, err := root.Open(rel)
	if err != nil {
		return false
	}
	defer d.Close()
	ents, err := d.ReadDir(1)
	return err == nil && len(ents) == 0
}

// pruneTrash removes trashed entries whose "<unixnano>-" prefix is older than fileTrashTTL. Entries without a
// parseable prefix are left alone: an operator's manual file in the trash must not be deleted by the agent.
func pruneTrash(root *os.Root, now time.Time) {
	d, err := root.Open(fileTrashDir)
	if err != nil {
		return
	}
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return
	}
	cutoff := now.Add(-fileTrashTTL).UnixNano()
	removed := 0
	for _, e := range ents {
		nano, ok := trashTimestamp(e.Name())
		if !ok || nano > cutoff {
			continue
		}
		if rerr := root.RemoveAll(fileTrashDir + "/" + e.Name()); rerr == nil {
			// The sidecar only describes this entry, so it goes with it (a leftover would reappear in the list).
			_ = root.Remove(trashMetaPath(e.Name()))
			removed++
		}
	}
	if removed > 0 {
		log.Info("file trash: pruned expired entries", zap.Int("count", removed))
	}
}

// trashTimestamp extracts the leading unixnano value from a trash entry name.
func trashTimestamp(name string) (int64, bool) {
	i := strings.IndexByte(name, '-')
	if i <= 0 {
		return 0, false
	}
	nano, err := strconv.ParseInt(name[:i], 10, 64)
	if err != nil {
		return 0, false
	}
	return nano, true
}

// ===== recycle bin: list and restore =====

// ListTrash lists the recycle bin of one writable root, newest first. Read-only roots refuse it for the same
// reason they refuse delete: the bin only exists because someone was allowed to delete in that root.
func (o *localFileOps) ListTrash(req *pb.FileTrashList) *pb.FileTrashListAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return trashListAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id", nil)
	}
	if !o.svc.hasWritablePath(rootCfg) {
		return trashListAck(req, pb.ErrorCode_ERR_FILE_READ_ONLY, "this root is authorized read-only", nil)
	}
	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		log.Error("file trash: open root failed", zap.String("root", req.RootId), zap.Error(err))
		return trashListAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err), nil)
	}
	defer root.Close()
	return trashListAck(req, pb.ErrorCode_ERR_NONE, "", readTrashEntries(root))
}

// readTrashEntries builds the listing of one root's recycle bin. Entries are only the agent-created ones (a
// "<unixnano>-" prefix); anything else an operator dropped into the folder is ignored, matching pruneTrash.
func readTrashEntries(root *os.Root) []*pb.TrashEntry {
	d, err := root.Open(fileTrashDir)
	if err != nil {
		return nil // no bin yet: nothing was ever deleted here
	}
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return nil
	}
	var out []*pb.TrashEntry
	for _, e := range ents {
		nano, ok := trashTimestamp(e.Name())
		if !ok {
			continue // the .meta directory and operator files have no timestamp prefix
		}
		info, err := root.Lstat(fileTrashDir + "/" + e.Name())
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		ent := &pb.TrashEntry{
			Entry:       e.Name(),
			DeletedUnix: nano / int64(time.Second),
			IsDir:       info.IsDir(),
		}
		if info.Mode().IsRegular() && info.Size() > 0 {
			ent.Size = uint64(info.Size())
		}
		if meta, ok := readTrashMeta(root, e.Name()); ok {
			ent.Path, ent.Restorable = meta.Path, true
		}
		out = append(out, ent)
	}
	// Newest first: unix nanoseconds as the sort key, with the opaque name as a stable tiebreaker.
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeletedUnix != out[j].DeletedUnix {
			return out[i].DeletedUnix > out[j].DeletedUnix
		}
		return out[i].Entry > out[j].Entry
	})
	return out
}

// RestoreTrash puts one trashed entry back at the path recorded when it was deleted. An existing destination is
// ERR_FILE_EXISTS unless overwrite is set; a pre-sidecar entry cannot be restored because its origin is unknown.
func (o *localFileOps) RestoreTrash(req *pb.FileTrashRestore) *pb.FileTrashRestoreAck {
	rootCfg, ok := o.svc.rootByID[req.RootId]
	if !ok {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "unknown root id", "")
	}
	// Refuse the whole surface when nothing in this root may be written; the recorded origin is checked
	// individually below so a nested writable folder can still be restored through its parent root.
	if !o.svc.hasWritablePath(rootCfg) {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_READ_ONLY, "this root is authorized read-only", "")
	}
	entry := strings.TrimSpace(req.Entry)
	if entry == "" || entry == "." || entry == ".." || strings.ContainsAny(entry, `/\`) || isReservedName(entry) {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_PROTOCOL, "invalid recycle-bin entry", "")
	}
	if _, ok := trashTimestamp(entry); !ok {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, "not a recycle-bin entry", "")
	}

	root, err := os.OpenRoot(rootCfg.path)
	if err != nil {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_IO, rootOpenError(rootCfg.path, err), "")
	}
	defer root.Close()

	trashRel := fileTrashDir + "/" + entry
	if _, err := root.Lstat(trashRel); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, errPathNotFound.Error(), "")
		}
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot inspect the recycle-bin entry", "")
	}
	meta, ok := readTrashMeta(root, entry)
	if !ok {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, "the entry has no restore record", "")
	}
	dest, err := validateRelPath(meta.Path)
	if err != nil {
		code, msg := pathErrorCode(err)
		return trashRestoreAck(req, code, msg, "")
	}
	if dest == "" {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_NOT_IN_ROOT, "the restore record has no path", "")
	}
	if err := rejectReservedPath(dest); err != nil {
		code, msg := pathErrorCode(err)
		return trashRestoreAck(req, code, msg, "")
	}
	// A restore is a write at the recorded origin, so that location must pass the exclusion list too.
	if o.svc.pathForbidden(rootCfg, dest) {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN, errPathForbidden.Error(), "")
	}
	// The restore writes the recorded origin, so that location (not the whole root) must be writable.
	if !o.svc.writablePath(rootCfg, dest) {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_READ_ONLY, "this location is authorized read-only", "")
	}
	if err := requireRealParent(root, dest); err != nil {
		code, msg := pathErrorCode(err)
		return trashRestoreAck(req, code, msg, "")
	}

	srcInfo, err := root.Lstat(trashRel)
	if err != nil {
		return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot inspect the recycle-bin entry", "")
	}
	if dstInfo, derr := root.Lstat(dest); derr == nil {
		if dstInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_SYMLINK_DENIED, errPathSymlink.Error(), "")
		}
		if !req.Overwrite {
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "destination already exists", "")
		}
		if dstInfo.IsDir() != srcInfo.IsDir() {
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "destination is a different kind of entry", "")
		}
	} else if !errors.Is(derr, fs.ErrNotExist) {
		code, msg := pathErrorCode(normalizePathErr(derr))
		return trashRestoreAck(req, code, msg, "")
	}

	if err := root.Rename(trashRel, dest); err != nil {
		switch {
		case errors.Is(err, fs.ErrExist):
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_EXISTS, "destination already exists", "")
		case errors.Is(err, fs.ErrNotExist):
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_NOT_FOUND, errPathNotFound.Error(), "")
		case errors.Is(err, fs.ErrPermission):
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_IO, "permission denied", "")
		default:
			log.Error("file trash: restore failed", zap.String("root", req.RootId), zap.Error(err))
			return trashRestoreAck(req, pb.ErrorCode_ERR_FILE_IO, "cannot restore the entry", "")
		}
	}
	if err := root.Remove(trashMetaPath(entry)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Warn("file trash: leaving a stale restore record", zap.String("root", req.RootId), zap.Error(err))
	}
	return trashRestoreAck(req, pb.ErrorCode_ERR_NONE, "", dest)
}

// ===== session-level handlers =====

func (s *fileSession) handleOpenWrite(env *pb.Envelope) bool {
	var req pb.FileOpenWrite
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_OPEN_WRITE")
		return false
	}
	if len(s.handles) >= fileMaxOpenHandles {
		ack := openWriteAck(&req, pb.ErrorCode_ERR_FILE_BUSY, "too many open files in this session", "", 0, 0, "", false)
		s.send(pb.MessageType_FILE_OPEN_WRITE_ACK, ack)
		s.auditOp(req.RootId, "open_write", 0, "busy")
		return true
	}
	ack := s.ops.OpenWrite(&req)
	if ack.ErrorCode == pb.ErrorCode_ERR_NONE && ack.Handle != "" {
		ack.MaxChunkSize = uint32(s.maxChunk)
		s.handles[ack.Handle] = &sessionHandle{rootID: req.RootId, writable: true}
	}
	s.send(pb.MessageType_FILE_OPEN_WRITE_ACK, ack)
	s.auditOp(req.RootId, "open_write", 0, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleWriteAt(env *pb.Envelope) bool {
	var req pb.FileWriteAt
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_WRITE_AT")
		return false
	}
	if len(req.Data) > s.maxChunk {
		ack := writeAtAck(&req, pb.ErrorCode_ERR_FILE_PROTOCOL, "data block exceeds the negotiated chunk size", req.Offset, false)
		s.send(pb.MessageType_FILE_WRITE_AT_ACK, ack)
		if h, ok := s.handles[req.Handle]; ok {
			s.auditOp(h.rootID, "write", 0, "protocol")
		}
		return true
	}
	ack := s.ops.WriteAt(&req)
	if ack.Success {
		n := uint64(len(req.Data))
		s.bytesWritten += n
		if h, ok := s.handles[req.Handle]; ok {
			h.bytes += n
		}
	} else if h, ok := s.handles[req.Handle]; ok {
		// A refused block writes no bytes, so it would otherwise leave no trace in the byte totals.
		s.auditOp(h.rootID, "write", 0, resultFromCode(ack.ErrorCode))
	}
	s.send(pb.MessageType_FILE_WRITE_AT_ACK, ack)
	return true
}

func (s *fileSession) handleMkdir(env *pb.Envelope) bool {
	var req pb.FileMkdir
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_MKDIR")
		return false
	}
	ack := s.ops.Mkdir(&req)
	s.send(pb.MessageType_FILE_MKDIR_ACK, ack)
	s.auditOp(req.RootId, "mkdir", 0, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleRename(env *pb.Envelope) bool {
	var req pb.FileRename
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_RENAME")
		return false
	}
	ack := s.ops.Rename(&req)
	s.send(pb.MessageType_FILE_RENAME_ACK, ack)
	s.auditOp(req.RootId, "rename", 0, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleDelete(env *pb.Envelope) bool {
	var req pb.FileDelete
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_DELETE")
		return false
	}
	ack := s.ops.Delete(&req)
	s.send(pb.MessageType_FILE_DELETE_ACK, ack)
	op := "delete"
	if ack.Success && ack.Trashed {
		op = "trash"
	}
	s.auditOp(req.RootId, op, ack.Bytes, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleTrashList(env *pb.Envelope) bool {
	var req pb.FileTrashList
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_TRASH_LIST")
		return false
	}
	ack := s.ops.ListTrash(&req)
	s.send(pb.MessageType_FILE_TRASH_LIST_ACK, ack)
	s.auditOp(req.RootId, "trash_list", 0, resultFromCode(ack.ErrorCode))
	return true
}

func (s *fileSession) handleTrashRestore(env *pb.Envelope) bool {
	var req pb.FileTrashRestore
	if err := proto.Unmarshal(env.Payload, &req); err != nil {
		s.sendProtocolError(pb.ErrorCode_ERR_FILE_PROTOCOL, "bad FILE_TRASH_RESTORE")
		return false
	}
	ack := s.ops.RestoreTrash(&req)
	s.send(pb.MessageType_FILE_TRASH_RESTORE_ACK, ack)
	s.auditOp(req.RootId, "trash_restore", 0, resultFromCode(ack.ErrorCode))
	return true
}

// ===== ACK constructors (shared by the local backend and the IPC proxy) =====

func openWriteAck(req *pb.FileOpenWrite, code pb.ErrorCode, errMsg, handle string, size uint64, mtime int64, name string, append bool) *pb.FileOpenWriteAck {
	ack := &pb.FileOpenWriteAck{
		Success:      code == pb.ErrorCode_ERR_NONE,
		Error:        errMsg,
		ErrorCode:    code,
		Handle:       handle,
		Size:         size,
		MtimeUnix:    mtime,
		Name:         name,
		Append:       append,
		MaxChunkSize: uint32(fileChunkSize),
	}
	if req != nil {
		ack.RequestId = req.RequestId
	}
	return ack
}

func writeAtAck(req *pb.FileWriteAt, code pb.ErrorCode, errMsg string, next uint64, synced bool) *pb.FileWriteAtAck {
	return &pb.FileWriteAtAck{
		Success:    code == pb.ErrorCode_ERR_NONE,
		Error:      errMsg,
		ErrorCode:  code,
		Handle:     req.Handle,
		Offset:     req.Offset,
		NextOffset: next,
		Synced:     synced,
	}
}

func mkdirAck(req *pb.FileMkdir, code pb.ErrorCode, errMsg string) *pb.FileMkdirAck {
	ack := &pb.FileMkdirAck{
		Success:   code == pb.ErrorCode_ERR_NONE,
		Error:     errMsg,
		ErrorCode: code,
	}
	if req != nil {
		ack.RootId, ack.Path, ack.RequestId = req.RootId, req.Path, req.RequestId
	}
	return ack
}

func renameAck(req *pb.FileRename, code pb.ErrorCode, errMsg string) *pb.FileRenameAck {
	ack := &pb.FileRenameAck{
		Success:   code == pb.ErrorCode_ERR_NONE,
		Error:     errMsg,
		ErrorCode: code,
	}
	if req != nil {
		ack.RootId, ack.From, ack.To, ack.RequestId = req.RootId, req.From, req.To, req.RequestId
	}
	return ack
}

func deleteAck(req *pb.FileDelete, code pb.ErrorCode, errMsg string, trashed bool, bytes uint64, trashPath string) *pb.FileDeleteAck {
	ack := &pb.FileDeleteAck{
		Success:   code == pb.ErrorCode_ERR_NONE,
		Error:     errMsg,
		ErrorCode: code,
		Trashed:   trashed,
		Bytes:     bytes,
		TrashPath: trashPath,
	}
	if req != nil {
		ack.RootId, ack.Path, ack.RequestId = req.RootId, req.Path, req.RequestId
	}
	return ack
}

func trashListAck(req *pb.FileTrashList, code pb.ErrorCode, errMsg string, entries []*pb.TrashEntry) *pb.FileTrashListAck {
	ack := &pb.FileTrashListAck{
		Success:   code == pb.ErrorCode_ERR_NONE,
		Error:     errMsg,
		ErrorCode: code,
		Entries:   entries,
	}
	if req != nil {
		ack.RootId, ack.RequestId = req.RootId, req.RequestId
	}
	return ack
}

func trashRestoreAck(req *pb.FileTrashRestore, code pb.ErrorCode, errMsg, path string) *pb.FileTrashRestoreAck {
	ack := &pb.FileTrashRestoreAck{
		Success:   code == pb.ErrorCode_ERR_NONE,
		Error:     errMsg,
		ErrorCode: code,
		Path:      path,
	}
	if req != nil {
		ack.RootId, ack.Entry, ack.RequestId = req.RootId, req.Entry, req.RequestId
	}
	return ack
}

// ===== local recycle-bin helpers for the CLI =====

// trashLocalRootID addresses the single folder a CLI helper builds its backend for.
const trashLocalRootID = "local"

// TrashItem is the CLI-facing view of one recycle-bin entry.
type TrashItem struct {
	Entry       string
	Path        string
	Size        uint64
	DeletedUnix int64
	IsDir       bool
	Restorable  bool
}

// trashOpsForDir builds a throwaway in-process backend over exactly one folder. The CLI runs as that folder's
// owner, so this is the same user context the worker would use for a remote session; nothing escalates and no
// privileged process touches the files. Writable is set because listing/restoring a bin is an owner action.
func trashOpsForDir(dir string) (*localFileOps, error) {
	roots := resolveFileRoots([]FileRootConfig{{RootID: trashLocalRootID, Path: dir, Writable: true}})
	if len(roots) != 1 {
		return nil, fmt.Errorf("%s 不是可访问的文件夹", dir)
	}
	return newLocalFileOps(&fileService{roots: roots, rootByID: rootMap(roots)}), nil
}

// ListTrashEntries lists the recycle bin of one folder.
func ListTrashEntries(dir string) ([]TrashItem, error) {
	ops, err := trashOpsForDir(dir)
	if err != nil {
		return nil, err
	}
	defer ops.Close()
	ack := ops.ListTrash(&pb.FileTrashList{RootId: trashLocalRootID})
	if !ack.Success {
		return nil, errors.New(ack.Error)
	}
	items := make([]TrashItem, 0, len(ack.Entries))
	for _, e := range ack.Entries {
		items = append(items, TrashItem{
			Entry:       e.Entry,
			Path:        e.Path,
			Size:        e.Size,
			DeletedUnix: e.DeletedUnix,
			IsDir:       e.IsDir,
			Restorable:  e.Restorable,
		})
	}
	return items, nil
}

// RestoreTrashEntry restores one entry of a folder's recycle bin and returns its relative path.
func RestoreTrashEntry(dir, entry string, overwrite bool) (string, error) {
	ops, err := trashOpsForDir(dir)
	if err != nil {
		return "", err
	}
	defer ops.Close()
	ack := ops.RestoreTrash(&pb.FileTrashRestore{RootId: trashLocalRootID, Entry: entry, Overwrite: overwrite})
	if !ack.Success {
		return "", errors.New(ack.Error)
	}
	return ack.Path, nil
}
