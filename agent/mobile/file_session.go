// file_session.go read-only browsing bound for the Android AAR.
//
// One FileSession = one browse tunnel. Every call blocks and returns JSON, matching ListDevicesJSON /
// ListTransfersJSON; the tunnel is (re)established on demand, so Android can keep one handle for the whole
// browse page. A session that stays idle for 60s is closed by Go and transparently reopened by the next call.
package mobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/transport"
)

const (
	// browseJSONVersion is the JSON schema version Android pins for the browse views.
	browseJSONVersion = 1

	fileSessionConnectTimeout = 15 * time.Second
	fileSessionListTimeout    = 20 * time.Second
	fileSessionIdleTimeout    = 60 * time.Second
	fileSessionIdleCheck      = 10 * time.Second

	fileListDefaultLimit = 200
	fileListMaxLimit     = 500

	cursorPrefix = "o:"
)

// Test seams for admission identity and the handshake→publication race.
var (
	loadFileIdentity      = transport.LoadIdentity
	openBrowseFileSession = clientcore.OpenFileSession
)

// FileSessionOptions configures one browse session (same admission fields as Options).
type FileSessionOptions struct {
	ControlPlane       string
	Token              string
	DeviceID           string // TARGET device code
	AccessKey          string
	SecurityPassword   string
	RelayHint          string
	DirectDialBudgetMs int32
	// KeyRefresher is consulted once when the CP rejects AccessKey with "access denied" (rotated agent Key):
	// a fresh Key is fetched and the tunnel open retried once. Nil disables the retry. Ignored in
	// security-password mode (ANDROID-P1-05).
	KeyRefresher KeyRefresher
	// AccountGuard optionally validates the owning goclient account epoch. It is invoked before
	// registration/dial and while holding the session lock immediately before publishing a tunnel.
	// An error permanently disables the handle; nil means only mobile's Logout registry can disable it.
	AccountGuard func() error
}

// FileSession is one read-only browse tunnel. Connect is optional: any List* call connects on demand.
type FileSession struct {
	mu         sync.Mutex // protects the fields below
	opMu       sync.Mutex // serializes network calls (the read protocol is request/response, not concurrent)
	opts       FileSessionOptions
	tunnel     *clientcore.Tunnel
	rs         *clientcore.ReadSession
	unregister func()
	idleStop   chan struct{}
	route      string
	limitsJSON string
	lastUsed   time.Time
	// ANDROID-P1-06: disabled is set by the account-wide Logout; the handle never dials again.
	disabled bool
	// accountErr preserves the epoch failure that permanently disabled this handle.
	accountErr   error
	accountGuard func() error
	untrack      func()
	// attempt identifies the current dial generation; reset/Close invalidates older attempts.
	attempt uint64
}

var errFileSessionSuperseded = errors.New("mobile: 文件会话在连接过程中被关闭")

// errAccountSessionClosed is returned to a browse handle that outlived its account session.
var errAccountSessionClosed = errors.New("mobile: 账号已退出，文件浏览会话已关闭")

// NewFileSession prepares a browse handle. No network work happens until Connect/ListRootsJSON/ListDirJSON.
func NewFileSession(opts *FileSessionOptions) *FileSession {
	s := &FileSession{}
	if opts != nil {
		s.opts = *opts
		s.accountGuard = opts.AccountGuard
	}
	// Re-check before registration: a handle created after the account epoch changed must not enter
	// the new account's registry or dial with credentials captured from the old one.
	if err := s.accountValid(); err != nil {
		s.disabled = true
		s.accountErr = err
		return s
	}
	// Register at creation: a handle abandoned before its first call must still be disabled by Logout.
	closeEpoch := accountCloseEpoch()
	s.untrack = registerAccountSession(s)
	s.mu.Lock()
	// The registry epoch closes the snapshot/register race; the account guard covers goclient's epoch.
	if accountCloseEpoch() != closeEpoch {
		s.disabled = true
		s.accountErr = errAccountSessionClosed
	}
	err := s.accountValidLocked()
	untrack := s.untrack
	if err != nil {
		s.untrack = nil
	}
	s.mu.Unlock()
	if err != nil && untrack != nil {
		untrack()
	}
	return s
}

// accountValid evaluates the optional goclient epoch guard and latches any failure. The caller must
// not hold s.mu; this variant is used at construction and other unlocked checkpoints.
func (s *FileSession) accountValid() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accountValidLocked()
}

// accountValidLocked is the single account-fence used before dialing and while publishing.
// s.mu must be held. Once an epoch error is observed the handle stays disabled forever.
func (s *FileSession) accountValidLocked() error {
	if s.disabled {
		if s.accountErr != nil {
			return s.accountErr
		}
		return errAccountSessionClosed
	}
	if s.accountGuard != nil {
		if err := s.accountGuard(); err != nil {
			s.disabled = true
			s.accountErr = err
			return err
		}
	}
	return nil
}

// fileTunnelOptions builds the shared clientcore admission options for a file tunnel (browse, download and
// write all dial the same way and differ only in the handshake capabilities they announce).
func fileTunnelOptions(controlPlane, token, deviceID, accessKey, secpw, relayHint string, budgetMs int32) (clientcore.Options, error) {
	if deviceID == "" {
		return clientcore.Options{}, errors.New("mobile: target device id is required")
	}
	if controlPlane == "" {
		return clientcore.Options{}, errors.New("mobile: control plane address is required")
	}
	identity, err := loadFileIdentity()
	if err != nil {
		return clientcore.Options{}, fmt.Errorf("mobile: load identity: %w", err)
	}
	opts := clientcore.Options{
		ControlPlaneCandidates: []string{controlPlane},
		Token:                  token,
		DeviceID:               deviceID,
		AccessKey:              accessKey,
		Identity:               identity,
		RelayHint:              relayHint,
		SessionKind:            "file",
		DirectDialBudget:       time.Duration(budgetMs) * time.Millisecond,
	}
	if secpw != "" {
		opts.SecurityPassword = &clientcore.SecurityPassword{Plain: secpw}
	}
	return opts, nil
}

// Connect establishes the tunnel and completes the file handshake (≤15s). It is idempotent: an already
// connected session returns nil without extra network work.
func (s *FileSession) Connect() error {
	return s.withSession(fileSessionConnectTimeout, func(context.Context, *clientcore.ReadSession) error {
		return nil
	})
}

// ListRootsJSON returns the authorized roots (≤15s):
// {"version":1,"roots":[{"id":"home","name":"主目录","kind":"home","writable":false}]}
// writable=true is the only root set a client may upload into (write roots are an explicit per-root opt-in).
func (s *FileSession) ListRootsJSON() (string, error) {
	out := ""
	err := s.withSession(fileSessionConnectTimeout, func(ctx context.Context, rs *clientcore.ReadSession) error {
		roots, err := rs.ListRoots(ctx)
		if err != nil {
			return err
		}
		view := rootsView{Version: browseJSONVersion, Roots: make([]rootView, 0, len(roots))}
		for _, r := range roots {
			view.Roots = append(view.Roots, rootView{
				ID:       r.RootID,
				Name:     r.DisplayName,
				Kind:     rootKind(r.RootID),
				Writable: !r.ReadOnly,
			})
		}
		data, merr := json.Marshal(view)
		if merr != nil {
			return merr
		}
		out = string(data)
		return nil
	})
	return out, err
}

// ListDirJSON lists one directory page (≤20s). path is relative to the root ("" = the root itself); an empty
// cursor starts at the first page and nextCursor is opaque (pass it back verbatim, "" = no more pages).
// sortBy is "name", "mtime" or "size" (anything else falls back to name); desc only affects mtime/size, because
// name is always ascending (directories still come first, as ordered by the agent).
func (s *FileSession) ListDirJSON(rootID, path, cursor, sortBy string, desc bool, limit int32) (string, error) {
	if err := validateBrowsePath(path); err != nil {
		return "", err
	}
	if len(cursor) > browseMaxCursorBytes {
		return "", fmt.Errorf("browse: cursor too long")
	}
	offset, err := decodeCursor(cursor)
	if err != nil {
		return "", err
	}
	pageSize := limit
	if pageSize <= 0 {
		pageSize = fileListDefaultLimit
	}
	if pageSize > fileListMaxLimit {
		pageSize = fileListMaxLimit
	}

	out := ""
	err = s.withSession(fileSessionListTimeout, func(ctx context.Context, rs *clientcore.ReadSession) error {
		page, err := rs.List(ctx, clientcore.ListRequest{
			RootID: rootID,
			Path:   path,
			Offset: offset,
			Limit:  uint32(pageSize),
			Sort:   sortKey(sortBy, desc),
		})
		if err != nil {
			return err
		}
		view := dirView{
			Version:   browseJSONVersion,
			RootID:    rootID,
			Path:      path,
			Entries:   make([]entryView, 0, len(page.Entries)),
			Truncated: page.HasMore,
			Writable:  page.Writable,
			Hidden:    page.Hidden,
		}
		seen := make(map[string]struct{}, len(page.Entries))
		for _, e := range page.Entries {
			if err := validateBrowseEntry(e.Name, e.Size); err != nil {
				return err
			}
			if _, dup := seen[e.Name]; dup {
				return fmt.Errorf("browse: duplicate entry %q", e.Name)
			}
			seen[e.Name] = struct{}{}
			view.Entries = append(view.Entries, entryView{
				Name: e.Name, Dir: e.IsDir, Size: e.Size, Mtime: e.MTimeUnix, Writable: e.Writable,
			})
		}
		if page.HasMore {
			// A cursor that does not advance would make Android page forever on the same rows.
			if page.NextOffset <= offset {
				return fmt.Errorf("browse: cursor did not advance")
			}
			view.NextCursor = encodeCursor(page.NextOffset)
		}
		data, merr := json.Marshal(view)
		if merr != nil {
			return merr
		}
		out = string(data)
		return nil
	})
	return out, err
}

// Browse validation limits (ANDROID-P2-11). The same bounds are enforced by the Android parser so a
// compromised agent cannot inject path separators, control characters or non-advancing cursors.
const (
	browseMaxNameBytes   = 255
	browseMaxPathBytes   = 4096
	browseMaxDepth       = 32
	browseMaxCursorBytes = 128
)

func validateBrowseEntry(name string, size int64) error {
	if name == "" {
		return fmt.Errorf("browse: empty entry name")
	}
	if name == "." || name == ".." {
		return fmt.Errorf("browse: illegal entry name %q", name)
	}
	if strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("browse: entry name contains a path separator")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("browse: entry name contains a control character")
		}
	}
	if len(name) > browseMaxNameBytes {
		return fmt.Errorf("browse: entry name too long")
	}
	if size < 0 {
		return fmt.Errorf("browse: negative entry size")
	}
	return nil
}

func validateBrowsePath(path string) error {
	if path == "" {
		return nil
	}
	if len(path) > browseMaxPathBytes {
		return fmt.Errorf("browse: path too long")
	}
	if strings.HasPrefix(path, "/") {
		return fmt.Errorf("browse: absolute paths are not allowed")
	}
	segments := strings.Split(path, "/")
	if len(segments) > browseMaxDepth {
		return fmt.Errorf("browse: path too deep")
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("browse: illegal path segment")
		}
		for _, r := range seg {
			if r == '\\' || r < 0x20 || r == 0x7f {
				return fmt.Errorf("browse: path contains an illegal character")
			}
		}
	}
	return nil
}

// Route returns the chosen data route ("direct"/"self"/"official"); empty while not connected.
func (s *FileSession) Route() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.route
}

// Limits returns the file handshake snapshot as JSON (same shape as Uploader.Limits()), or "" while not
// connected. Android gates the browse/download entry on capabilities containing "file.ro".
func (s *FileSession) Limits() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limitsJSON
}

// Close releases the tunnel; idempotent. The next List* call reconnects, so this is safe to call from
// onStop() without invalidating the handle.
func (s *FileSession) Close() error {
	s.reset()
	return nil
}

// withSession serializes one network call: it connects when needed, records the activity timestamp and drops
// the tunnel after a non-application failure so the next call does not reuse a dead connection.
func (s *FileSession) withSession(timeout time.Duration, fn func(ctx context.Context, rs *clientcore.ReadSession) error) error {
	if s == nil {
		return errors.New("mobile: nil file session")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	rs, err := s.session(ctx)
	if err != nil {
		return err
	}
	if err := fn(ctx, rs); err != nil {
		var opErr *clientcore.FileOpError
		if !errors.As(err, &opErr) {
			// Transport/protocol failure (including a timeout): the request stream may be desynced.
			s.reset()
		}
		return err
	}
	return nil
}

// session returns the established read session, dialing one when there is none.
func (s *FileSession) session(ctx context.Context) (*clientcore.ReadSession, error) {
	closeEpoch := accountCloseEpoch()
	s.mu.Lock()
	if err := s.accountValidLocked(); err != nil {
		s.mu.Unlock()
		// Epoch invalidation may be observed before Logout's abort reached this handle; close any old
		// published tunnel now rather than leaving it usable through a previously returned rs.
		s.reset()
		return nil, err
	}
	if s.rs != nil {
		rs := s.rs
		s.lastUsed = time.Now()
		s.mu.Unlock()
		return rs, nil
	}
	opts := s.opts
	untrack := s.untrack
	if untrack == nil {
		// A previously closed handle is re-registered before dialing so Logout can still abort it.
		untrack = registerAccountSession(s)
		s.untrack = untrack
	}
	s.attempt++
	attempt := s.attempt
	if accountCloseEpoch() != closeEpoch {
		s.disabled = true
		s.accountErr = errAccountSessionClosed
		s.untrack = nil
		s.attempt++
		s.mu.Unlock()
		untrack()
		return nil, errAccountSessionClosed
	}
	s.mu.Unlock()

	coreOpts, err := fileTunnelOptions(opts.ControlPlane, opts.Token, opts.DeviceID, opts.AccessKey,
		opts.SecurityPassword, opts.RelayHint, opts.DirectDialBudgetMs)
	if err != nil {
		s.finishAttempt(attempt, untrack)
		return nil, err
	}
	// The identity/admission setup above can take enough time for Logout or an account switch to land.
	if err := s.attemptValid(attempt); err != nil {
		s.finishAttempt(attempt, untrack)
		return nil, err
	}

	// ANDROID-P1-05: browsing shares the upload/download opener, so one rotated Access Key is refreshed and
	// retried at most once per tunnel instead of every page failing until the app restarts.
	tunnel, err := openTunnel(ctx, coreOpts, opts.KeyRefresher)
	// Always re-check after dialing, including an opener error: Logout may have been the reason the dial
	// failed, and the epoch error is the actionable result for a handle that must not be retried.
	if verr := s.attemptValid(attempt); verr != nil {
		if tunnel != nil {
			tunnel.Close()
		}
		s.finishAttempt(attempt, untrack)
		return nil, verr
	}
	if err != nil {
		s.finishAttempt(attempt, untrack)
		return nil, fmt.Errorf("mobile: open session: %w", err)
	}
	// Announce both file.ro and file.rw: one page can browse a root and then create/rename/delete inside it.
	// A stage-2 agent simply answers with read capabilities only, so this stays backward compatible.
	rs, err := openBrowseFileSession(tunnel.Conn, 0)
	if err != nil {
		tunnel.Close()
		s.finishAttempt(attempt, untrack)
		return nil, fmt.Errorf("mobile: file handshake: %w", err)
	}
	unregister := clientcore.RegisterFileSession(tunnel.Conn)
	limits := rs.Limits()

	stop := make(chan struct{})
	s.mu.Lock()
	// Publication is the decisive fence: abort()/Close()/epoch invalidation may have run while the file
	// handshake was blocked. In that case neither rs nor tunnel becomes visible to this handle.
	var verr error
	if s.attempt != attempt {
		verr = errFileSessionSuperseded
	} else {
		verr = s.accountValidLocked()
	}
	if verr != nil {
		if s.attempt == attempt {
			s.untrack = nil
			s.attempt++
		}
		s.mu.Unlock()
		unregister()
		tunnel.Close()
		untrack()
		return nil, verr
	}
	s.tunnel = tunnel
	s.rs = rs
	s.unregister = unregister
	s.idleStop = stop
	s.route = tunnel.Route
	s.limitsJSON = limitsViewJSON(&limits)
	s.lastUsed = time.Now()
	s.untrack = untrack
	s.mu.Unlock()

	go s.watchIdle(stop)
	return rs, nil
}

// attemptValid rechecks both the account epoch and Close()/reset generation without holding s.mu
// while calling into goclient. It latches epoch failures; a plain Close only supersedes this attempt.
func (s *FileSession) attemptValid(attempt uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attempt != attempt {
		if s.disabled && s.accountErr != nil {
			return s.accountErr
		}
		if s.disabled {
			return errAccountSessionClosed
		}
		return errFileSessionSuperseded
	}
	return s.accountValidLocked()
}

// finishAttempt releases the current attempt's registry reference after a pre-publication failure.
// A newer attempt may already own s.untrack; it must not be cleared by this stale attempt.
func (s *FileSession) finishAttempt(attempt uint64, untrack func()) {
	s.mu.Lock()
	current := s.attempt == attempt
	if current {
		s.untrack = nil
		s.attempt++
	}
	s.mu.Unlock()
	if current && untrack != nil {
		untrack()
	}
}

// watchIdle closes the tunnel after fileSessionIdleTimeout without a call. The session is not marked closed:
// the next List* call dials again, which is what Android needs when the user comes back to the page.
func (s *FileSession) watchIdle(stop chan struct{}) {
	t := time.NewTicker(fileSessionIdleCheck)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.mu.Lock()
			idle := time.Since(s.lastUsed)
			s.mu.Unlock()
			if idle >= fileSessionIdleTimeout {
				s.reset()
				return
			}
		}
	}
}

// reset tears down the current tunnel (idempotent). Closing idleStop stops the watcher; the watcher closing
// its own channel is fine because it returns right after.
func (s *FileSession) reset() {
	s.mu.Lock()
	tunnel, unreg, stop, untrack := s.tunnel, s.unregister, s.idleStop, s.untrack
	s.tunnel, s.rs, s.unregister, s.idleStop, s.untrack = nil, nil, nil, nil, nil
	// Invalidate a dial/handshake still in flight. It closes its own new tunnel at the next fence.
	s.attempt++
	s.route, s.limitsJSON = "", ""
	s.mu.Unlock()

	if stop != nil {
		close(stop)
	}
	if untrack != nil {
		untrack()
	}
	if unreg != nil {
		unreg()
	}
	if tunnel != nil {
		tunnel.Close()
	}
}

// abort is the account-wide cancel used by Logout: disable the handle for good and drop the tunnel.
func (s *FileSession) abort() {
	s.mu.Lock()
	s.disabled = true
	s.mu.Unlock()
	s.reset()
}

// doneCh: abort is synchronous for a browse handle (no transfer goroutine of its own).
func (s *FileSession) doneCh() <-chan struct{} { return closedChan }

// ===== JSON views (draft §5) =====

type rootsView struct {
	Version int        `json:"version"`
	Roots   []rootView `json:"roots"`
}

type rootView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Writable bool   `json:"writable"` // true = uploads/mkdir/rename/delete allowed inside this root
}

type dirView struct {
	Version    int         `json:"version"`
	RootID     string      `json:"rootId"`
	Path       string      `json:"path"`
	Entries    []entryView `json:"entries"`
	NextCursor string      `json:"nextCursor"`
	Truncated  bool        `json:"truncated"`
	// Writable tells Android whether this directory accepts uploads/mkdir/rename/delete; Hidden is the number
	// of entries the agent's exclusion list removed from this listing (the other filters are not counted).
	Writable bool   `json:"writable"`
	Hidden   uint32 `json:"hidden"`
}

type entryView struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	Mtime int64  `json:"mtime"` // Unix seconds
	// Writable is true when the entry's location accepts writes; only meaningful for directories.
	Writable bool `json:"writable"`
}

// rootKind maps the agent's root id onto the kind enum Android renders icons for. The agent does not
// distinguish kinds today, so only the well-known home root is named; everything else is "custom".
func rootKind(rootID string) string {
	if rootID == "home" {
		return "home"
	}
	return "custom"
}

// sortKey maps the Android sort options onto the agent's sort keys. desc is ignored for name because the
// listing contract keeps names ascending (directories still first).
func sortKey(sortBy string, desc bool) string {
	switch strings.ToLower(strings.TrimSpace(sortBy)) {
	case "mtime":
		if desc {
			return "mtime_desc"
		}
		return "mtime"
	case "size":
		if desc {
			return "size_desc"
		}
		return "size"
	default:
		return "name"
	}
}

// encodeCursor turns an offset into an opaque nextCursor. Android must treat it as a black box, which leaves
// the agent free to switch to name/inode based cursors without an AAR change.
func encodeCursor(offset uint32) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cursorPrefix + strconv.FormatUint(uint64(offset), 10)))
}

// decodeCursor reverses encodeCursor; "" is the first page and anything malformed is an error rather than a
// silent restart (a silent restart would duplicate rows the user already saw).
func decodeCursor(cursor string) (uint32, error) {
	if cursor == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || !strings.HasPrefix(string(raw), cursorPrefix) {
		return 0, errors.New("mobile: 无效的翻页游标")
	}
	n, err := strconv.ParseUint(string(raw)[len(cursorPrefix):], 10, 32)
	if err != nil {
		return 0, errors.New("mobile: 无效的翻页游标")
	}
	return uint32(n), nil
}
