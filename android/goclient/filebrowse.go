// filebrowse.go: the M2 read-only browse surface (阶段 2), a gomobile-friendly wrapper over the
// agent module's mobile.FileSession. Like filetransfer.go it exists so the app still ships exactly
// ONE gomobile AAR: the exported signatures below only use goclient types and primitives (gomobile
// cannot bind another package's structs), while the mobile handle stays a private field.
//
// API shape: JSON strings, opaque
// cursor, and one handle per browse page that dials on demand (60s idle auto-reconnect in Go).
package goclient

import (
	"context"
	"errors"
	"sync"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/agent/mobile"
)

// FileSessionOptions configures one browse tunnel. Empty fields fall back to this client's own
// control-plane address/token/Access Key when using NewFileSessionForDevice.
type FileSessionOptions struct {
	ControlPlane       string
	Token              string
	DeviceID           string // TARGET device code, not this phone
	AccessKey          string
	SecurityPassword   string
	RelayHint          string
	DirectDialBudgetMs int32
}

// FileSession is one browse tunnel bound to one target device. Every List* call blocks, connects
// on demand and returns a JSON document; a session idle for 60s is closed by Go and transparently
// reopened by the next call, so Close() from onStop() does not invalidate the handle.
//
// lastErrorCode carries the agent's structured code (ERR_FILE_* enum values) for the most recent
// call: gomobile only maps a Go error to an Exception message, so Kotlin reads the numeric code
// back through LastErrorCode() after catching a failure.
type FileSession struct {
	inner *mobile.FileSession
	// stateMu serializes lastErrorCode/blocked across concurrent browse calls.
	stateMu       sync.Mutex
	lastErrorCode int32
	// blocked is set when the account epoch becomes invalid; every call then fails without dialing.
	blocked error
	// guard re-checks the account epoch around each call (ANDROID-P1-06): a Logout that happens while an
	// Access Key refresh / dial is in flight must disable this handle instead of letting it connect later.
	guard func() error
}

// NewFileSession creates a browse handle from explicit admission fields.
func (c *Client) NewFileSession(opts *FileSessionOptions) *FileSession {
	epoch, epochErr := c.accountEpoch()
	return c.newFileSession(opts, epoch, epochErr)
}

func (c *Client) newFileSession(opts *FileSessionOptions, epoch uint64, epochErr error) *FileSession {
	o := &mobile.FileSessionOptions{}
	if opts != nil {
		o.ControlPlane = opts.ControlPlane
		o.Token = opts.Token
		o.DeviceID = opts.DeviceID
		o.AccessKey = opts.AccessKey
		o.SecurityPassword = opts.SecurityPassword
		o.RelayHint = opts.RelayHint
		o.DirectDialBudgetMs = opts.DirectDialBudgetMs
	}
	// ANDROID-P1-05: browsing refreshes a rotated Access Key on rejection exactly like transfers do.
	o.KeyRefresher = c
	guard := func() error {
		if epochErr != nil {
			return epochErr
		}
		return c.epochValid(epoch)
	}
	// The same guard runs inside mobile while holding its publication lock, closing the dial→publish
	// race that a wrapper-only post-call check cannot prevent.
	o.AccountGuard = guard
	fs := &FileSession{inner: mobile.NewFileSession(o), guard: guard}
	if epochErr != nil {
		fs.blocked = epochErr
	}
	return fs
}

// NewFileSessionForDevice builds a browse handle for deviceID with this client's control-plane
// address, login token and Access Key (resolved through the expiry-aware cache: a Key left over from
// before an agent rotation is re-fetched instead of failing every page until the app restarts).
//
// It may perform one CP round-trip, so call it from a background thread, not the UI thread.
func (c *Client) NewFileSessionForDevice(deviceID string) *FileSession {
	epoch, epochErr := c.accountEpoch()
	if epochErr != nil {
		return &FileSession{blocked: epochErr, guard: func() error { return epochErr }}
	}
	c.mu.Lock()
	controlPlane := c.cfg.ControlPlane
	token := c.cfg.Token
	c.mu.Unlock()

	keyCtx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	accessKey := c.resolveAccessKey(keyCtx, deviceID)
	cancel()
	// Construct with the ORIGINAL epoch: if logout happened during Key resolution, mobile rejects
	// before registration/dial and the late handle is never added to the new account's registry.
	fs := c.newFileSession(&FileSessionOptions{
		ControlPlane: controlPlane,
		Token:        token,
		DeviceID:     deviceID,
		AccessKey:    accessKey,
		// Same P2P budget as forwards, otherwise browsing falls back to the relay.
		DirectDialBudgetMs: directDialBudgetMs,
	}, epoch, epochErr)
	// The Access Key refresh above may take long enough for Logout to run; re-check before handout.
	if verr := c.epochValid(epoch); verr != nil {
		fs.inner.Close()
		return &FileSession{blocked: verr, guard: fs.guard}
	}
	return fs
}

// Connect establishes the tunnel and completes the file handshake (≤15s); no-op when connected.
func (s *FileSession) Connect() error {
	if err := s.beforeCall(); err != nil {
		return s.record(err)
	}
	return s.record(s.inner.Connect())
}

// ListRootsJSON returns {"version":1,"roots":[{"id","name","kind","writable"}]}. Only roots with
// writable=true are upload targets; browsing is allowed in every advertised root.
func (s *FileSession) ListRootsJSON() (string, error) {
	if err := s.beforeCall(); err != nil {
		return "", s.record(err)
	}
	out, err := s.inner.ListRootsJSON()
	return out, s.record(err)
}

// ListDirJSON lists one directory page (≤20s). path is relative to the root ("" = the root itself);
// cursor must be the previous nextCursor verbatim ("" = first page, no more pages when nextCursor is
// ""); sortBy is "name"/"mtime"/"size" (desc only affects mtime/size, name is always ascending).
func (s *FileSession) ListDirJSON(rootID, path, cursor, sortBy string, desc bool, limit int32) (string, error) {
	if err := s.beforeCall(); err != nil {
		return "", s.record(err)
	}
	out, err := s.inner.ListDirJSON(rootID, path, cursor, sortBy, desc, limit)
	return out, s.record(err)
}

// Route returns "direct"/"self"/"official"; empty while not connected.
func (s *FileSession) Route() string {
	if s.beforeCall() != nil {
		return ""
	}
	return s.inner.Route()
}

// Limits returns the file handshake snapshot as JSON ("" while not connected); Android gates the
// browse entry on capabilities containing file.ro or file.rw.
func (s *FileSession) Limits() string {
	if s.beforeCall() != nil {
		return ""
	}
	return s.inner.Limits()
}

// beforeCall rejects work after Logout/account switch, before argument validation or any dialing.
func (s *FileSession) beforeCall() error {
	if s.inner == nil {
		s.stateMu.Lock()
		blocked := s.blocked
		s.stateMu.Unlock()
		if blocked != nil {
			return blocked
		}
		return errAccountChanged
	}
	s.stateMu.Lock()
	blocked := s.blocked
	guard := s.guard
	s.stateMu.Unlock()
	if blocked != nil {
		return blocked
	}
	if guard != nil {
		if err := guard(); err != nil {
			s.stateMu.Lock()
			s.blocked = err
			s.stateMu.Unlock()
			// Do not call record/guard recursively; mobile latches the same failure and closes any
			// in-flight tunnel at its publication checkpoint.
			_ = s.inner.Close()
			return err
		}
	}
	return nil
}

// Close releases the tunnel (idempotent); the next List* call reconnects.
func (s *FileSession) Close() error {
	if s.inner == nil {
		return nil
	}
	// Close is cleanup, not work: an already-invalid epoch must not turn idempotent teardown into an error.
	err := s.inner.Close()
	s.stateMu.Lock()
	s.lastErrorCode = 0
	s.stateMu.Unlock()
	return err
}

// LastErrorCode returns the ERR_FILE_* code of the most recent failure (0 = success or a
// transport/local failure whose code is unknown; show the Exception message in that case).
func (s *FileSession) LastErrorCode() int32 {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.lastErrorCode
}

// record stores the structured code of err for LastErrorCode and returns err unchanged.
func (s *FileSession) record(err error) error {
	// A call that started before Logout may have dialed with the old account. Once the epoch is stale the handle
	// is closed and every later call fails, so the old account cannot keep browsing.
	if s.guard != nil {
		if gerr := s.guard(); gerr != nil {
			s.stateMu.Lock()
			s.blocked = gerr
			s.stateMu.Unlock()
			if s.inner != nil {
				s.inner.Close()
			}
			if err == nil || !errors.Is(err, gerr) {
				err = gerr
			}
		}
	}
	code := int32(0)
	var opErr *clientcore.FileOpError
	if err != nil && errors.As(err, &opErr) {
		code = int32(opErr.Code)
	}
	s.stateMu.Lock()
	s.lastErrorCode = code
	s.stateMu.Unlock()
	return err
}
