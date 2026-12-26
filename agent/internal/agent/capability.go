// capability.go enforces the CP-issued per-session capability on the controlled end (AGENT-P1-01).
//
// The Agent authorizes a data connection by an opaque capability ID that the controller echoes after the Noise
// handshake. The capability itself (controller key, kind, forward target, route, expiry, auth version) always
// comes from the authenticated control connection; a controller can never supply or override those fields.
//
// Ledger stages:
//   - pending:  issued by the CP, not yet used by a data connection;
//   - active:   consumed by one live data connection (a same-peer reconnect may reuse it after release,
//     without extending the original expiry);
//   - tombstone: consumed/expired/revoked IDs are remembered so a replay can never re-arm them.
package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

const (
	// CapabilityModeConnect is usable for a new data connection; CapabilityModeRenew only extends an
	// authorization that already exists.
	CapabilityModeConnect = "connect"
	CapabilityModeRenew   = "renew"

	// capabilityBindTimeout bounds the post-Noise SESSION_BIND read: a peer that completes Noise and then
	// stalls must not pin an accept handler forever.
	capabilityBindTimeout = 5 * time.Second
	// capabilityMaxEntries bounds the pending ledger (a CP flood must not grow memory without bound).
	capabilityMaxEntries = 512
	// capabilityTombstoneTTL keeps consumed IDs un-reusable for a while after they expire.
	capabilityTombstoneTTL = 10 * time.Minute
	// capabilityPeerModeTTL is how long a controller key stays in "capability mode". After the CP has issued at
	// least one capability for a controller, its data connections must present SESSION_BIND; falling back to the
	// legacy intro would let a revoked controller reconnect by simply omitting the bind frame. The window is
	// refreshed by every new capability/renew, so a normal CP keeps it permanently closed.
	capabilityPeerModeTTL = 24 * time.Hour
)

var (
	errCapabilityMissing     = errors.New("session capability missing, unknown or already consumed")
	errCapabilityExpired     = errors.New("session capability expired")
	errCapabilityPeer        = errors.New("session capability belongs to another controller key")
	errCapabilityRoute       = errors.New("session capability route mismatch")
	errCapabilityMode        = errors.New("renew capability cannot open a new connection")
	errCapabilityBusy        = errors.New("session capability is already in use by a live connection")
	errCapabilityFields      = errors.New("session capability is malformed")
	errCapabilityAuthVersion = errors.New("session capability authorization version is stale")
)

// capabilityCloseHook is one live connection bound to an authorization. A multiplex capability can be bound by
// several connections at once (the relay main connection and its background direct upgrade), so the hooks are a
// set and each binder detaches its own on return.
type capabilityCloseHook struct {
	fn func()
}

type capabilityEntry struct {
	cap   *pb.SessionCapability
	inUse bool
	hooks map[*capabilityCloseHook]struct{}
}

// capabilityLedger is the pending/active/tombstone set. All methods are safe for concurrent use.
type capabilityLedger struct {
	mu         sync.Mutex
	pending    map[string]*capabilityEntry
	active     map[string]*capabilityEntry
	tombstones map[string]time.Time
	// peerModes records controller keys that have received at least one CP-issued capability (hex key -> until).
	// While present, the legacy intro queue is disabled for that key (see requireBind).
	peerModes map[string]time.Time
	// authFloors is the highest revoked/observed authorization generation per device. It prevents a delayed or
	// replayed old SESSION_RENEW/PeerIntro from re-arming capabilities after an offline revoke.
	authFloors map[string]uint64
}

var capabilities = newCapabilityLedger()

func newCapabilityLedger() *capabilityLedger {
	return &capabilityLedger{
		pending:    make(map[string]*capabilityEntry),
		active:     make(map[string]*capabilityEntry),
		tombstones: make(map[string]time.Time),
		peerModes:  make(map[string]time.Time),
		authFloors: make(map[string]uint64),
	}
}

// notePeerCapabilityLocked marks the controller key as capability-mode for the next capabilityPeerModeTTL.
func (l *capabilityLedger) notePeerCapabilityLocked(peer []byte, now time.Time) {
	if len(peer) == 0 {
		return
	}
	l.peerModes[hex.EncodeToString(peer)] = now.Add(capabilityPeerModeTTL)
}

// legacyDisabled reports whether this controller key has used capabilities recently enough that it must never
// fall back to the legacy intro path.
func (l *capabilityLedger) legacyDisabled(peer []byte, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	if len(peer) == 0 {
		return false
	}
	until, ok := l.peerModes[hex.EncodeToString(peer)]
	return ok && now.Before(until)
}

// requireBind reports whether a data connection from peer must carry SESSION_BIND before it can be authorized.
func (l *capabilityLedger) requireBind(peer []byte) bool {
	return l.hasAuthorizationForPeer(peer) || l.legacyDisabled(peer, time.Now())
}

// record stores a CP-issued capability. A connect capability is one-shot; a renew capability may only update an
// authorization that already exists and can never create a usable pending entry.
func (l *capabilityLedger) record(c *pb.SessionCapability) bool {
	if c == nil || c.GetCapabilityId() == "" || c.GetAuditSessionId() == "" || len(c.GetControllerPublicKey()) == 0 {
		return false
	}
	if c.GetMode() != CapabilityModeConnect && c.GetMode() != CapabilityModeRenew {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneLocked(now)
	if c.GetAuthVersion() < l.authFloors[c.GetDeviceId()] {
		return false
	}
	id := c.GetCapabilityId()
	existing := l.pending[id]
	if existing == nil {
		existing = l.active[id]
	}
	if c.GetMode() == CapabilityModeRenew {
		// Renew-only: extend the same authorized session. It must never create a new authorization and must not
		// silently move it to another session/device/key.
		if existing == nil {
			return false
		}
		if existing.cap.GetAuditSessionId() != c.GetAuditSessionId() ||
			existing.cap.GetDeviceId() != c.GetDeviceId() ||
			!bytes.Equal(existing.cap.GetControllerPublicKey(), c.GetControllerPublicKey()) {
			return false
		}
		if c.GetAuthVersion() < existing.cap.GetAuthVersion() {
			return false
		}
		existing.cap.ExpiresAt = c.GetExpiresAt()
		existing.cap.AuthVersion = c.GetAuthVersion()
		l.notePeerCapabilityLocked(c.GetControllerPublicKey(), now)
		return true
	}
	if existing != nil || l.tombstonedLocked(id) {
		return false
	}
	if c.GetExpiresAt() <= now.Unix() {
		return false // an already-expired authorization must never enter the ledger
	}
	if len(l.pending) >= capabilityMaxEntries {
		l.evictOldestPendingLocked()
	}
	l.pending[id] = &capabilityEntry{cap: proto.Clone(c).(*pb.SessionCapability)}
	l.notePeerCapabilityLocked(c.GetControllerPublicKey(), now)
	return true
}

// hasAuthorizationForPeer reports whether the CP authorized this controller key with a capability that is still
// valid (pending or already active). Only then is a SESSION_BIND frame required; an old CP issues none.
func (l *capabilityLedger) hasAuthorizationForPeer(peer []byte) bool {
	if len(peer) == 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneLocked(now)
	match := func(m map[string]*capabilityEntry) bool {
		for _, e := range m {
			if bytes.Equal(e.cap.GetControllerPublicKey(), peer) && e.cap.GetExpiresAt() > now.Unix() {
				return true
			}
		}
		return false
	}
	return match(l.pending) || match(l.active)
}

// consume validates and moves a capability into the active stage. A concurrent/repeated bind of the same ID is
// rejected while the first connection is live; a released same-peer reconnect may reuse it but never extends the
// original expiry.
func (l *capabilityLedger) consume(id string, peer []byte, route string) (*pb.SessionCapability, error) {
	if id == "" {
		return nil, errCapabilityMissing
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneLocked(now)
	if e := l.pending[id]; e != nil {
		if err := validateCapabilityLocked(l, e, peer, route, now); err != nil {
			if errors.Is(err, errCapabilityExpired) {
				delete(l.pending, id)
				l.tombstones[id] = now
			}
			return nil, err
		}
		delete(l.pending, id)
		if e.cap.GetMultiplex() {
			// A multiplex authorization is reusable: the main connection may be rebuilt or upgraded while it
			// stays active, and every OPEN is re-checked separately (see authorizeMuxOpen).
			e.inUse = false
			l.active[id] = e
			return proto.Clone(e.cap).(*pb.SessionCapability), nil
		}
		e.inUse = true
		l.active[id] = e
		return proto.Clone(e.cap).(*pb.SessionCapability), nil
	}
	if e := l.active[id]; e != nil {
		if err := validateCapabilityLocked(l, e, peer, route, now); err != nil {
			return nil, err
		}
		if e.cap.GetMultiplex() {
			return proto.Clone(e.cap).(*pb.SessionCapability), nil
		}
		if e.inUse {
			return nil, errCapabilityBusy
		}
		e.inUse = true
		return proto.Clone(e.cap).(*pb.SessionCapability), nil
	}
	return nil, errCapabilityMissing
}

// validateCapabilityLocked checks the CP-authored scope against this connection.
func validateCapabilityLocked(l *capabilityLedger, e *capabilityEntry, peer []byte, route string, now time.Time) error {
	c := e.cap
	if c.GetMode() != CapabilityModeConnect {
		return errCapabilityMode
	}
	if c.GetExpiresAt() <= now.Unix() {
		return errCapabilityExpired
	}
	if c.GetAuthVersion() < l.authFloors[c.GetDeviceId()] {
		return errCapabilityAuthVersion
	}
	if len(peer) == 0 || !bytes.Equal(c.GetControllerPublicKey(), peer) {
		return errCapabilityPeer
	}
	// A multiplex main connection may migrate from the relay to a direct path (background upgrade), so the
	// route is not part of its authorization. Every other capability stays bound to its own route.
	if !c.GetMultiplex() && c.GetRoute() != "" && route != "" && c.GetRoute() != route {
		return errCapabilityRoute
	}
	return nil
}

// authorizeMuxOpen re-checks a multiplex authorization for one OPEN frame. Unlike consume it never takes
// ownership: the authorization is shared by every substream of the main connection, but each OPEN must present
// the exact ID and still be unexpired, unrevoked and bound to this controller key.
func (l *capabilityLedger) authorizeMuxOpen(id string, peer []byte) (*pb.SessionCapability, error) {
	if id == "" {
		return nil, errCapabilityMissing
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneLocked(now)
	e := l.pending[id]
	if e == nil {
		e = l.active[id]
	}
	if e == nil || !e.cap.GetMultiplex() {
		return nil, errCapabilityMissing
	}
	if err := validateCapabilityLocked(l, e, peer, "", now); err != nil {
		return nil, err
	}
	return proto.Clone(e.cap).(*pb.SessionCapability), nil
}

// attachClose records how to tear down a live connection bound to this capability (used by revocation). The
// returned function removes just this hook; a multiplex authorization may have several live connections.
func (l *capabilityLedger) attachClose(id string, fn func()) func() {
	noop := func() {}
	if id == "" || fn == nil {
		return noop
	}
	hook := &capabilityCloseHook{fn: fn}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.active[id]
	if e == nil {
		return noop
	}
	if e.hooks == nil {
		e.hooks = map[*capabilityCloseHook]struct{}{}
	}
	e.hooks[hook] = struct{}{}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if e := l.active[id]; e != nil {
			delete(e.hooks, hook)
		}
	}
}

// peersForDevice returns the unique controller keys holding an authorization for the device at or below version.
// Collected before a revoke so the legacy intro queue and expected-key set can be cleared for the same peers.
func (l *capabilityLedger) peersForDevice(deviceID string, version uint64) [][]byte {
	return l.peersWhere(func(c *pb.SessionCapability) bool { return c.GetDeviceId() == deviceID }, version)
}

// peersForSession is peersForDevice for an audit session.
func (l *capabilityLedger) peersForSession(auditSessionID string, version uint64) [][]byte {
	return l.peersWhere(func(c *pb.SessionCapability) bool { return c.GetAuditSessionId() == auditSessionID }, version)
}

func (l *capabilityLedger) peersWhere(pred func(*pb.SessionCapability) bool, version uint64) [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	seen := make(map[string]bool)
	var out [][]byte
	collect := func(m map[string]*capabilityEntry) {
		for _, e := range m {
			if !pred(e.cap) || e.cap.GetAuthVersion() > version {
				continue
			}
			k := string(e.cap.GetControllerPublicKey())
			if len(k) == 0 || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, append([]byte(nil), e.cap.GetControllerPublicKey()...))
		}
	}
	collect(l.pending)
	collect(l.active)
	return out
}

// release marks the bound connection as no longer live. A one-shot entry stays active (with its original expiry)
// so a same-peer reconnect may reuse it, without ever extending the TTL. Revocation (not disconnect) is what
// removes the entry. Making it strictly single-use needs a matching CP-side renew-on-reconnect change.
func (l *capabilityLedger) release(id string) {
	if id == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if e := l.active[id]; e != nil {
		if e.cap.GetMultiplex() {
			l.pruneLocked(now)
			return
		}
		e.inUse = false
		e.hooks = nil
		if e.cap.GetExpiresAt() <= now.Unix() {
			delete(l.active, id)
			l.tombstones[id] = now
		}
	}
	l.pruneLocked(now)
}

// expiry returns the current absolute expiry for a live authorization.
func (l *capabilityLedger) expiry(id string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.active[id]; e != nil {
		return time.Unix(e.cap.GetExpiresAt(), 0), true
	}
	if e := l.pending[id]; e != nil {
		return time.Unix(e.cap.GetExpiresAt(), 0), true
	}
	return time.Time{}, false
}

// revokeDevice removes every authorization for a device (unbind/delete/ban) at or below version and closes live
// connections. Returns the number of invalidated authorizations.
func (l *capabilityLedger) revokeDevice(deviceID string, version uint64) int {
	if deviceID == "" {
		return 0
	}
	l.mu.Lock()
	if version > l.authFloors[deviceID] {
		l.authFloors[deviceID] = version
	}
	l.mu.Unlock()
	return l.revokeWhere(version, func(c *pb.SessionCapability) bool { return c.GetDeviceId() == deviceID })
}

// observeDeviceAuthVersion records the CP registration snapshot as a floor without revoking newer local state.
// It must never lower a floor learned from a later SESSION_REVOKE.
func (l *capabilityLedger) observeDeviceAuthVersion(deviceID string, version uint64) {
	if deviceID == "" {
		return
	}
	l.mu.Lock()
	if version > l.authFloors[deviceID] {
		l.authFloors[deviceID] = version
	}
	l.mu.Unlock()
}

func (l *capabilityLedger) deviceAuthFloor(deviceID string) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.authFloors[deviceID]
}

// revokeSession removes every authorization for an audit session at or below version and closes a live bound
// connection. Returns the number of invalidated authorizations.
func (l *capabilityLedger) revokeSession(auditSessionID string, version uint64) int {
	if auditSessionID == "" {
		return 0
	}
	return l.revokeWhere(version, func(c *pb.SessionCapability) bool { return c.GetAuditSessionId() == auditSessionID })
}

// revokeWhere removes pending/active authorizations matching pred whose version is at or below version,
// tombstones their IDs and closes live connections outside the lock.
func (l *capabilityLedger) revokeWhere(version uint64, pred func(*pb.SessionCapability) bool) int {
	var closes []func()
	l.mu.Lock()
	now := time.Now()
	for id, e := range l.pending {
		if pred(e.cap) && e.cap.GetAuthVersion() <= version {
			delete(l.pending, id)
			l.tombstones[id] = now
		}
	}
	for id, e := range l.active {
		if pred(e.cap) && e.cap.GetAuthVersion() <= version {
			delete(l.active, id)
			l.tombstones[id] = now
			for hook := range e.hooks {
				closes = append(closes, hook.fn)
			}
			e.hooks = nil
		}
	}
	l.mu.Unlock()
	for _, fn := range closes {
		fn()
	}
	return len(closes)
}

// pruneLocked drops expired authorizations and old tombstones. The caller holds l.mu.
func (l *capabilityLedger) pruneLocked(now time.Time) {
	for id, e := range l.pending {
		if e.cap.GetExpiresAt() <= now.Unix() {
			delete(l.pending, id)
			l.tombstones[id] = now
		}
	}
	for id, e := range l.active {
		if e.cap.GetExpiresAt() <= now.Unix() && !e.inUse {
			delete(l.active, id)
			l.tombstones[id] = now
		}
	}
	for id, at := range l.tombstones {
		if now.Sub(at) > capabilityTombstoneTTL {
			delete(l.tombstones, id)
		}
	}
	for peer, until := range l.peerModes {
		if !now.Before(until) {
			delete(l.peerModes, peer)
		}
	}
}

func (l *capabilityLedger) tombstonedLocked(id string) bool {
	_, ok := l.tombstones[id]
	return ok
}

func (l *capabilityLedger) evictOldestPendingLocked() {
	var oldestID string
	var oldest int64
	for id, e := range l.pending {
		if oldestID == "" || e.cap.GetIssuedAt() < oldest {
			oldestID, oldest = id, e.cap.GetIssuedAt()
		}
	}
	if oldestID != "" {
		delete(l.pending, oldestID)
	}
}

// capabilityIntro converts a consumed capability into the per-connection context used by the forwarding paths.
// The CP-authored fields win over anything the controller sent.
func capabilityIntro(c *pb.SessionCapability) *peerIntroContext {
	if c == nil {
		return nil
	}
	return &peerIntroContext{
		auditSession:  c.GetAuditSessionId(),
		forwardTarget: c.GetForwardTarget(),
		sessionKind:   c.GetSessionKind(),
		multiplex:     c.GetMultiplex(),
		at:            time.Now(),
		capabilityID:  c.GetCapabilityId(),
	}
}

// readSessionBind reads the first post-Noise frame and requires it to be a SESSION_BIND.
func readSessionBind(conn *transport.SecureConn) (string, error) {
	clear := conn.SetReadDeadline(capabilityBindTimeout)
	defer clear()
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return "", fmt.Errorf("read SESSION_BIND: %w", err)
	}
	if env.Type != pb.MessageType_SESSION_BIND {
		return "", fmt.Errorf("expected SESSION_BIND, got %s", env.Type)
	}
	var bind pb.SessionBind
	if err := proto.Unmarshal(env.Payload, &bind); err != nil {
		return "", fmt.Errorf("decode SESSION_BIND: %w", err)
	}
	if bind.GetCapabilityId() == "" {
		return "", errCapabilityFields
	}
	return bind.GetCapabilityId(), nil
}

// watchCapability closes the connection when the authorization expires, re-arming if a renew moved the expiry
// forward in the meantime. The returned stop function ends the watch (call it when the connection returns).
func watchCapability(id string, closeFn func()) func() {
	done := make(chan struct{})
	go func() {
		for {
			exp, ok := capabilities.expiry(id)
			if !ok {
				return
			}
			remaining := time.Until(exp)
			if remaining <= 0 {
				log.Info("session capability expired, closing data connection",
					zap.String("capability_ref", capabilityRef(id)))
				closeFn()
				return
			}
			timer := time.NewTimer(remaining)
			select {
			case <-done:
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

// tunnelIntroForConn resolves the authorization for one accepted data connection. Once a controller key has been
// seen with a CP-issued capability, SESSION_BIND is MANDATORY for it: a missing/revoked capability is rejected and
// must never fall back to the legacy intro queue (otherwise revocation is bypassed by simply omitting the bind).
// Only a controller that has never used a capability may use the legacy intro path (old CP).
func tunnelIntroForConn(conn *transport.SecureConn, peer []byte, route string) (*peerIntroContext, error) {
	if capabilities.requireBind(peer) {
		id, err := readSessionBind(conn)
		if err != nil {
			return nil, err
		}
		c, err := capabilities.consume(id, peer, route)
		if err != nil {
			return nil, err
		}
		return capabilityIntro(c), nil
	}
	return authorizedPeerIntro(peer, conn.RemoteAddr().String()), nil
}

// rejectCapability refuses a data connection whose capability is missing/expired/revoked/mismatched, with a
// structured error instead of a bare disconnect. It never falls through to sshd.
func rejectCapability(conn *transport.SecureConn, err error) {
	log.Warn("reject tunnel connection: session capability rejected", zap.Error(err))
	env := wire.NewEnvelope(pb.MessageType_SESSION_REJECT, &pb.SessionReject{
		ErrorCode:    pb.ErrorCode_ERR_ACCESS_DENIED,
		Error:        "session capability missing, expired, revoked or not bound to this connection; request a new session from the control plane",
		Capabilities: Capabilities(),
	})
	if werr := wire.WriteMessage(conn, env); werr != nil {
		log.Warn("write session capability reject failed", zap.Error(werr))
	}
}

// capabilityRef returns a short non-reversible tag so logs can correlate a capability without printing the ID.
func capabilityRef(id string) string {
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("vialync-agent-capability\x00" + id))
	return hex.EncodeToString(sum[:6])
}

// sessionRef returns a short non-reversible tag for an audit session id. Logs use it so an operator can
// correlate START/CLOSE/admission lines without exposing the id itself.
func sessionRef(session string) string {
	if session == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("vialync-agent-session\x00" + session))
	return hex.EncodeToString(sum[:6])
}
