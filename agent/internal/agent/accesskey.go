// accesskey.go managed-endpoint Access Key management (phase B).
//
// Responsibilities:
//   - generate/load/save the Access Key (plaintext stored only locally at ~/.vialync/access_key)
//   - report the key HASH to the CP (used for admission verification)
//   - additionally report the key PLAINTEXT (key_plain) for account-level cross-device backfill: the CP
//     encrypts it at rest and only ever returns it to a logged-in client already bound to the device. It is
//     NOT used for admission (that is the hash's job). This plaintext carrying is a deliberate tradeoff (P2-2),
//     not an oversight.
//   - periodic rotation (default 24h); the new Key overwrites the old one
//
// The Access Key is part of the "identification code + Key" admission layer: it only decides
// whether a connection is allowed. Data encryption is still guaranteed by Noise XX two-way
// authentication; the two are independent.

package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/keysig"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// keyAlphabet is lowercase letters + digits, excluding confusable characters (i/l/1, o/O/0) for
// easy dictation/entry.
// All lowercase avoids forcing the user to switch to uppercase when entering; the verifying side
// (CP) is case-insensitive, so legacy uppercase keys remain compatible.
const keyAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// accessKeyLen is the length of the generated Key (8 characters).
// 8 characters are chosen (32-char alphabet → 32^8 ≈ 1.1×10^12 ≈ 2^40) for entry friendliness:
// the user hands the other party an easy-to-enter code, while security depth is provided by
// account login + 5 failed-attempt lockout + default 24h rotation. 8 characters is enough to
// resist device-level brute-force attempts.
const accessKeyLen = 8

// replyTimeout is how long a synchronous request/reply RPC (reportKey etc.) waits for its reply
// envelope before giving up. Long enough to be robust on slow links, short enough to not block the
// key rotation loop indefinitely if the CP drops the reply (in which case the old Key stays valid).
const replyTimeout = 15 * time.Second

// maxKeyAge is the maximum age tolerated for the plaintext access_key file before the key is
// considered due for rotation. It is the default rotation window (24h), used as an independent
// fallback clock keyed to the file's own mtime (see keyFileExpiry / KeyExpiry). This mirrors the
// persist key_expires_at so the two clocks agree after a normal rotation.
const maxKeyAge = 24 * time.Hour

// accessKeyPath returns the local Access Key plaintext file path (<state>/access_key).
// Uses agentStateDir so the Windows service agent (LocalSystem) and the user CLI read the SAME file
// (%ProgramData%\vialync); a per-user home would split them exactly like the rotate-key channel.
func accessKeyPath() string {
	dir := agentStateDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "access_key")
}

// GenerateAccessKey generates a random Access Key (8 alphanumeric characters).
func GenerateAccessKey() string {
	b := make([]byte, accessKeyLen)
	for i := range b {
		// crypto/rand.Int draws a uniformly random index within [0, len(keyAlphabet)) using rejection
		// sampling, avoiding the modulo bias of b%len when len is not a power of two (P3-78). 31 is not a
		// power of two, so the old %-based mapping measurably over-represented the first few chars.
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyAlphabet))))
		if err != nil {
			continue // crypto/rand cannot fail on supported platforms; leaving a zero char is unreachable-ish
		}
		b[i] = keyAlphabet[n.Int64()]
	}
	return string(b)
}

// LoadOrCreateAccessKey loads an existing Key, or generates and saves one if it does not exist.
// Reading an existing Key also re-applies owner-only permissions, which migrates a legacy world-readable
// (0644) Key to 0600 / a private Windows DACL. A permission failure is returned instead of being ignored:
// a Key that cannot be locked down must not be treated as usable. A file that exists but cannot be read is
// also an error — it is never silently replaced by a freshly generated Key (P1-03).
func LoadOrCreateAccessKey() (string, error) {
	path := accessKeyPath()
	if path == "" {
		return "", os.ErrNotExist
	}
	data, err := os.ReadFile(path)
	if err == nil && len(data) > 0 {
		if lerr := lockdownAccessKeyFile(path); lerr != nil {
			return "", lerr
		}
		return string(data), nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	key := GenerateAccessKey()
	if err := SaveAccessKey(key); err != nil {
		return "", err
	}
	return key, nil
}

// SaveAccessKey saves the Access Key plaintext, atomically (temp + rename) so a crash mid-write
// never truncates/corrupts the key file. P2-50. The file is ALWAYS owner-only — 0600 on Unix, an explicit
// private DACL on Windows (chmod is a no-op there) — and a failure to apply that protection is returned
// as an error rather than silently leaving the Key readable by other local users (P1-03).
func SaveAccessKey(key string) error {
	path := accessKeyPath()
	if path == "" {
		return os.ErrNotExist
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".access-key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if _, err := tmp.WriteString(key); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return lockdownAccessKeyFile(path)
}

// protectAccessKeyFile is the file-protection seam. Production applies 0600 on Unix and a checked private DACL
// on Windows. Tests can inject a failure without modifying real DACLs; this is not real Windows ACL acceptance.
var protectAccessKeyFile = func(path string) error {
	if runtime.GOOS == "windows" {
		return transport.ProtectPrivateFileChecked(path)
	}
	return os.Chmod(path, 0600)
}

// lockdownAccessKeyFile enforces owner-only access on the plaintext Access Key: 0600 on Unix (this is also
// how a legacy 0644 install is migrated) and an explicit private DACL on Windows, where os.Chmod has no ACL
// effect. It returns an error when the protection could not be applied, so a Key that remains readable by
// other local users is never reported as successfully saved (P1-03).
func lockdownAccessKeyFile(path string) error {
	return protectAccessKeyFile(path)
}

// LoadAccessKey read-only loads an existing Access Key (returns an empty string if it does not
// exist; does not create one).
// Used by companion processes (e.g. the tray) to read the Key written by the core agent.
func LoadAccessKey() string {
	path := accessKeyPath()
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

// keyFileExpiry returns the expiry forced by the access_key file's own last-modification time:
// a file older than maxKeyAge (default 24h) is treated as overdue for rotation regardless of the
// persisted key_expires_at. This is an independent guard against a locally tampered key_expires_at:
// a user setting the config to a far-future time (e.g. the year 2200) cannot free the key from
// rotation, because the rotation clock still tracks the plaintext file's mtime. (Setting the access_key
// mtime far into the future is equally easy with `touch`; that is accepted here — see ReadAccessKey.)
// If the access_key file is absent (rotation not yet started), it reports no forced expiry.
func keyFileExpiry() (hasExpiry bool, expiresAt int64) {
	if st, err := os.Stat(accessKeyPath()); err == nil {
		return true, st.ModTime().Add(maxKeyAge).Unix()
	}
	return false, 0
}

// ReadAccessKey returns the current Access Key and treats the read as a freshness check: if the key
// has reached its persisted expiry OR its on-disk age, it is rotated (in-process, via the active
// client) or a rotation is requested from a running agent (from a separate companion process).
// Entry points that only need "the current key" (status / tray / connection setup) call this instead
// of LoadAccessKey/LoadOrCreateAccessKey and never reason about rotation themselves.
//
// Note on tamper-resistance: a local user who can edit the agent's config could set key_expires_at to
// a far-future time to suppress rotation — but they can equally read the plaintext access_key file, so
// rotation here is anti-exposure hygiene, not a security boundary against the device owner. The
// on-disk-age guard keeps a tampered expiry from disabling rotation entirely, but true expiry
// enforcement must live server-side on the Control Plane (which already receives the expiry on report).
func ReadAccessKey() string {
	// In-process (the daemon): rotate now if it is time.
	if cli := getActiveClient(); cli != nil {
		cli.ensureFreshAccessKey()
		key, _ := LoadOrCreateAccessKey()
		return key
	}
	// Separate companion process (status / tray): we cannot rotate (no CP connection), so signal the
	// running agent if the key looks due. The agent picks up ~/.vialync/rotate-key and handles it.
	if exp := companionKeyExpiry(0); exp.HasExpiry && exp.IsExpired {
		_ = RequestKeyRotation()
	}
	key, _ := LoadOrCreateAccessKey()
	return key
}

// KeyExpiryInfo describes the current Access Key's expiry state (read-only display for status/tray).
type KeyExpiryInfo struct {
	Policy    string // rotate_24h / one_time / empty
	ExpiresAt int64  // expiry time (Unix seconds); 0 when the policy is one_time or there is no rotation
	IsExpired bool   // the current time has reached/passed the expiry time
	HasExpiry bool   // whether rotation is configured (there is a valid expiry time)
}

// KeyExpiry reads the expiry info from the local config without any network interaction; it is safe for
// any process to call. The controlled-end agent persists KeyPolicy / KeyExpiresAt; scenarios without an
// expiry concept (e.g. the controlling end) return zero values.
func KeyExpiry(rotation time.Duration) KeyExpiryInfo {
	return keyExpiry(rotation, false)
}

// companionKeyExpiry is for unprivileged tray/CLI processes, which can repeatedly hit the same root-only
// config permission error while polling. The agent itself keeps the original every-call warning behavior.
func companionKeyExpiry(rotation time.Duration) KeyExpiryInfo {
	return keyExpiry(rotation, true)
}

func keyExpiry(rotation time.Duration, companion bool) KeyExpiryInfo {
	cfg, err := config.Load()
	if companion {
		if keyExpiryConfigError.ShouldLog(err) {
			log.Warn("load config failed", zap.Error(err))
		}
	} else if err != nil {
		log.Warn("load config failed", zap.Error(err))
	}
	if err != nil {
		cfg = config.Default()
	}
	info := KeyExpiryInfo{Policy: cfg.KeyPolicy}

	// Expiry = the later of the persisted deadline and the access_key file's own age deadline. The
	// on-disk age is an independent clock: even if key_expires_at was edited to a far-future value,
	// a key file older than maxKeyAge is still reported as due. This is what stops a locally-tweaked
	// config from silently making the key permanent.
	//
	// Exception: the one_time policy (P2-20) skips this mtime fallback. A one_time key is one-shot and
	// bounded by the CP-side short window (15 minutes); applying the "file mtime+24h" fallback would stretch
	// a brand-new one_time Key's wrong expiry far out to file+24h, masking the real expiry. And one_time
	// should never be rolled back by local config, so the fallback is kept only for rotation-style policies.
	if info.Policy != "one_time" {
		if hasFile, fileAt := keyFileExpiry(); hasFile {
			if fileAt > info.ExpiresAt {
				info.ExpiresAt = fileAt
			}
		}
	}

	if info.ExpiresAt > 0 {
		info.HasExpiry = true
		info.IsExpired = time.Now().Unix() >= info.ExpiresAt
	} else if rotation > 0 {
		// The config has no expiry yet, but the caller provides a rotation period (e.g. the agent's first
		// startup): infer it as now+period.
		info.HasExpiry = true
		info.ExpiresAt = time.Now().Add(rotation).Unix()
	}
	return info
}

// keyExpiryConfigError avoids flooding companion logs every time the tray polls key expiry. In Linux system
// mode an unprivileged desktop process can hit the same root-only config permission error every two seconds.
// Each distinct error is logged once; a successful load clears the state so a later recurrence is reported again.
var keyExpiryConfigError repeatedLoadErrorLogger

type repeatedLoadErrorLogger struct {
	mu   sync.Mutex
	last string
}

func (l *repeatedLoadErrorLogger) ShouldLog(err error) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err == nil {
		l.last = ""
		return false
	}
	msg := err.Error()
	if msg == l.last {
		return false
	}
	l.last = msg
	return true
}

// ensureFreshAccessKey is the unified "read-check on access" entry point (called by the agent process):
//   - if the current Key has rotation configured and is expired/expiring soon → rotate immediately and
//     persist the new expiry;
//   - otherwise do nothing. Concurrency-protected, so status/heartbeat/pre-connection call sites do not
//     trigger duplicate rotations.
//
// This replaces the fragile "socket only relies on an in-memory ticker, reconnection accumulates and
// resets" logic: the expiry is persisted to disk, so no form of disconnect/restart/reconnect rolls it
// back; when the time comes, the next read (or heartbeat) triggers it.
// Returns whether a rotation was performed (for the caller to log).
func (c *Client) ensureFreshAccessKey() bool {
	c.rotateMu.Lock()
	defer c.rotateMu.Unlock()

	if c.rotation <= 0 {
		return false // one_time or no rotation: do not auto-rotate
	}

	info := KeyExpiry(0)
	if info.HasExpiry && !info.IsExpired {
		return false // not yet due, no rotation needed
	}

	// Expired (or the config has not recorded an expiry yet and startup inference says it is due): rotate once.
	if err := c.rotateAccessKey(); err != nil {
		log.Warn("access key rotation (ensure fresh) failed", zap.Error(err))
		return false
	}
	// Persist the new expiry: now + rotation. rotation<=0 has already been rejected above. Persisted via
	// persistKeyExpiry (config.Update, P2-19) so concurrent writes are serialized and key_expires_at is
	// not lost to an overlapping policy push.
	c.keyExpiresAt = time.Now().Add(c.rotation).Unix()
	c.persistKeyExpiry()
	log.Info("access key rotated (ensure fresh)",
		zap.String("policy", c.keyPolicy),
		zap.Int64("expires_at", c.keyExpiresAt),
	)
	return true
}

// sha256Hex computes the SHA-256 hex digest (consistent with the CP side).
func sha256Hex(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

// registerWaiter registers a one-shot reply waiter for the given expected reply type against the
// connection dispatcher (messageLoop). It returns a channel that messageLoop will deliver the matching
// reply envelope to. The key is a single reply type; concurrent synchronous RPCs of the same type are
// disallowed (the map holds one waiter per type, see waiters). Callers unregister/consume via requestReply.
func (c *Client) registerWaiter(want pb.MessageType) chan *pb.Envelope {
	ch := make(chan *pb.Envelope, 1)
	c.replyMu.Lock()
	c.waiters[want] = ch
	c.replyMu.Unlock()
	return ch
}

// requestReply performs a synchronous request/response RPC against the CP without racing messageLoop.
// It writes req of the given type, registers a one-shot waiter for the expected reply type, then blocks
// until the reply is delivered (or a reply timeout elapses) and removes the waiter. Because messageLoop
// owns the single reader on c.conn, the reply is only ever read and routed by messageLoop via deliverReplies;
// this goroutine never calls wire.ReadMessage directly. It is safe to call from any goroutine once the
// message loop has started (ReplyTimeout guards against a stale waiter if the reply never arrives).
func (c *Client) requestReply(reqType pb.MessageType, req proto.Message, want pb.MessageType) (*pb.Envelope, error) {
	ch := c.registerWaiter(want)
	defer func() {
		c.replyMu.Lock()
		delete(c.waiters, want)
		c.replyMu.Unlock()
	}()
	if err := c.send(reqType, req); err != nil {
		return nil, err
	}
	select {
	case env := <-ch:
		if env == nil {
			return nil, fmt.Errorf("reply channel closed")
		}
		return env, nil
	case <-time.After(replyTimeout):
		return nil, fmt.Errorf("reply timeout waiting for %s", want)
	}
}

// reportKey reports the hash of the given Key to the CP (stage-B admission), i.e. "submits the
// authoritative Key to the CP". Only success (an ACK received) counts as committed; on failure the CP
// still holds the old Key.
// Uses the request/reply dispatcher so the synchronous KEY_REPORT_ACK read does not steal frames from
// messageLoop (which owns the single reader on the conn), fixing the rotateAccessKey race where the ACK
// was consumed by messageLoop and the local new Key was never persisted.
func (c *Client) reportKey(key string) error {
	req := &pb.KeyReport{
		DeviceId:  c.deviceID,
		KeyHash:   sha256Hex(strings.ToLower(key)),
		Policy:    c.keyPolicy,
		ExpiresAt: c.keyExpiresAt,
	}
	// PRIVATE-P1-05 B3: publish the X25519 delivery public key and stop sending the plaintext. A device that cannot
	// provision its delivery key reports HASH ONLY: cross-device fetch then fails explicitly instead of silently
	// downgrading the key to plaintext in the CP database.
	if pub := c.deliveryPubkey(); len(pub) > 0 {
		req.DeliveryPubkey = pub
	}
	c.signKeyReport(req)
	env, err := c.requestReply(pb.MessageType_KEY_REPORT, req, pb.MessageType_KEY_REPORT_ACK)
	if err != nil {
		return err
	}

	var ack pb.KeyReportAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return err
	}
	if !ack.Success {
		return fmt.Errorf("key report rejected: %s", ack.Error)
	}
	return nil
}

// deliveryPubkey returns the device's X25519 delivery public key, or nil when it is unavailable. The caller then
// reports hash-only: there is deliberately no plaintext fallback (a local provisioning failure must not downgrade
// the Access Key into the CP database).
func (c *Client) deliveryPubkey() []byte {
	_, pub, err := LoadOrCreateDeliveryKey()
	if err != nil {
		log.Warn("device delivery key unavailable; reporting hash only (no plaintext fallback)", zap.Error(err))
		return nil
	}
	return pub
}

// signKeyReport attaches an Ed25519 signature to the KEY_REPORT if this device has a signing key, for
// the CP to verify against the signing anchor (approach B); when the signing key is unavailable (older
// device / failed persistence) it stays unchanged and takes the unsigned compatibility path. The signing
// domain is unified by core/keysig.
func (c *Client) signKeyReport(req *pb.KeyReport) {
	if c.signingPriv == nil || len(c.signingPub) == 0 {
		return
	}
	req.SigningPubkey = append([]byte(nil), c.signingPub...)
	req.SignedAt = time.Now().Unix()
	input := []byte(keysig.KeyReportInput(req.DeviceId, req.KeyHash, req.Policy,
		hex.EncodeToString(req.DeliveryPubkey), req.ExpiresAt, req.SignedAt))
	req.Signature = ed25519.Sign(c.signingPriv, input)
}

// reportAccessKey reports the hash of the currently locally saved Key to the CP (used on reconnect/
// startup to restore consistency).
func (c *Client) reportAccessKey() error {
	key, err := LoadOrCreateAccessKey()
	if err != nil {
		return err
	}
	// At registration time messageLoop is not running yet, so this connection has no concurrent
	// reader; a direct request/read is safe here (see reportKey for the runtime path).
	return c.reportAccessKeyDirect(key)
}

// reportAccessKeyDirect performs the report request and a direct synchronous read of the reply.
// Only safe when no other goroutine reads c.conn (i.e. before messageLoop has started, as in
// Connect). Once messageLoop owns the connection read, use reportKey (dispatcher-based) instead.
func (c *Client) reportAccessKeyDirect(key string) error {
	req := &pb.KeyReport{
		DeviceId:  c.deviceID,
		KeyHash:   sha256Hex(strings.ToLower(key)),
		Policy:    c.keyPolicy,
		ExpiresAt: c.keyExpiresAt,
	}
	if pub := c.deliveryPubkey(); len(pub) > 0 {
		req.DeliveryPubkey = pub
	}
	// No plaintext fallback: a locally unavailable delivery key is reported by hash only (see reportKey).
	c.signKeyReport(req)
	if err := c.send(pb.MessageType_KEY_REPORT, req); err != nil {
		return err
	}
	var env pb.Envelope
	if err := wire.ReadMessage(c.conn, &env); err != nil {
		return err
	}
	var ack pb.KeyReportAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return err
	}
	if !ack.Success {
		return fmt.Errorf("key report rejected: %s", ack.Error)
	}
	return nil
}

// rotateAccessKey rotates the Key atomically against the CP: submit the new Key to the CP first, and
// only switch the local active file after an ACK is received. This way the local Key shown by
// `vialync status` is always in sync with the CP, eliminating the "status shows a new Key yet can't
// connect" case. If the report fails (network issue / CP unreachable), the old Key is kept (it is still
// valid on the CP) and remote access is unaffected — this rotation simply does not happen; if the report
// succeeds but the local write fails, the CP is best-effort rolled back to the old Key so the CP never
// holds a new Key the local side does not know about.
func (c *Client) rotateAccessKey() error {
	oldKey := LoadAccessKey()
	newKey := GenerateAccessKey()

	// Present the fresh deadline to the CP during the report (reportKey reads c.keyExpiresAt to populate
	// ExpiresAt), but stash the previous in-memory value first and restore it if the report fails, so a
	// rejected/failed report does not leave the local clock pointing into the future (P3-80). rotation<=0
	// means one_time (c.keyExpiresAt stays 0).
	prevExpiry := c.keyExpiresAt
	if c.rotation > 0 {
		c.keyExpiresAt = time.Now().Add(c.rotation).Unix()
	}

	// Only a successful submission to the CP counts as the switch; on failure keep the old Key (still
	// valid on the CP).
	if err := c.reportKey(newKey); err != nil {
		c.keyExpiresAt = prevExpiry
		return err
	}
	// The CP has adopted the new Key; if the local write fails, roll the CP back to the old Key to keep
	// both sides consistent.
	if err := SaveAccessKey(newKey); err != nil {
		if oldKey != "" {
			_ = c.reportKey(oldKey)
		}
		return err
	}
	// The local side has switched to the new Key: persist the expiry so reconnects/restarts do not reset
	// the rotation clock.
	c.persistKeyExpiry()
	return nil
}

// persistKeyExpiry persists the current KeyPolicy / keyExpiresAt to disk for reconnects, restarts, and
// read-only processes (status/tray). Serialized via config.Update (P2-19) so it is not overwritten by a
// concurrent write that would lose key_expires_at.
func (c *Client) persistKeyExpiry() {
	if err := config.Update(func(cfg *config.Config) error {
		cfg.KeyPolicy = c.keyPolicy
		cfg.KeyExpiresAt = c.keyExpiresAt
		return nil
	}); err != nil {
		log.Warn("persist key expiry failed", zap.Error(err))
	}
}

// policyToDuration maps a policy name to a rotation period.
// rotate_24h → 24h; one_time → 0 (no auto rotation; validity bounded by the CP-side window).
func policyToDuration(policy string) time.Duration {
	switch policy {
	case "rotate_24h":
		return 24 * time.Hour
	default:
		return 0
	}
}

// validPolicy determines whether an Access Key policy value is valid.
func validPolicy(policy string) bool {
	switch policy {
	case "rotate_24h", "one_time":
		return true
	}
	return false
}

// setKeyPolicy applies a new Key policy (triggered by a CP push): updates the policy/rotation
// period, and notifies keyRotationLoop to immediately rotate once per the new policy and report to
// the CP.
func (c *Client) setKeyPolicy(policy string) {
	select {
	case c.policyCh <- policy:
	default:
		// the channel already holds an unconsumed policy; drop the old one
		select {
		case <-c.policyCh:
		default:
		}
		c.policyCh <- policy
	}
}

// keyRotationLoop periodically rotates the Access Key.
// Supports dynamic policy changes: when the CP pushes a new policy, immediately adjust the rotation
// period and rotate once.
// No rotation (one_time, bounded by the CP window) when rotation<=0.
func (c *Client) keyRotationLoop() {
	rotation := c.rotation
	var ticker *time.Ticker
	var ch <-chan time.Time
	if rotation > 0 {
		ticker = time.NewTicker(rotation)
		ch = ticker.C
	}

	resetTicker := func(d time.Duration) {
		if ticker != nil {
			ticker.Stop()
			ticker = nil
		}
		if d > 0 {
			ticker = time.NewTicker(d)
			ch = ticker.C
		} else {
			ch = nil
		}
	}

	for {
		select {
		case p := <-c.policyCh:
			if !validPolicy(p) {
				log.Warn("ignored invalid key policy", zap.String("policy", p))
				continue
			}
			d := policyToDuration(p)
			resetTicker(d)
			log.Info("key policy updated, rotating",
				zap.String("policy", p), zap.Duration("rotation", d))
			// Serialize rotation and the shared policy/expiry fields: ensureFreshAccessKey or another path
			// may already hold rotateMu (P1-C5), and reportKey/ensureFreshAccessKey read these fields under
			// the same lock (P2-51), so all writes must happen inside it to avoid racing those readers.
			c.rotateMu.Lock()
			c.rotation = d
			c.keyPolicy = p
			if d > 0 {
				c.keyExpiresAt = time.Now().Add(d).Unix()
			} else {
				c.keyExpiresAt = 0
			}
			err := c.rotateAccessKey()
			c.rotateMu.Unlock()
			if err != nil {
				log.Warn("access key rotation failed", zap.Error(err))
			}

		case <-ch:
			c.rotateMu.Lock()
			err := c.rotateAccessKey()
			c.rotateMu.Unlock()
			if err != nil {
				log.Warn("access key rotation failed", zap.Error(err))
			}

		case <-c.done:
			if ticker != nil {
				ticker.Stop()
			}
			return
		}
	}
}
