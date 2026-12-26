// file_worker_auth.go worker IPC v2: mutual challenge authentication and init_ack policy containment.
//
// The privileged agent and the user-context worker are separate processes of different OS accounts. A local
// attacker who can pre-create the worker endpoint (a socket in a shared directory, or a named pipe with a
// guessable name) could otherwise impersonate the worker, capture uploaded content and serve forged listings.
// To prevent that, the worker publishes a per-instance secret next to its endpoint (owner-only; the privileged
// agent can read it through its own elevated rights) and both sides prove knowledge of it:
//
//	agent  -> init      {version, client nonce, policy digest, roots/policy}
//	worker -> init_ack  {server nonce, self identity, HMAC(secret, transcript), resolved roots}
//	agent  -> init_auth {HMAC(secret, "client" + transcript)}
//	worker serves requests only after the client tag verifies.
//
// The worker also may not broaden the policy it was handed (P1-04): init_ack is only allowed to drop roots,
// keep paths, keep/lessen write access, keep the deny list, and echo the trash/any-write switches. The one
// documented exception is the auto-upload root, which the worker legitimately re-anchors to its own home.

package agent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// fileWorkerIPCVersion is the only wire version this build speaks. A worker/agent still on the pre-P1-04
	// protocol (no version field) is rejected with an explicit "restart/upgrade" message instead of being
	// silently driven with the old unauthenticated handshake.
	fileWorkerIPCVersion = 3
	// fileWorkerNonceLen is the size of the client/server challenge nonces.
	fileWorkerNonceLen = 32
	// fileWorkerSecretLen is the size of the worker's per-instance challenge secret.
	fileWorkerSecretLen = 32
	// workerAuthDomain separates these HMACs from every other use of the same secret.
	workerAuthDomain = "vialync-file-worker-v2"
	// errFileWorkerProtocol is returned when the peer speaks a different IPC version.
	errFileWorkerProtocol = "文件服务协议版本不匹配：请重启文件服务（vialync down && vialync up 或重新登录）"
)

// workerPeerIdentity is the OS identity a worker declares in init_ack and the agent checks against what the
// operating system told it (SO_PEERCRED / named-pipe server process token). It is covered by the HMAC, so it
// cannot be changed in flight.
type workerPeerIdentity struct {
	UID     int    `json:"uid,omitempty"`     // Unix uid (-1/0 on platforms without one)
	SID     string `json:"sid,omitempty"`     // Windows user SID
	Session uint32 `json:"session,omitempty"` // login session id (Windows)
	PID     int    `json:"pid,omitempty"`     // worker process id
}

func (a workerPeerIdentity) equal(b workerPeerIdentity) bool {
	return a.UID == b.UID && a.SID == b.SID && a.Session == b.Session && a.PID == b.PID
}

func (a workerPeerIdentity) isZero() bool {
	return a.UID == 0 && a.SID == "" && a.Session == 0 && a.PID == 0
}

// workerAuth is what the platform dialer proves before the handshake: the worker's per-instance secret and
// the identity the OS reports for the endpoint. checkIdentity is false only for the in-process net.Pipe tests,
// which have no OS peer credentials.
type workerAuth struct {
	secret        []byte
	endpoint      string
	expect        workerPeerIdentity
	checkIdentity bool
}

// newWorkerNonce returns a fresh random challenge nonce (hex encoded).
func newWorkerNonce() (string, error) {
	b := make([]byte, fileWorkerNonceLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// workerAuthTranscript is the exact byte string both sides MAC: protocol version, the worker's identity, the
// endpoint, both nonces and the policy digest. role ("server"/"client") gives the two directions separate tags.
func workerAuthTranscript(role string, id workerPeerIdentity, endpoint, clientNonce, serverNonce, policyDigest string, targetUID ...int) []byte {
	target := 0
	if len(targetUID) > 0 {
		target = targetUID[0]
	}
	parts := []string{
		workerAuthDomain,
		role,
		strconv.Itoa(fileWorkerIPCVersion),
		strconv.Itoa(id.UID),
		id.SID,
		strconv.FormatUint(uint64(id.Session), 10),
		strconv.Itoa(id.PID),
		endpoint,
		clientNonce,
		serverNonce,
		policyDigest,
		strconv.Itoa(target),
	}
	return []byte(strings.Join(parts, "\x00"))
}

// workerAuthTag is base64(HMAC-SHA256(secret, transcript)).
func workerAuthTag(secret []byte, transcript []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(transcript)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// verifyWorkerAuthTag compares a received tag with the expected one in constant time.
func verifyWorkerAuthTag(secret, transcript []byte, got string) bool {
	want := workerAuthTag(secret, transcript)
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// workerPolicyDigest is a canonical digest of the policy the agent hands to the worker (roots sorted by id and
// path, deny paths sorted). It is mixed into the challenge so a rewritten init frame fails authentication.
func workerPolicyDigest(roots []FileRootConfig, trashDisabled bool, denyPaths []string, allowAnyWrite bool, targetUID int, policyRoots ...[]FileRootConfig) string {
	type rootDigest struct {
		ID         string `json:"id"`
		Path       string `json:"path"`
		Writable   bool   `json:"w"`
		AutoUpload bool   `json:"a,omitempty"`
		FromHome   bool   `json:"h,omitempty"`
		HomeRel    string `json:"r,omitempty"`
		UserScoped bool   `json:"u,omitempty"`
	}
	digestRoots := func(in []FileRootConfig) []rootDigest {
		rd := make([]rootDigest, 0, len(in))
		for _, r := range in {
			rd = append(rd, rootDigest{
				ID: r.RootID, Path: filepath.Clean(r.Path), Writable: r.Writable,
				AutoUpload: r.AutoUpload, FromHome: r.FromHome, HomeRel: r.HomeRel, UserScoped: r.UserScoped,
			})
		}
		sort.Slice(rd, func(i, j int) bool {
			if rd[i].ID != rd[j].ID {
				return rd[i].ID < rd[j].ID
			}
			return rd[i].Path < rd[j].Path
		})
		return rd
	}
	rd := digestRoots(roots)
	var prd []rootDigest
	if len(policyRoots) > 0 {
		prd = digestRoots(policyRoots[0])
	}
	deny := append([]string(nil), denyPaths...)
	for i := range deny {
		deny[i] = filepath.Clean(deny[i])
	}
	sort.Strings(deny)
	canon, err := json.Marshal(struct {
		Roots         []rootDigest `json:"roots"`
		PolicyRoots   []rootDigest `json:"policy_roots,omitempty"`
		TrashDisabled bool         `json:"trash"`
		DenyPaths     []string     `json:"deny"`
		AllowAnyWrite bool         `json:"any"`
		TargetUID     int          `json:"target_uid,omitempty"`
	}{Roots: rd, PolicyRoots: prd, TrashDisabled: trashDisabled, DenyPaths: deny, AllowAnyWrite: allowAnyWrite, TargetUID: targetUID})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

func equalRootConfigs(a, b []FileRootConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// validateWorkerInitAck enforces that the worker's reply is a SUBSET of the policy the agent sent (P1-04):
//   - no new roots, and no root may change its id/path ("no new parent directory") unless it is the auto-upload
//     root the worker legitimately re-anchors under its own home;
//   - write access may only shrink (writable false -> true is rejected), and allow_any_write cannot be turned on;
//   - the deny list may only grow (removing a denied path is rejected);
//   - the trash switch must be echoed unchanged.
//
// Dropping a root is allowed: the worker runs as the user and may not be able to resolve a root the agent
// configured, in which case it simply does not offer it.
func validateWorkerInitAck(sent, ack workerInit) error {
	if ack.Version != fileWorkerIPCVersion {
		return fmt.Errorf("%s (worker version %d)", errFileWorkerProtocol, ack.Version)
	}
	if ack.AllowAnyWrite && !sent.AllowAnyWrite {
		return fmt.Errorf("file worker broadened the policy: allow_any_write was not granted")
	}
	if ack.TrashDisabled != sent.TrashDisabled {
		return fmt.Errorf("file worker changed the trash policy (sent %v, got %v)", sent.TrashDisabled, ack.TrashDisabled)
	}
	if len(sent.PolicyRoots) > 0 && !equalRootConfigs(ack.PolicyRoots, sent.PolicyRoots) {
		return fmt.Errorf("file worker changed the global nested-root policy")
	}
	if ack.TargetUID != sent.TargetUID {
		return fmt.Errorf("file worker changed the target uid (sent %d, got %d)", sent.TargetUID, ack.TargetUID)
	}
	// A non-zero rate must be acknowledged. An older worker that does not understand read_rate echoes zero;
	// accepting it would silently move digest reads outside the operator's throttle, so fail the session
	// closed and ask for a worker restart/upgrade instead. Zero (unlimited) remains backward compatible.
	if sent.ReadRate > 0 && ack.ReadRate != sent.ReadRate {
		return fmt.Errorf("file worker did not accept read_rate=%d (worker reported %d); restart or upgrade the user-context worker", sent.ReadRate, ack.ReadRate)
	}
	sentByID := make(map[string]FileRootConfig, len(sent.Roots))
	for _, r := range sent.Roots {
		sentByID[r.RootID] = r
	}
	ackSeen := make(map[string]bool, len(ack.Roots))
	for _, r := range ack.Roots {
		if ackSeen[r.RootID] {
			return fmt.Errorf("file worker returned duplicate root id %q", r.RootID)
		}
		ackSeen[r.RootID] = true
		want, ok := sentByID[r.RootID]
		if !ok {
			return fmt.Errorf("file worker added an unauthorized root %q", r.RootID)
		}
		if r.Writable && !want.Writable {
			return fmt.Errorf("file worker broadened write access on root %q", r.RootID)
		}
		if r.AutoUpload && !want.AutoUpload {
			return fmt.Errorf("file worker added auto-upload to root %q", r.RootID)
		}
		if r.FromHome && !want.FromHome {
			return fmt.Errorf("file worker added a home-relative root %q", r.RootID)
		}
		if filepath.Clean(r.Path) != filepath.Clean(want.Path) {
			// The worker re-anchors the auto-upload folder (and home-relative roots) under ITS home; every other
			// root must keep the exact path it was given, so the ack can never point at a different parent dir.
			if !want.AutoUpload && !want.FromHome {
				return fmt.Errorf("file worker changed the path of root %q", r.RootID)
			}
			if strings.TrimSpace(r.Path) == "" || !(filepath.IsAbs(r.Path) || path.IsAbs(r.Path)) {
				return fmt.Errorf("file worker returned a non-absolute re-anchored path for root %q", r.RootID)
			}
		}
	}
	sentDeny := make(map[string]bool, len(sent.DenyPaths))
	for _, p := range sent.DenyPaths {
		sentDeny[filepath.Clean(p)] = true
	}
	ackDeny := make(map[string]bool, len(ack.DenyPaths))
	for _, p := range ack.DenyPaths {
		ackDeny[filepath.Clean(p)] = true
	}
	for p := range sentDeny {
		if !ackDeny[p] {
			return fmt.Errorf("file worker dropped denied path %q", p)
		}
	}
	return nil
}
