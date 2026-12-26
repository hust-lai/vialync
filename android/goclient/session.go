// session.go: tunnel establishment delegated to clientcore (the shared session layer used by the
// CLI and agent/mobile). This file keeps only the Android-specific pieces: the cached Access-Key
// refresh, login-error normalization, and the route labels the Kotlin UI understands.
package goclient

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/keysig"
	"github.com/hust-lai/vialync/core/keywrap"
	pb "github.com/hust-lai/vialync/core/proto"
)

// directDialBudgetMs bounds the P2P race for every Android-side tunnel (forwards and file
// sessions). clientcore's 4s default is tuned for wired hosts; on a phone's Wi-Fi a single lost
// QUIC INITIAL burns it, and the session then silently falls back to the relay — which is why
// transfers ran at relay speed (~300 KB/s) even on the same LAN.
const directDialBudgetMs = 8000

// routeLabel maps clientcore's route names onto the labels the Kotlin UI has always used:
// direct → p2p, official → relay, self → relay-self.
func routeLabel(route string) string {
	switch route {
	case "direct":
		return "p2p"
	case "official":
		return "relay"
	case "self":
		return "relay-self"
	default:
		return route
	}
}

// establishTunnel opens one data channel: CP auth → SESSION_REQUEST → P2P race → relay fallback.
// forwardTarget is empty for SSH sessions (the agent bridges to its own sshd); sessionKind is "ssh".
//
// The agent rotates its Access Key (default 24h) while the CP always holds the current one, so a locally
// cached Key can be rejected long after it was cached. Mirror the desktop CLI's
// establishTunnelWithAuth/refreshAccessKeyFromCP: on a rejection pull the latest Key once and retry, and
// only overwrite the local cache when the CP actually returned a fresher Key.
func (c *Client) establishTunnel(ctx context.Context, deviceID, accessKey, forwardTarget, sessionKind string) (*clientcore.Tunnel, error) {
	tunnel, err := c.openTunnel(ctx, deviceID, accessKey, forwardTarget, sessionKind)
	if err == nil || !isAccessDenied(err) {
		return tunnel, err
	}
	fresh, expiresAt, ferr := c.fetchAccessKeyWithExpiry(ctx, deviceID)
	if ferr == nil && fresh != "" && fresh != accessKey {
		c.rememberDeviceKey(deviceID, fresh, expiresAt)
		logInfo("access key refreshed after rejection",
			zap.String("device", deviceID), zap.Int64("expires_at", expiresAt))
		return c.openTunnel(ctx, deviceID, fresh, forwardTarget, sessionKind)
	}
	return tunnel, err
}

// openTunnel performs one clientcore.Open attempt (P2P first, then relay) and translates its route
// label plus any login sentinel.
//
// ANDROID-P1-11: clientcore.Open is called inline. It is now cancelable end to end — control reads are
// bounded by min(ControlReadTimeout, ctx remaining), context.AfterFunc closes the CP/relay connection when
// ctx ends, and Open closes a tunnel it built after cancellation instead of returning it. The previous
// "open in a goroutine + close the late result" wrapper could not actually stop the underlying work, so it
// accumulated goroutines, sockets and a late tunnel per cancelled attempt.
func (c *Client) openTunnel(ctx context.Context, deviceID, accessKey, forwardTarget, sessionKind string) (*clientcore.Tunnel, error) {
	c.mu.Lock()
	controlPlane := c.cfg.ControlPlane
	token := c.cfg.Token
	identity := c.identity
	safe := c.safeMode
	epoch, epochErr := c.accountEpochLocked()
	c.mu.Unlock()
	if epochErr != nil {
		return nil, epochErr
	}
	if safe {
		return nil, errIdentityUnavailable
	}
	if identity == nil {
		return nil, errIdentityUnavailable
	}

	logInfo("establishTunnel start", zap.String("device", deviceID), zap.String("kind", sessionKind))
	tunnel, err := clientcore.Open(ctx, clientcore.Options{
		ControlPlaneCandidates: []string{controlPlane},
		Token:                  token,
		DeviceID:               deviceID,
		AccessKey:              accessKey,
		Identity:               identity,
		ForwardTarget:          forwardTarget,
		SessionKind:            sessionKind,
		// Mobile radios are lossy (our test Wi-Fi shows 40–120ms RTT with jitter): the CLI default
		// 4s often expires after one lost QUIC INITIAL, which silently downgrades every session to
		// the relay. Give the P2P race a longer, still-bounded budget.
		DirectDialBudget: time.Duration(directDialBudgetMs) * time.Millisecond,
	}, false)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			logWarn("establishTunnel cancelled", zap.String("device", deviceID), zap.Error(err))
		} else {
			logError("establishTunnel failed", zap.String("device", deviceID), zap.Error(err))
		}
		return nil, normalizeClientError(err)
	}
	// ANDROID-P1-06: the dial can outlive a Logout that started meanwhile. Adopting this tunnel would
	// hand the old account a fresh session after its token was revoked, so close it instead.
	if err := c.epochValid(epoch); err != nil {
		tunnel.Close()
		return nil, err
	}
	tunnel.Route = routeLabel(tunnel.Route)
	logInfo("tunnel established", zap.String("device", deviceID), zap.String("route", tunnel.Route))
	return tunnel, nil
}

// normalizeClientError keeps the "needs (re)login" sentinel the Kotlin layer branches on. clientcore
// reports a rejected token as a plain message today, so fall back to its wording until it exposes a
// structured auth code.
func normalizeClientError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, clientcore.ErrNotLoggedIn) || strings.Contains(err.Error(), "登录状态无效") {
		return fmt.Errorf("%w: %v", errNotLoggedIn, err)
	}
	return err
}

// resolveAccessKey returns the device's Access Key: the local cache while it is verifiably fresh, then
// the CP (account-level trust), caching a fetched Key for next time. Returns "" when none is available.
//
// The cache is keyed to the KEY_FETCH_ACK expiry (or a conservative default when the CP omits it), so a
// Key left over from before an agent rotation is re-fetched instead of being sent once and rejected.
func (c *Client) resolveAccessKey(ctx context.Context, deviceID string) string {
	c.mu.Lock()
	cached := c.cfg.DeviceKey(deviceID)
	expiresAt, known := c.keyExpiry[deviceID]
	c.mu.Unlock()
	if cached != "" && known && time.Now().Before(time.Unix(expiresAt, 0)) {
		return cached
	}
	key, expiry, err := c.fetchAccessKeyShared(ctx, deviceID)
	if err != nil || key == "" {
		// CP unreachable: keep the cached Key. If it is stale the denial path refreshes and retries.
		return cached
	}
	c.rememberDeviceKey(deviceID, key, expiry)
	return key
}

// keyFetch is one in-flight KEY_FETCH shared by every caller waiting on the same device.
type keyFetch struct {
	done      chan struct{}
	key       string
	expiresAt int64
	err       error
}

// fetchAccessKeyShared performs at most ONE Control-Plane KEY_FETCH per device at a time (ANDROID-P1-05).
// A caller that arrives while a fetch is in flight waits for that result (or for its own context) instead
// of issuing another round-trip, so a burst of rejected downloads/browses/uploads cannot become a refresh
// storm. The leader's context bounds the fetch; a cancelled follower just returns its own error.
func (c *Client) fetchAccessKeyShared(ctx context.Context, deviceID string) (string, int64, error) {
	c.mu.Lock()
	if c.keyFetches == nil {
		c.keyFetches = make(map[string]*keyFetch)
	}
	if f := c.keyFetches[deviceID]; f != nil {
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.key, f.expiresAt, f.err
		case <-ctx.Done():
			return "", 0, ctx.Err()
		}
	}
	f := &keyFetch{done: make(chan struct{})}
	c.keyFetches[deviceID] = f
	c.mu.Unlock()

	key, expiresAt, err := c.fetchAccessKeyWithExpiry(ctx, deviceID)

	c.mu.Lock()
	delete(c.keyFetches, deviceID)
	c.mu.Unlock()
	// Publish the result before releasing waiters (the channel close is the happens-before edge).
	f.key, f.expiresAt, f.err = key, expiresAt, err
	close(f.done)
	return key, expiresAt, err
}

// fetchAccessKey pulls the device's plaintext Access Key from the CP (KEY_FETCH).
func (c *Client) fetchAccessKey(ctx context.Context, deviceID string) (string, error) {
	key, _, err := c.fetchAccessKeyWithExpiry(ctx, deviceID)
	return key, err
}

// fetchAccessKeyWithExpiry is fetchAccessKey plus the Key's expiry reported by the CP (0 = not reported).
// PRIVATE-P1-05 B4: it requests an HPKE-sealed delivery to a single-use key (the CP never sees the
// plaintext). A legacy plaintext ACK is still accepted during the transition window.
func (c *Client) fetchAccessKeyWithExpiry(ctx context.Context, deviceID string) (string, int64, error) {
	conn, err := c.dialCP(ctx)
	if err != nil {
		return "", 0, err
	}
	defer conn.Close()
	priv, recipientPub, err := keywrap.GenerateKeypair()
	if err != nil {
		return "", 0, err
	}
	requestID, err := keywrap.NewRequestID()
	if err != nil {
		return "", 0, err
	}
	var key string
	var expiresAt int64
	err = writeRead(ctx, conn, pb.MessageType_KEY_FETCH, &pb.KeyFetch{
		DeviceId: deviceID, RecipientPub: recipientPub, RequestId: requestID,
	}, func(env *pb.Envelope) error {
		var ack pb.KeyFetchAck
		if err := proto.Unmarshal(env.Payload, &ack); err != nil {
			return fmt.Errorf("unmarshal key fetch ack: %w", err)
		}
		if !ack.Success {
			return fmt.Errorf("key fetch: %s", ack.Error)
		}
		if len(ack.Ciphertext) > 0 {
			opened, oerr := openDeliveredKey(deviceID, requestID, recipientPub, priv, &ack)
			if oerr != nil {
				return oerr
			}
			key = opened
		} else {
			key = ack.Key
		}
		expiresAt = ack.ExpiresAt
		return nil
	})
	return key, expiresAt, err
}

// openDeliveredKey verifies the device signature and opens one HPKE-sealed Access Key delivery.
// Any mismatch fails closed: the legacy plaintext path is never used for a sealed response.
func openDeliveredKey(deviceID, requestID string, recipientPub []byte, priv *ecdh.PrivateKey, ack *pb.KeyFetchAck) (string, error) {
	if ack.RequestId != requestID || len(ack.SigningPubkey) != ed25519.PublicKeySize || len(ack.DeviceSignature) == 0 {
		return "", fmt.Errorf("key delivery: invalid response binding")
	}
	sum := sha256.Sum256(ack.Ciphertext)
	input := []byte(keysig.KeyDeliveryInput(deviceID, requestID, hex.EncodeToString(recipientPub), "", hex.EncodeToString(sum[:])))
	if !ed25519.Verify(ack.SigningPubkey, input, ack.DeviceSignature) {
		return "", fmt.Errorf("key delivery: device signature verification failed")
	}
	info := keywrap.Info(deviceID, requestID, recipientPub, "", ack.Policy, ack.ExpiresAt)
	pt, err := keywrap.Open(priv, info, ack.Ciphertext)
	if err != nil {
		return "", fmt.Errorf("key delivery: open sealed key: %w", err)
	}
	return string(pt), nil
}

// defaultKeyTTL bounds how long a Key the CP did not decorate with an expiry is reused before it is
// fetched again. Short enough to track a rotation, long enough to avoid a CP round-trip per connection.
const defaultKeyTTL = 6 * time.Hour

// rememberDeviceKey records a CP-fetched Key in memory (with its expiry) and persists it to the local
// cache, so the next connection starts from the current Key instead of the one it replaced.
func (c *Client) rememberDeviceKey(deviceID, key string, expiresAt int64) {
	if expiresAt <= 0 {
		expiresAt = time.Now().Add(defaultKeyTTL).Unix()
	}
	c.mu.Lock()
	c.keyExpiry[deviceID] = expiresAt
	c.mu.Unlock()
	_ = c.updateConfig(func(cfg *config.Config) error {
		if cfg.DeviceKey(deviceID) == key {
			return nil
		}
		cfg.SetDeviceKey(deviceID, key)
		return nil
	})
}

// isAccessDenied reports whether the CP rejected the Access Key (wrong or rotated).
func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if clientcore.RejectCode(err) == pb.ErrorCode_ERR_ACCESS_DENIED {
		return true
	}
	// Older CPs (and any path that re-wraps the rejection) drop the structured code — clientcore.NewReject
	// degrades to a plain errors.New when ErrorCode is ERR_NONE — so fall back to the wording, exactly like
	// the desktop CLI's isAccessDenied.
	return strings.Contains(strings.ToLower(err.Error()), "access denied")
}

// isDeviceOffline reports whether the CP said the target is offline / unregistered.
func isDeviceOffline(err error) bool {
	return clientcore.RejectCode(err) == pb.ErrorCode_ERR_DEVICE_OFFLINE
}

// ErrCode returns a stable machine-readable code for a Control-Plane rejection so the UI layer can
// localize it: access_denied / device_offline / concurrent_relay_limit / banned / geo_blocked /
// sec_pw_required / identity_mismatch / internal / not_logged_in. Empty when the error carries no
// structured code (plain transport/network errors).
func ErrCode(err error) string {
	if err == nil {
		return ""
	}
	if ErrNotLoggedIn(err) {
		return "not_logged_in"
	}
	switch clientcore.RejectCode(err) {
	case pb.ErrorCode_ERR_ACCESS_DENIED:
		return "access_denied"
	case pb.ErrorCode_ERR_DEVICE_OFFLINE:
		return "device_offline"
	case pb.ErrorCode_ERR_CONCURRENT_RELAY_LIMIT:
		return "concurrent_relay_limit"
	case pb.ErrorCode_ERR_BANNED:
		return "banned"
	case pb.ErrorCode_ERR_GEO_BLOCKED:
		return "geo_blocked"
	case pb.ErrorCode_ERR_SEC_PW_REQUIRED:
		return "sec_pw_required"
	case pb.ErrorCode_ERR_IDENTITY_MISMATCH:
		return "identity_mismatch"
	case pb.ErrorCode_ERR_INTERNAL:
		return "internal"
	default:
		return ""
	}
}
