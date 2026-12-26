// keydelivery.go agent-side handling of relayed Access Key delivery requests (PRIVATE-P1-05 B3).
//
// The CP forwards KEY_DELIVERY_REQUEST; this device validates the request (single-use id, expected hash),
// seals the local Access Key to the requester's one-time X25519 key with HPKE, signs the result with the
// device signing key, and returns KEY_DELIVERY_RESULT. Plaintext never goes to the CP.

package agent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/keysig"
	"github.com/hust-lai/vialync/core/keywrap"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
)

const (
	keyDeliveryDedupeWindow = 60 * time.Second
	keyDeliveryDedupeMax    = 128
)

// sealAccessKeyForDelivery is a test seam for HPKE sealing failures. Production always uses keywrap.Seal.
var sealAccessKeyForDelivery = keywrap.Seal

// deliverySeen tracks recently handled request ids so a replayed KEY_DELIVERY_REQUEST is rejected.
var deliverySeen = struct {
	sync.Mutex
	at map[string]time.Time
}{at: make(map[string]time.Time)}

// handleKeyDeliveryRequest seals the local Access Key for one requester. It is called from its own
// goroutine (never inline in messageLoop) so it may take rotateMu without blocking reply routing.
func (c *Client) handleKeyDeliveryRequest(req *pb.KeyDeliveryRequest) {
	fail := func(msg string) {
		c.sendKeyDeliveryResult(&pb.KeyDeliveryResult{
			Success:   false,
			Error:     msg,
			RequestId: req.RequestId,
		})
	}
	if req.RequestId == "" || len(req.RecipientPub) != 32 {
		fail("bad request: request_id and 32-byte recipient_pub required")
		return
	}
	if !acceptDeliveryRequestID(req.RequestId) {
		fail("duplicate request_id")
		return
	}

	key, err := LoadOrCreateAccessKey()
	if err != nil {
		log.Warn("load access key for delivery failed", zap.Error(err))
		fail("access key unavailable on this device")
		return
	}
	keyHash := sha256Hex(strings.ToLower(key))
	if req.ExpectedKeyHash != "" && !strings.EqualFold(req.ExpectedKeyHash, keyHash) {
		fail("expected key hash mismatch")
		return
	}

	// Read the policy/expiry under the rotation lock so a concurrent rotation cannot race the pair.
	c.rotateMu.Lock()
	policy, expiresAt := c.keyPolicy, c.keyExpiresAt
	c.rotateMu.Unlock()

	info := keywrap.Info(c.deviceID, req.RequestId, req.RecipientPub, req.ExpectedKeyHash, policy, expiresAt)
	ct, err := sealAccessKeyForDelivery(req.RecipientPub, info, []byte(key))
	if err != nil {
		log.Warn("seal access key delivery failed", zap.Error(err))
		fail("failed to seal the access key")
		return
	}
	if c.signingPriv == nil || len(c.signingPub) == 0 {
		fail("device signing key unavailable")
		return
	}
	input := []byte(keysig.KeyDeliveryInput(c.deviceID, req.RequestId,
		hex.EncodeToString(req.RecipientPub), req.ExpectedKeyHash, sha256HexBytes(ct)))
	sig := ed25519.Sign(c.signingPriv, input)

	c.sendKeyDeliveryResult(&pb.KeyDeliveryResult{
		Success:         true,
		RequestId:       req.RequestId,
		Ciphertext:      ct,
		DeviceSignature: sig,
		Policy:          policy,
		ExpiresAt:       expiresAt,
	})
}

// sendKeyDeliveryResult writes the result envelope (best effort: a lost result just times out the fetch).
func (c *Client) sendKeyDeliveryResult(res *pb.KeyDeliveryResult) {
	if err := c.send(pb.MessageType_KEY_DELIVERY_RESULT, res); err != nil {
		log.Warn("send key delivery result failed", zap.Error(err))
	}
}

// acceptDeliveryRequestID records requestID and reports false when it was already seen inside the window.
func acceptDeliveryRequestID(requestID string) bool {
	now := time.Now()
	deliverySeen.Lock()
	defer deliverySeen.Unlock()
	for id, at := range deliverySeen.at {
		if now.Sub(at) > keyDeliveryDedupeWindow {
			delete(deliverySeen.at, id)
		}
	}
	if _, seen := deliverySeen.at[requestID]; seen {
		return false
	}
	if len(deliverySeen.at) >= keyDeliveryDedupeMax {
		// Drop the oldest entry to keep the map bounded by the window/count.
		var oldestID string
		var oldest time.Time
		for id, at := range deliverySeen.at {
			if oldestID == "" || at.Before(oldest) {
				oldestID, oldest = id, at
			}
		}
		delete(deliverySeen.at, oldestID)
	}
	deliverySeen.at[requestID] = now
	return true
}

// sha256HexBytes returns the lowercase SHA-256 hex digest of b.
func sha256HexBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
