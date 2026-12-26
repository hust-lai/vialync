// secpw.go security-password key derivation, shared by CLI and mobile.
//
// The plaintext never leaves the client: mac_key = HKDF-SHA256(pw, info="vialync-sec"), and the proof is
// HMAC-SHA256(mac_key, nonce). The CP stored the same mac_key at setup time, so both sides independently
// arrive at the same key.

package clientcore

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

const (
	// secPWInfo isolates the security-password derivation from any other HKDF use.
	secPWInfo = "vialync-sec"
	// secPWKeyLen is the derived key length (32B, matching HMAC-SHA256).
	secPWKeyLen = 32

	// SecPWScramScheme selects the SCRAM-SHA-256 security-password exchange (PRIVATE-P1-05).
	SecPWScramScheme = "scram_sha256"
)

// DeriveSecPWKey derives mac_key from the plaintext password. The caller must clear the result after use.
func DeriveSecPWKey(pw string) []byte {
	out := make([]byte, secPWKeyLen)
	r := hkdf.New(sha256.New, []byte(pw), nil, []byte(secPWInfo))
	if _, err := io.ReadFull(r, out); err != nil {
		clear(out)
		return nil
	}
	return out
}

// SecPWProof computes the challenge response HMAC-SHA256(macKey, nonce).
func SecPWProof(macKey, nonce []byte) []byte {
	m := hmac.New(sha256.New, macKey)
	m.Write(nonce)
	return m.Sum(nil)
}

// secPWSASLName escapes the SCRAM reserved characters (device IDs never contain them, but keep the rule exact).
func secPWSASLName(name string) string {
	return strings.NewReplacer("=", "=3D", ",", "=2C").Replace(name)
}

// SecPWSCRAMExchange computes the SCRAM client-final message, ClientProof and the ServerSignature the client must
// verify on the SESSION_RESPONSE.
func SecPWSCRAMExchange(password string, salt []byte, iterations int64, deviceID string, clientNonce, serverNonce []byte) (clientFinal string, proof, serverSig []byte, err error) {
	if iterations <= 0 || len(salt) == 0 {
		return "", nil, nil, errInvalidSCRAMChallenge
	}
	return scramExchange(password, salt, iterations, deviceID,
		base64.RawStdEncoding.EncodeToString(clientNonce),
		base64.RawStdEncoding.EncodeToString(serverNonce))
}

// scramExchange is the string-nonce core (also used by the RFC vector test).
func scramExchange(password string, salt []byte, iterations int64, username, clientB64, serverB64 string) (clientFinal string, proof, serverSig []byte, err error) {
	combined := clientB64 + serverB64
	clientFirstBare := "n=" + secPWSASLName(username) + ",r=" + clientB64
	serverFirst := "r=" + combined + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=" + strconv.FormatInt(iterations, 10)
	clientFinal = "c=biws,r=" + combined
	authMessage := clientFirstBare + "," + serverFirst + "," + clientFinal

	salted := pbkdf2.Key([]byte(password), salt, int(iterations), sha256.Size, sha256.New)
	defer clear(salted)
	clientKey := hmacSHA256Client(salted, "Client Key")
	defer clear(clientKey)
	storedKey := sha256.Sum256(clientKey)
	clientSignature := hmacSHA256Client(storedKey[:], authMessage)
	proof = make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSignature[i]
	}
	serverKey := hmacSHA256Client(salted, "Server Key")
	serverSig = hmacSHA256Client(serverKey, authMessage)
	return clientFinal, proof, serverSig, nil
}

// VerifySecPWSCRAMServerSignature checks the SESSION_RESPONSE ServerSignature against the value computed locally.
func VerifySecPWSCRAMServerSignature(wireSig, expected []byte) bool {
	if len(expected) == 0 {
		return false
	}
	want := []byte("v=" + base64.StdEncoding.EncodeToString(expected))
	return len(wireSig) == len(want) && subtle.ConstantTimeCompare(wireSig, want) == 1
}

func hmacSHA256Client(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// errInvalidSCRAMChallenge reports a malformed SCRAM challenge (never a password verdict).
var errInvalidSCRAMChallenge = &secPWChallengeError{"挑战参数无效"}

type secPWChallengeError struct{ msg string }

func (e *secPWChallengeError) Error() string { return e.msg }
