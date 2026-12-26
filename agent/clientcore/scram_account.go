// scram_account.go shared SCRAM-SHA-256 client primitives for account login (PRIVATE-P1-05 B4).
//
// The CLI and the Android goclient both use this helper so the wire transcript (client-first-bare,
// server-first, client-final-without-proof) is byte-identical on every platform.

package clientcore

import "encoding/base64"

// AccountSCRAMExchange computes the account-login client-final message, ClientProof and the ServerSignature
// the client must verify on AUTH_SCRAM_ACK. The SCRAM username is the account email (escaped by the core).
func AccountSCRAMExchange(email, password string, salt []byte, iterations int64, clientNonce, serverNonce []byte) (clientFinal string, proof, serverSig []byte, err error) {
	if iterations <= 0 || len(salt) == 0 || len(clientNonce) == 0 || len(serverNonce) == 0 {
		return "", nil, nil, errInvalidSCRAMChallenge
	}
	return scramExchange(password, salt, iterations, email,
		base64.RawStdEncoding.EncodeToString(clientNonce),
		base64.RawStdEncoding.EncodeToString(serverNonce))
}

// VerifyAccountSCRAMServerSignature checks the "v=<base64>" ServerSignature returned by AUTH_SCRAM_ACK.
func VerifyAccountSCRAMServerSignature(wireSig, expected []byte) bool {
	return VerifySecPWSCRAMServerSignature(wireSig, expected)
}
