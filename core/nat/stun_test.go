// stun_test.go regression tests for the nat package's STUN response validation (P1-R2):
// querySTUN must reject forged/confused responses with a "mismatched source address" or "transaction id
// mismatch", accepting only a legitimate BindingSuccess coming from the target STUN server that echoes our
// request's transaction id.
package nat

import (
	"net"
	"testing"

	"github.com/pion/stun/v3"
)

// buildBindingSuccess builds a BindingSuccess echoing tx (with an XOR-MAPPED-ADDRESS).
func buildBindingSuccess(tx [stun.TransactionIDSize]byte) []byte {
	resp := new(stun.Message)
	resp.TransactionID = tx
	resp.Type = stun.BindingSuccess
	_ = (&stun.XORMappedAddress{IP: net.ParseIP("203.0.113.5"), Port: 5555}).AddTo(resp)
	resp.Encode()
	return resp.Raw
}

// mockSTUNServer starts a local fake STUN server that calls reply after the first request to generate the
// response.
func mockSTUNServer(t *testing.T, reply func(pc net.PacketConn, tx [stun.TransactionIDSize]byte, client net.Addr)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		buf := make([]byte, 1500)
		n, client, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req := new(stun.Message)
		req.Raw = buf[:n]
		if err := req.Decode(); err != nil {
			return
		}
		reply(pc, req.TransactionID, client)
		_ = pc.Close()
	}()
	return pc.LocalAddr().String()
}

// TestQuerySTUNAcceptsValidResponse: a valid response should be accepted from the target server and its
// mapped address extracted.
func TestQuerySTUNAcceptsValidResponse(t *testing.T) {
	server := mockSTUNServer(t, func(pc net.PacketConn, tx [stun.TransactionIDSize]byte, client net.Addr) {
		_, _ = pc.WriteTo(buildBindingSuccess(tx), client)
	})
	addr, err := querySTUN(server, nil)
	if err != nil {
		t.Fatalf("querySTUN should accept a valid response: %v", err)
	}
	if addr.String() != "203.0.113.5:5555" {
		t.Fatalf("unexpected mapped address: %v", addr)
	}
}

// TestQuerySTUNRejectsWrongSource: a response coming from a non-target server address must be rejected.
func TestQuerySTUNRejectsWrongSource(t *testing.T) {
	server := mockSTUNServer(t, func(pc net.PacketConn, tx [stun.TransactionIDSize]byte, client net.Addr) {
		// Send back over another socket: the source address differs from the target server.
		spoof, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer spoof.Close()
		_, _ = spoof.WriteTo(buildBindingSuccess(tx), client)
	})
	if _, err := querySTUN(server, nil); err == nil {
		t.Fatal("querySTUN must reject a response from an unexpected source (P1-R2)")
	}
}

// TestQuerySTUNRejectsTxMismatch: a response whose transaction id differs from the request (stale/injected)
// must be rejected.
func TestQuerySTUNRejectsTxMismatch(t *testing.T) {
	server := mockSTUNServer(t, func(pc net.PacketConn, tx [stun.TransactionIDSize]byte, client net.Addr) {
		// Same source, but echoes a transaction id unrelated to the request.
		_, _ = pc.WriteTo(buildBindingSuccess([stun.TransactionIDSize]byte{}), client)
	})
	if _, err := querySTUN(server, nil); err == nil {
		t.Fatal("querySTUN must reject a response with a mismatched transaction id (P1-R2)")
	}
}
