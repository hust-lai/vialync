package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/keywrap"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

func resetDeliveryKeyForTest(t *testing.T) {
	t.Helper()
	deliveryKeyMu.Lock()
	oldPriv, oldErr := deliveryKeyPriv, deliveryKeyErr
	deliveryKeyPriv, deliveryKeyErr = nil, nil
	deliveryKeyMu.Unlock()
	oldProtect := protectDeliveryKeyFile
	t.Cleanup(func() {
		deliveryKeyMu.Lock()
		deliveryKeyPriv, deliveryKeyErr = oldPriv, oldErr
		deliveryKeyMu.Unlock()
		protectDeliveryKeyFile = oldProtect
	})
}

func isolateAgentState(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("VIALYNC_DATA_DIR", dir)
	return dir
}

// TestDeliveryKeyACLFailureRemovesNewPrivateKey proves R-P2-08's fail-closed behavior for a newly generated
// HPKE key. The ACL error is injected at the checked seam; this is not a real Windows DACL/multi-user test.
func TestDeliveryKeyACLFailureRemovesNewPrivateKey(t *testing.T) {
	dir := isolateAgentState(t)
	resetDeliveryKeyForTest(t)
	protectDeliveryKeyFile = func(string) error { return errors.New("injected ACL failure") }

	if _, _, err := LoadOrCreateDeliveryKey(); err == nil {
		t.Fatal("delivery key creation must fail when ACL enforcement fails")
	}
	if _, err := os.Stat(filepath.Join(dir, deviceDeliveryKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private key survived ACL failure (stat err=%v)", err)
	}
}

// TestDeliveryKeyACLFailureRejectsExistingPrivateKey proves an old weak-ACL key is not trusted when convergence
// fails. The in-memory cache is reset so the on-disk revalidation path is exercised.
func TestDeliveryKeyACLFailureRejectsExistingPrivateKey(t *testing.T) {
	isolateAgentState(t)
	resetDeliveryKeyForTest(t)
	protectDeliveryKeyFile = func(string) error { return nil }
	if _, _, err := LoadOrCreateDeliveryKey(); err != nil {
		t.Fatalf("seed delivery key: %v", err)
	}
	deliveryKeyMu.Lock()
	deliveryKeyPriv, deliveryKeyErr = nil, nil
	deliveryKeyMu.Unlock()
	protectDeliveryKeyFile = func(string) error { return errors.New("injected legacy ACL convergence failure") }
	if _, _, err := LoadOrCreateDeliveryKey(); err == nil {
		t.Fatal("an existing private key must be rejected when its ACL cannot be converged")
	}
}

// TestAccessKeyACLFailureDoesNotReportSuccess covers both new saves and loading an existing plaintext key.
func TestAccessKeyACLFailureDoesNotReportSuccess(t *testing.T) {
	isolateAgentState(t)
	oldProtect := protectAccessKeyFile
	t.Cleanup(func() { protectAccessKeyFile = oldProtect })

	protectAccessKeyFile = func(string) error { return nil }
	if err := SaveAccessKey("synthetic-access-key"); err != nil {
		t.Fatalf("seed access key: %v", err)
	}
	protectAccessKeyFile = func(string) error { return errors.New("injected ACL failure") }
	if err := SaveAccessKey("replacement-key"); err == nil {
		t.Fatal("SaveAccessKey reported success despite ACL failure")
	}
	if _, err := LoadOrCreateAccessKey(); err == nil {
		t.Fatal("LoadOrCreateAccessKey trusted a key whose ACL could not be enforced")
	}
}

func startKeyReportCapture(t *testing.T) (*Client, *transport.SecureConn, <-chan *pb.KeyReport) {
	t.Helper()
	cli, agentConn, cleanup := newTestTunnelTCP(t)
	t.Cleanup(cleanup)
	reports := make(chan *pb.KeyReport, 1)
	go func() {
		var env pb.Envelope
		if err := wire.ReadMessage(cli, &env); err != nil {
			return
		}
		var report pb.KeyReport
		if proto.Unmarshal(env.Payload, &report) == nil {
			reports <- &report
		}
	}()
	return &Client{conn: agentConn, deviceID: "device-test", waiters: make(map[pb.MessageType]chan *pb.Envelope)}, cli, reports
}

func acknowledgeKeyReport(t *testing.T, cli *transport.SecureConn) {
	t.Helper()
	if err := wire.WriteMessage(cli, wire.NewEnvelope(pb.MessageType_KEY_REPORT_ACK,
		&pb.KeyReportAck{Success: true})); err != nil {
		t.Fatalf("write KEY_REPORT_ACK: %v", err)
	}
}

func readCapturedReport(t *testing.T, reports <-chan *pb.KeyReport) *pb.KeyReport {
	t.Helper()
	select {
	case report := <-reports:
		if report == nil {
			t.Fatal("KEY_REPORT decode failed")
		}
		return report
	case <-time.After(3 * time.Second):
		t.Fatal("KEY_REPORT was not written")
		return nil
	}
}

// TestKeyReportHashOnlyWhenDeliveryKeyFails proves the no-plaintext-downgrade rule at both report call sites.
func TestKeyReportHashOnlyWhenDeliveryKeyFails(t *testing.T) {
	isolateAgentState(t)
	resetDeliveryKeyForTest(t)
	deliveryKeyErr = errors.New("injected delivery key unavailable")

	t.Run("request/reply report", func(t *testing.T) {
		c, cli, reports := startKeyReportCapture(t)
		done := make(chan error, 1)
		go func() { done <- c.reportKey("synthetic-access-key") }()
		report := readCapturedReport(t, reports)
		if report.KeyPlain != "" || len(report.DeliveryPubkey) != 0 || report.KeyHash == "" {
			t.Fatalf("failure report = %+v, want hash-only", report)
		}
		replyRead := make(chan error, 1)
		go func() {
			var env pb.Envelope
			if err := wire.ReadMessage(c.conn, &env); err != nil {
				replyRead <- err
				return
			}
			c.deliverReplies(&env)
			replyRead <- nil
		}()
		acknowledgeKeyReport(t, cli)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("reportKey: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("reportKey did not receive its ACK")
		}
		<-replyRead
	})

	t.Run("direct registration report", func(t *testing.T) {
		c, cli, reports := startKeyReportCapture(t)
		done := make(chan error, 1)
		go func() { done <- c.reportAccessKeyDirect("synthetic-access-key") }()
		report := readCapturedReport(t, reports)
		if report.KeyPlain != "" || len(report.DeliveryPubkey) != 0 || report.KeyHash == "" {
			t.Fatalf("direct failure report = %+v, want hash-only", report)
		}
		acknowledgeKeyReport(t, cli)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("reportAccessKeyDirect: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("direct report did not receive its ACK")
		}
	})
}

// TestKeyDeliverySealFailureSendsNoPlaintext injects an HPKE failure and asserts the result is a structured
// failure with no ciphertext/plaintext, rather than falling back to KeyPlain.
func TestKeyDeliverySealFailureSendsNoPlaintext(t *testing.T) {
	isolateAgentState(t)
	oldSeal := sealAccessKeyForDelivery
	sealAccessKeyForDelivery = func([]byte, []byte, []byte) ([]byte, error) {
		return nil, errors.New("injected HPKE failure")
	}
	t.Cleanup(func() { sealAccessKeyForDelivery = oldSeal })
	if err := SaveAccessKey("synthetic-access-key"); err != nil {
		t.Fatalf("save access key: %v", err)
	}

	cli, agentConn, cleanup := newTestTunnelTCP(t)
	defer cleanup()
	_ = cli
	c := &Client{conn: agentConn, deviceID: "device-test", keyPolicy: "one_time"}
	recipientPriv, _, err := keywrap.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	req := &pb.KeyDeliveryRequest{
		RequestId: "request-seal-failure", RecipientPub: recipientPriv.PublicKey().Bytes(),
	}
	done := make(chan struct{})
	go func() {
		c.handleKeyDeliveryRequest(req)
		close(done)
	}()
	var env pb.Envelope
	if err := wire.ReadMessage(cli, &env); err != nil {
		t.Fatalf("read delivery result: %v", err)
	}
	<-done
	var result pb.KeyDeliveryResult
	if err := proto.Unmarshal(env.Payload, &result); err != nil {
		t.Fatal(err)
	}
	if result.Success || len(result.Ciphertext) != 0 || result.RequestId != req.RequestId || result.Error != "failed to seal the access key" {
		t.Fatalf("seal failure: success=%v ciphertext_bytes=%d request_id_match=%v error=%q",
			result.Success, len(result.Ciphertext), result.RequestId == req.RequestId, result.Error)
	}
}
