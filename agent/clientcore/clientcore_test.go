package clientcore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/core/cpcert"
	pb "github.com/hust-lai/vialync/core/proto"
)

// TestControlPlaneUntrustedErrorKeepsItActionable locks in the user-facing wording for a retired/rotated CP root:
// the raw transport text ("certificate is not signed by a trusted root ... possible MITM") must not be the whole
// answer — the user needs to be told to upgrade. The raw detail stays available under -v.
func TestControlPlaneUntrustedErrorKeepsItActionable(t *testing.T) {
	raw := errors.New(`control plane vialync.cn: control plane certificate is not signed by a trusted root: key_id="cp-2026-12"`)
	plain := controlPlaneUntrustedError(raw, false).Error()
	if !strings.Contains(plain, "vialync update") {
		t.Fatalf("the message must tell the user how to fix it, got %q", plain)
	}
	if strings.Contains(plain, "cp-2026-12") {
		t.Fatalf("raw transport detail must stay out of the default message, got %q", plain)
	}
	verbose := controlPlaneUntrustedError(raw, true).Error()
	if !strings.Contains(verbose, "cp-2026-12") {
		t.Fatalf("-v must include the underlying detail, got %q", verbose)
	}
}

// TestUntrustedSentinelSurvivesTransportAggregate pins the error-chain contract the CLI mapping relies on: the
// per-stage aggregate must preserve cpcert.ErrUntrusted, otherwise "retired root" degrades back to raw text.
func TestUntrustedSentinelSurvivesTransportAggregate(t *testing.T) {
	err := fmt.Errorf("all control-plane front-ends unreachable (udp: %w; tcp: %w)",
		fmt.Errorf("control plane x: %w", cpcert.ErrUntrusted), errors.New("tcp: timeout"))
	if !cpcert.IsUntrusted(err) {
		t.Fatal("ErrUntrusted must survive the multi-%w aggregate")
	}
}

func TestDedupAndHostCollapse(t *testing.T) {
	got := dedupNonEmpty([]string{" a:1 ", "a:1", "", "b:2"})
	want := []string{"a:1", "b:2"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("dedupNonEmpty = %v, want %v", got, want)
	}
	// Same-host port variants collapse; different hosts stay.
	got = dedupByHost([]string{"1.2.3.4:4242", "1.2.3.4:443", "5.6.7.8:4242"})
	if len(got) != 2 || got[0] != "1.2.3.4:4242" || got[1] != "5.6.7.8:4242" {
		t.Fatalf("dedupByHost = %v", got)
	}
}

func TestRejectCode(t *testing.T) {
	if RejectCode(nil) != pb.ErrorCode_ERR_NONE {
		t.Fatal("nil error must map to ERR_NONE")
	}
	if RejectCode(NewReject("plain", pb.ErrorCode_ERR_NONE)) != pb.ErrorCode_ERR_NONE {
		t.Fatal("plain error must map to ERR_NONE")
	}
	if got := RejectCode(NewReject("denied", pb.ErrorCode_ERR_ACCESS_DENIED)); got != pb.ErrorCode_ERR_ACCESS_DENIED {
		t.Fatalf("reject code = %s", got)
	}
}

func TestCanSeek(t *testing.T) {
	if !canSeek(bytes.NewReader([]byte("x"))) {
		t.Error("bytes.Reader must be seekable")
	}
	// An OS pipe looks like a seekable *os.File at the type level but returns ESPIPE at runtime — the same
	// shape as an Android SAF cloud provider fd.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	if canSeek(pr) {
		t.Error("a pipe must not be seekable (SAF cloud provider → restart=true)")
	}
}

func TestRecordTransportError(t *testing.T) {
	// A cancelled context wins over the raw error: the result must read as cancelled, not failed.
	res := FileResult{Name: "a.bin", Size: 10}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	recordTransportError(&res, ctx, errors.New("broken pipe"))
	if !res.Cancelled || res.Error != "cancelled" || res.ErrorCode != pb.ErrorCode_ERR_NONE {
		t.Fatalf("cancelled result = %+v", res)
	}

	// A generic transport failure becomes ERR_FILE_IO with the readable message.
	res = FileResult{Name: "b.bin", Size: 10}
	recordTransportError(&res, context.Background(), errors.New("读取文件会话回复：unexpected EOF"))
	if res.Cancelled || res.Error == "" || res.ErrorCode != pb.ErrorCode_ERR_FILE_IO {
		t.Fatalf("io result = %+v", res)
	}

	// A structured agent rejection keeps its code.
	res = FileResult{Name: "c.bin", Size: 10}
	recordTransportError(&res, context.Background(), &FileOpError{Code: pb.ErrorCode_ERR_FILE_BUSY, Msg: "busy"})
	if res.ErrorCode != pb.ErrorCode_ERR_FILE_BUSY || res.Error != "busy" {
		t.Fatalf("op error result = %+v", res)
	}
}

func TestSecPWDerivationIsStable(t *testing.T) {
	a := DeriveSecPWKey("correct horse")
	b := DeriveSecPWKey("correct horse")
	if len(a) != 32 || !bytes.Equal(a, b) {
		t.Fatalf("derived key length %d / stable=%v", len(a), bytes.Equal(a, b))
	}
	nonce := []byte("nonce")
	if !bytes.Equal(SecPWProof(a, nonce), SecPWProof(b, nonce)) {
		t.Fatal("proof must be deterministic")
	}
	if bytes.Equal(SecPWProof(a, nonce), SecPWProof(DeriveSecPWKey("other"), nonce)) {
		t.Fatal("different passwords must produce different proofs")
	}
}
