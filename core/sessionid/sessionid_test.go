package sessionid

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestTicketFrameRoundTrip covers the RELAY-P1-02 frame: tickets exceed the small control-frame cap but must
// stay within the dedicated bounded limit.
func TestTicketFrameRoundTrip(t *testing.T) {
	ticket := []byte(strings.Repeat("T", maxFramePayload+128))
	var buf bytes.Buffer
	if err := WriteTicket(&buf, ticket); err != nil {
		t.Fatalf("WriteTicket: %v", err)
	}
	got, err := ReadTicket(&buf)
	if err != nil {
		t.Fatalf("ReadTicket: %v", err)
	}
	if !bytes.Equal(got, ticket) {
		t.Fatal("ticket payload changed in transit")
	}

	// The same payload as a plain session frame must be rejected by the smaller cap.
	var small bytes.Buffer
	if err := writeFrame(&small, FrameSession, string(ticket)); err == nil {
		t.Fatal("oversized session frame should be rejected")
	}

	// A ticket over the ticket cap is rejected before it is sent.
	var tooBig bytes.Buffer
	if err := WriteTicket(&tooBig, make([]byte, maxTicketPayload+1)); err == nil {
		t.Fatal("oversized ticket should be rejected")
	}
}

// TestReadTicketStrict pins that a session/token frame is not accepted where a ticket is required.
func TestReadTicketStrict(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSessionID(&buf, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTicket(&buf); err == nil {
		t.Fatal("ReadTicket must reject a session frame")
	}
}

// TestReadFrameRejectsHugeTicketLength pins the pre-handshake bound: a forged 4-byte length cannot force a
// large allocation.
func TestReadFrameRejectsHugeTicketLength(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{FrameTicket, 0xff, 0xff, 0xff, 0xff})
	if _, _, err := readFrame(&buf); err == nil {
		t.Fatal("a length over the ticket cap must be rejected")
	}
}

func TestProofFrameRoundTripAndStrictSizes(t *testing.T) {
	eph := bytes.Repeat([]byte{0x11}, 32)
	challenge := bytes.Repeat([]byte{0x22}, 32)
	var wire bytes.Buffer
	if err := WriteProofChallenge(&wire, eph, challenge); err != nil {
		t.Fatal(err)
	}
	gotEph, gotChallenge, err := ReadProofChallenge(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotEph, eph) || !bytes.Equal(gotChallenge, challenge) {
		t.Fatal("challenge payload changed in transit")
	}
	if err := WriteProofChallenge(&wire, eph[:31], challenge); err == nil {
		t.Fatal("short ephemeral key must be rejected")
	}
	if err := WriteProofChallenge(&wire, eph, challenge[:31]); err == nil {
		t.Fatal("short challenge must be rejected")
	}

	proof := bytes.Repeat([]byte{0x33}, 32)
	if err := WriteProofResponse(&wire, proof); err != nil {
		t.Fatal(err)
	}
	gotProof, err := ReadProofResponse(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotProof, proof) {
		t.Fatal("proof changed in transit")
	}
	if err := WriteProofResponse(&wire, proof[:31]); err == nil {
		t.Fatal("short proof must be rejected")
	}

	// A declared length over each type's cap is rejected before allocation.
	for _, tc := range []struct {
		typ byte
		len uint32
	}{
		{FrameProofChallenge, proofPayloadSize + 1},
		{FrameProofResponse, proofResponseSize + 1},
	} {
		var forged bytes.Buffer
		forged.Write([]byte{tc.typ, 0, 0, 0, byte(tc.len)})
		if _, _, err := readFrame(&forged); err == nil {
			t.Fatalf("frame type %d with length %d accepted", tc.typ, tc.len)
		}
	}

	// Typed readers reject the wrong frame type and a short payload that still fits the generic cap.
	var wrong bytes.Buffer
	_ = WriteProofResponse(&wrong, proof)
	if _, _, err := ReadProofChallenge(&wrong); err == nil {
		t.Fatal("ReadProofChallenge accepted a response frame")
	}
	var short bytes.Buffer
	_ = writeFrame(&short, FrameProofResponse, string(proof[:31]))
	if _, err := ReadProofResponse(&short); err == nil {
		t.Fatal("ReadProofResponse accepted a 31-byte proof")
	}
}

type timeoutReader struct{}

func (timeoutReader) Read([]byte) (int, error) { return 0, errors.New("i/o timeout") }

func TestProofReadErrorsAreReported(t *testing.T) {
	if _, _, err := ReadProofChallenge(timeoutReader{}); err == nil {
		t.Fatal("challenge read error must be returned")
	}
	if _, err := ReadProofResponse(timeoutReader{}); err == nil {
		t.Fatal("response read error must be returned")
	}
}
