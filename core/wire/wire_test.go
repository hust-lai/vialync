package wire

import (
	"bytes"
	"testing"

	pb "github.com/hust-lai/vialync/core/proto"
)

// countingWriter records how many Write calls occurred.
type countingWriter struct {
	buf    bytes.Buffer
	writes int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.buf.Write(p)
}

// TestWriteMessageSingleWrite guards P2-13: header and payload must go out in one Write so concurrent
// callers cannot interleave a length prefix with another message body.
func TestWriteMessageSingleWrite(t *testing.T) {
	w := &countingWriter{}
	if err := WriteMessage(w, &pb.Envelope{Type: pb.MessageType_HEARTBEAT}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if w.writes != 1 {
		t.Fatalf("WriteMessage performed %d writes, want 1", w.writes)
	}
}

// TestMaxMessageSizeFitsTransport guards the P3 residual: the wire payload cap plus its own 4-byte length
// prefix must fit the SecureConn plaintext cap (65535 ciphertext - 16 Noise tag), or a message accepted here
// would fail later in SecureConn.Write with a less obvious error.
func TestMaxMessageSizeFitsTransport(t *testing.T) {
	const secureConnMax = 65535 - 16
	if maxMessageSize+4 > secureConnMax {
		t.Fatalf("wire cap %d + 4-byte header exceeds SecureConn plaintext cap %d", maxMessageSize, secureConnMax)
	}
	if maxMessageSize != secureConnMax-4 {
		t.Fatalf("wire cap = %d, want the exact transport budget %d", maxMessageSize, secureConnMax-4)
	}
}
