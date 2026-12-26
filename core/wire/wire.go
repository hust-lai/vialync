// Package wire provides protobuf message framing on top of io.ReadWriter.
//
// SecureConn is stream-oriented (like TCP), so application-layer framing is needed.
// Frame format: [4-byte big-endian length][protobuf data]
// Max message size 1MB.
//
// The controlplane and agent packages share this package to avoid a cyclic dependency.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"
	pb "github.com/hust-lai/vialync/core/proto"
)

// maxMessageSize is the maximum MARSHALLED payload accepted by WriteMessage. SecureConn carries at most 65535
// bytes of ciphertext, i.e. 65519 bytes of plaintext, MINUS this package's own 4-byte length prefix — so the
// payload cap is 65515. Using 65519 here let a payload that fits this layer fail later in SecureConn with a
// less obvious transport error (P3 residual).
const maxMessageSize = 65535 - 16 - 4

// MaxPayload is the exported form of maxMessageSize, for callers that must size a message (e.g. paginating a
// large report) before handing it to WriteMessage.
const MaxPayload = maxMessageSize

// ErrMessageTooLarge is returned before any bytes are written when a message exceeds maxMessageSize.
var ErrMessageTooLarge = errors.New("wire: message exceeds maximum size")

// WriteMessage sends a protobuf message (length-prefixed).
// The header and payload are written as ONE buffer so concurrent callers can never interleave a length
// prefix with another message's body (P2-13; SecureConn.serializeMessage only covers a single Write).
func WriteMessage(w io.Writer, msg proto.Message) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if len(data) > maxMessageSize {
		return fmt.Errorf("%w: %d bytes (max %d)", ErrMessageTooLarge, len(data), maxMessageSize)
	}

	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(data)))
	copy(buf[4:], data)
	n, werr := w.Write(buf)
	if werr != nil {
		return fmt.Errorf("write: %w", werr)
	}
	if n != len(buf) {
		return fmt.Errorf("write: %w", io.ErrShortWrite)
	}
	return nil
}

// ReadMessage reads a protobuf message.
func ReadMessage(r io.Reader, msg proto.Message) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return fmt.Errorf("read length: %w", err)
	}

	length := binary.BigEndian.Uint32(lenBuf[:])
	if length > maxMessageSize {
		return fmt.Errorf("message too large: %d bytes (max %d)", length, maxMessageSize)
	}

	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return fmt.Errorf("read data: %w", err)
	}

	if err := proto.Unmarshal(data, msg); err != nil {
		return fmt.Errorf("unmarshal: %w", err)
	}
	return nil
}

// NewEnvelope creates a message envelope.
func NewEnvelope(msgType pb.MessageType, payload proto.Message) *pb.Envelope {
	data, err := proto.Marshal(payload)
	if err != nil {
		data = nil
	}
	return &pb.Envelope{
		Type:    msgType,
		Payload: data,
	}
}
