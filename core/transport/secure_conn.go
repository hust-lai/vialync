// secure_conn.go implements SecureConn — a connection encrypted through Noise.
//
// SecureConn implements the io.ReadWriteCloser interface, so upper-layer code can use it like a normal
// connection while all data is transparently encrypted/decrypted.
//
// Message frame format:
//
//	[2-byte big-endian length][ciphertext (plaintext length + 16-byte Noise auth tag)]
//
// Writes are encrypted and reads are decrypted automatically, completely transparent to the caller.

package transport

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// SecureConn is a connection encrypted end-to-end with Noise.
// It implements the io.ReadWriteCloser interface and can be used like a normal connection.
type SecureConn struct {
	stream     io.ReadWriteCloser // underlying transport (a QUIC stream or a relay-forwarded stream)
	closeFunc  func() error       // closes the underlying connection (e.g. a QUIC connection)
	sendCS     *noise.CipherState // encrypts sends
	recvCS     *noise.CipherState // decrypts receives
	remoteAddr net.Addr           // remote address
	peerStatic []byte             // peer's static public key (set in XX mode, nil in NN mode)

	// readBuf holds decrypted plaintext not yet read by the caller
	readBuf []byte

	// writeMu serializes concurrent Writes. Noise CipherState.Encrypt increments an internal nonce, and
	// concurrent writes from multiple goroutines would corrupt the nonce state (the common root cause of
	// P1-C1/C2/C3), so a single encrypted write holds the lock for its whole duration.
	writeMu sync.Mutex
	closed  bool
}

// PeerStatic returns the peer's Noise static public key.
// Available after a handshake in XX mode for identity verification; returns nil in NN mode.
func (c *SecureConn) PeerStatic() []byte {
	return c.peerStatic
}

// SetReadDeadline sets a read deadline on the underlying stream when the transport supports one (QUIC streams
// do) and returns a func that clears it. On streams that expose no deadline (e.g. a net.Pipe) it is a no-op, so
// callers can bound register()/reply waits without breaking relay or in-process transports.
func (c *SecureConn) SetReadDeadline(d time.Duration) (clear func()) {
	return setHandshakeDeadline(c.stream, d)
}

// SetWriteDeadline sets a write deadline on the underlying stream when the transport supports one and
// returns a func that clears it. Used to bound registration/steady-state writes so a peer that stops
// reading cannot stall the caller forever (RELAY-P2-06).
func (c *SecureConn) SetWriteDeadline(d time.Duration) (clear func()) {
	return setWriteDeadline(c.stream, d)
}

// Context returns a context canceled when the underlying transport closes (QUIC streams expose one), or
// context.Background() when the stream has no such signal (e.g. a TCP conn). Long-running callers can derive
// their work context from it so a peer disconnect aborts in-flight work (AGENT-P2-04).
func (c *SecureConn) Context() context.Context {
	if s, ok := c.stream.(interface{ Context() context.Context }); ok {
		if ctx := s.Context(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

// frameBufPool recycles the ciphertext/plaintext buffers used by Read, so a steady stream of frames does not
// allocate (and hand to the GC) a fresh 64 KiB buffer per frame on every connection. Buffers are always
// returned before Read returns, and c.readBuf never aliases one (the leftover bytes are copied out), so a
// recycled buffer can never be observed by another Read.
var frameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxMessageSize)
		return &b
	},
}

func getFrameBuf() *[]byte  { return frameBufPool.Get().(*[]byte) }
func putFrameBuf(b *[]byte) { frameBufPool.Put(b) }

// Read reads and decrypts data into p.
//
// Contract note: Read never returns (0, nil) for a non-empty p. A stream read is allowed to return (0, nil),
// but io.ReadFull — which every frame reader here is built on — loops on that WITHOUT any bound (see
// io.ReadAtLeast), so one zero-progress read turns into a permanent 100%-CPU spin that also allocates a buffer
// per iteration and pins every core through GC (observed on a Windows link daemon: ~6.7M zero-byte read
// syscalls/s). A zero-length message therefore consumes nothing and keeps reading for real payload.
func (c *SecureConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil // zero-length read must not consume a frame
	}

	for {
		if len(c.readBuf) > 0 {
			n := copy(p, c.readBuf)
			c.readBuf = c.readBuf[n:]
			return n, nil
		}

		cipherBuf, plainBuf := getFrameBuf(), getFrameBuf()
		ciphertext, err := readFrameInto(c.stream, *cipherBuf)
		if err != nil {
			putFrameBuf(cipherBuf)
			putFrameBuf(plainBuf)
			return 0, err
		}

		plaintext, err := c.recvCS.Decrypt((*plainBuf)[:0], nil, ciphertext)
		if err != nil {
			putFrameBuf(cipherBuf)
			putFrameBuf(plainBuf)
			return 0, fmt.Errorf("noise decrypt: %w", err)
		}
		if len(plaintext) == 0 {
			putFrameBuf(cipherBuf)
			putFrameBuf(plainBuf)
			continue // empty message (e.g. a control frame with no payload): nothing to hand the caller
		}

		n := copy(p, plaintext)
		if n < len(plaintext) {
			// The remainder must outlive the pooled buffers, so copy just that tail out.
			rest := make([]byte, len(plaintext)-n)
			copy(rest, plaintext[n:])
			c.readBuf = rest
		}
		putFrameBuf(cipherBuf)
		putFrameBuf(plainBuf)
		return n, nil
	}
}

// Write encrypts and writes data.
func (c *SecureConn) Write(p []byte) (int, error) {
	if len(p) > maxMessageSize-16 {
		return 0, fmt.Errorf("%w: %d bytes (max %d)", ErrMessageTooLarge, len(p), maxMessageSize-16)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	ciphertext, err := c.sendCS.Encrypt(nil, nil, p)
	if err != nil {
		return 0, fmt.Errorf("noise encrypt: %w", err)
	}

	if err := writeFrame(c.stream, ciphertext); err != nil {
		return 0, err
	}

	return len(p), nil
}

// Close closes the connection.
func (c *SecureConn) Close() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.stream.Close()
	if c.closeFunc != nil {
		return c.closeFunc()
	}
	return nil
}

// RemoteAddr returns the remote address.
func (c *SecureConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// writeFrame writes a frame: [2-byte big-endian length][data].
func writeFrame(w io.Writer, data []byte) error {
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(data)))

	if _, err := w.Write(header[:]); err != nil {
		return fmt.Errorf("write frame header: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write frame body: %w", err)
	}
	return nil
}

// readFullStrict reads exactly len(buf) bytes from r. Unlike io.ReadFull it refuses to spin when the reader
// stops making progress: returning (0, nil) is legal for a Reader, but io.ReadFull's inner ReadAtLeast loop
// places no bound on it, so a stream wedged in a zero-progress state (a QUIC stream after an abort, a
// half-closed socket) pins a CPU core forever instead of surfacing an error. Bounding it turns such a wedged
// stream into an ordinary connection error, which the caller already handles by tearing the connection down.
func readFullStrict(r io.Reader, buf []byte) error {
	// Far beyond anything a healthy stream does (a healthy reader either makes progress or blocks on the
	// network); this exists only to break a genuinely stuck reader.
	const maxZeroReads = 64
	zero := 0
	for n := 0; n < len(buf); {
		nn, err := r.Read(buf[n:])
		n += nn
		if err != nil {
			if err == io.EOF && n > 0 {
				return io.ErrUnexpectedEOF // same contract as io.ReadFull
			}
			return err
		}
		if nn == 0 {
			zero++
			if zero >= maxZeroReads {
				return fmt.Errorf("read stalled: %d consecutive zero-byte reads", zero)
			}
			continue
		}
		zero = 0
	}
	return nil
}

// readFrameInto is readFrame into a caller-supplied buffer. buf must be at least maxMessageSize long; the
// returned slice aliases buf. Used by SecureConn.Read with pooled buffers to avoid a per-frame allocation.
func readFrameInto(r io.Reader, buf []byte) ([]byte, error) {
	var header [2]byte
	if err := readFullStrict(r, header[:]); err != nil {
		return nil, fmt.Errorf("read frame header: %w", err)
	}

	length := int(binary.BigEndian.Uint16(header[:]))
	if length > len(buf) {
		return nil, fmt.Errorf("frame too large: %d bytes (buffer %d)", length, len(buf))
	}

	data := buf[:length]
	if err := readFullStrict(r, data); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}

	return data, nil
}

// readFrame reads a frame: first the 2-byte length, then that many bytes of data.
// The length field is a uint16, so its maximum is 65535 (= maxMessageSize), which the Write side (see
// SecureConn.Write) is responsible for limiting — hence it can never overflow here and needs no extra check.
func readFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if err := readFullStrict(r, header[:]); err != nil {
		return nil, fmt.Errorf("read frame header: %w", err)
	}

	length := binary.BigEndian.Uint16(header[:])

	data := make([]byte, length)
	if err := readFullStrict(r, data); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}

	return data, nil
}
