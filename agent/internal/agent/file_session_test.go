package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// ===== pure helpers =====

func TestSanitizeInboxName(t *testing.T) {
	valid := []string{"a.txt", "photo.jpg", "报告 2026.pdf", "a.b.c", "a_b-c", "123"}
	for _, name := range valid {
		if got, err := sanitizeInboxName(name); err != nil || got != name {
			t.Errorf("sanitizeInboxName(%q) = %q, %v; want unchanged", name, got, err)
		}
	}
	invalid := []string{
		"", ".", "..", "../evil.txt", "a/b", `a\b`, "a:b", "CON", "con.txt", "NUL.log",
		"COM1", "com9.dat", "LPT3.txt", "trailing ", "trailing.", "tab\tname", "nul\x00byte",
	}
	for _, name := range invalid {
		if _, err := sanitizeInboxName(name); err == nil {
			t.Errorf("sanitizeInboxName(%q) accepted an invalid name", name)
		}
	}
	long := make([]byte, 201)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := sanitizeInboxName(string(long)); err == nil {
		t.Error("sanitizeInboxName accepted a 201-byte name")
	}
}

func TestContentKeyAndPromises(t *testing.T) {
	a := contentKey("report.pdf", 100)
	if a != contentKey("report.pdf", 100) {
		t.Fatal("contentKey is not stable for the same (name,size)")
	}
	if a == contentKey("report.pdf", 101) || a == contentKey("report2.pdf", 100) {
		t.Fatal("contentKey must differ when name or size differs")
	}

	sum := sha256.Sum256([]byte("x"))
	hexSum := hex.EncodeToString(sum[:])
	if !promisesCompatible("", sum[:]) || !promisesCompatible(hexSum, nil) {
		t.Error("a one-sided promised SHA must stay compatible")
	}
	if !promisesCompatible(hexSum, sum[:]) {
		t.Error("matching promised SHAs must be compatible")
	}
	other := sha256.Sum256([]byte("y"))
	if promisesCompatible(hexSum, other[:]) {
		t.Error("different promised SHAs must not resume")
	}
}

func TestResolveFinalNameConflict(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open root: %v", err)
	}
	defer root.Close()

	got, err := resolveFinalName(root, "a.txt")
	if err != nil || got != "a.txt" {
		t.Fatalf("first name = %q, %v", got, err)
	}
	for _, name := range []string{"a.txt", "a (1).txt"} {
		f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		f.Close()
	}
	got, err = resolveFinalName(root, "a.txt")
	if err != nil || got != "a (2).txt" {
		t.Fatalf("conflict name = %q, %v; want %q", got, err, "a (2).txt")
	}
}

// ===== protocol end-to-end =====

type fileTestClient struct {
	conn *transport.SecureConn
}

func (c *fileTestClient) send(t *testing.T, mt pb.MessageType, msg proto.Message) {
	t.Helper()
	if err := wire.WriteMessage(c.conn, wire.NewEnvelope(mt, msg)); err != nil {
		t.Fatalf("write %s: %v", mt, err)
	}
}

func (c *fileTestClient) recv(t *testing.T) *pb.Envelope {
	t.Helper()
	type result struct {
		env *pb.Envelope
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var env pb.Envelope
		err := wire.ReadMessage(c.conn, &env)
		ch <- result{&env, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read reply: %v", r.err)
		}
		return r.env
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for a file-session reply")
		return nil
	}
}

// startFileSession enables the inbox, runs one real file session over an in-memory Noise tunnel, performs
// the HELLO/ACK handshake and returns the client handle.
func startFileSession(t *testing.T, inbox string, tune func(*FileServiceConfig)) *fileTestClient {
	t.Helper()
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())
	cfg := FileServiceConfig{Enabled: true, InboxDir: inbox, MaxFileSize: 10 << 20, Quota: 1 << 30}
	if tune != nil {
		tune(&cfg)
	}
	ConfigureFileService(cfg)
	t.Cleanup(func() { ConfigureFileService(FileServiceConfig{Enabled: false}) })

	cli, agentConn, cleanup := newTestTunnel(t)
	t.Cleanup(cleanup)
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())

	c := &fileTestClient{conn: cli}
	c.send(t, pb.MessageType_FILE_SESSION_HELLO, &pb.FileSessionHello{
		ProtocolVersion: fileProtocolVersion,
		MaxChunkSize:    fileChunkSize,
	})
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_SESSION_ACK {
		t.Fatalf("handshake reply type = %s, want FILE_SESSION_ACK", env.Type)
	}
	var ack pb.FileSessionAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if !ack.Success {
		t.Fatalf("handshake failed: %s (%s)", ack.Error, ack.ErrorCode)
	}
	if ack.MaxChunkSize != uint32(fileChunkSize) {
		t.Errorf("max chunk = %d, want %d", ack.MaxChunkSize, fileChunkSize)
	}
	return c
}

func recvPutAck(t *testing.T, c *fileTestClient) *pb.FilePutAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_PUT_ACK {
		t.Fatalf("reply type = %s, want FILE_PUT_ACK", env.Type)
	}
	var ack pb.FilePutAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FilePutAck: %v", err)
	}
	return &ack
}

func recvWriteAck(t *testing.T, c *fileTestClient) *pb.FileWriteAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_WRITE_ACK {
		t.Fatalf("reply type = %s, want FILE_WRITE_ACK", env.Type)
	}
	var ack pb.FileWriteAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FileWriteAck: %v", err)
	}
	return &ack
}

func recvPutEndAck(t *testing.T, c *fileTestClient) *pb.FilePutEndAck {
	t.Helper()
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_PUT_END_ACK {
		t.Fatalf("reply type = %s, want FILE_PUT_END_ACK", env.Type)
	}
	var ack pb.FilePutEndAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal FilePutEndAck: %v", err)
	}
	return &ack
}

// TestFileSessionDisabled: with file_access off a file session is refused up front, never served.
func TestFileSessionDisabled(t *testing.T) {
	ConfigureFileService(FileServiceConfig{Enabled: false})
	cli, agentConn, cleanup := newTestTunnel(t)
	defer cleanup()
	go handleFileSession(agentConn, "p2p", "", "test-remote", "test-peer", time.Now())

	c := &fileTestClient{conn: cli}
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_SESSION_ACK {
		t.Fatalf("reply type = %s, want FILE_SESSION_ACK", env.Type)
	}
	var ack pb.FileSessionAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_DISABLED {
		t.Fatalf("disabled session ack = success:%v code:%s, want ERR_FILE_DISABLED", ack.Success, ack.ErrorCode)
	}
}

func TestFileSessionReceivesFile(t *testing.T) {
	inbox := t.TempDir()
	c := startFileSession(t, inbox, nil)

	data := []byte("hello vialync inbox")
	sum := sha256.Sum256(data)

	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{
		RequestId: "r1", Name: "hello.txt", Size: uint64(len(data)), PromisedSha256: sum[:],
	})
	put := recvPutAck(t, c)
	if !put.Success || put.ResumeOffset != 0 || put.StoredName != "hello.txt" {
		t.Fatalf("put ack = %+v", put)
	}

	c.send(t, pb.MessageType_FILE_WRITE, &pb.FileWrite{RequestId: "r1", Offset: 0, Data: data})
	wack := recvWriteAck(t, c)
	if !wack.Success || wack.NextOffset != uint64(len(data)) {
		t.Fatalf("write ack = %+v", wack)
	}

	c.send(t, pb.MessageType_FILE_PUT_END, &pb.FilePutEnd{RequestId: "r1", Sha256: sum[:]})
	eack := recvPutEndAck(t, c)
	if !eack.Success || eack.StoredName != "hello.txt" || eack.Size != uint64(len(data)) {
		t.Fatalf("end ack = %+v", eack)
	}

	got, err := os.ReadFile(filepath.Join(inbox, "hello.txt"))
	if err != nil {
		t.Fatalf("read received file: %v", err)
	}
	if string(got) != string(data) {
		t.Errorf("received content = %q, want %q", got, data)
	}
	// The .part and its sidecar must be gone after finalization.
	parts, err := os.ReadDir(filepath.Join(inbox, filePartDir))
	if err != nil {
		t.Fatalf("read parts dir: %v", err)
	}
	if len(parts) != 0 {
		t.Errorf("parts dir still holds %d entries after finalization", len(parts))
	}
}

func TestFileSessionNameConflictAppendsSuffix(t *testing.T) {
	inbox := t.TempDir()
	if err := os.WriteFile(filepath.Join(inbox, "dup.txt"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	c := startFileSession(t, inbox, nil)

	data := []byte("new")
	sum := sha256.Sum256(data)
	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "r", Name: "dup.txt", Size: uint64(len(data))})
	if ack := recvPutAck(t, c); !ack.Success {
		t.Fatalf("put failed: %s", ack.Error)
	}
	c.send(t, pb.MessageType_FILE_WRITE, &pb.FileWrite{RequestId: "r", Offset: 0, Data: data})
	recvWriteAck(t, c)
	c.send(t, pb.MessageType_FILE_PUT_END, &pb.FilePutEnd{RequestId: "r", Sha256: sum[:]})
	eack := recvPutEndAck(t, c)
	if !eack.Success || eack.StoredName != "dup (1).txt" {
		t.Fatalf("end ack = %+v, want stored name %q", eack, "dup (1).txt")
	}

	if got, _ := os.ReadFile(filepath.Join(inbox, "dup.txt")); string(got) != "old" {
		t.Errorf("existing file was overwritten: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(inbox, "dup (1).txt")); string(got) != "new" {
		t.Errorf("conflict file content = %q, want %q", got, "new")
	}
}

func TestFileSessionRejectsBadInputs(t *testing.T) {
	base := t.TempDir()
	inbox := filepath.Join(base, "inbox")
	c := startFileSession(t, inbox, func(cfg *FileServiceConfig) {
		cfg.MaxFileSize = 10
		cfg.Quota = 16
	})

	// Path traversal / reserved names are refused before any file is created.
	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "bad", Name: "../evil.txt", Size: 1})
	if ack := recvPutAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_INVALID_NAME {
		t.Fatalf("traversal ack = %+v, want ERR_FILE_INVALID_NAME", ack)
	}
	if _, err := os.Stat(filepath.Join(base, "evil.txt")); err == nil {
		t.Fatal("path traversal wrote outside the inbox")
	}

	// Per-file cap.
	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "big", Name: "big.bin", Size: 11})
	if ack := recvPutAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_TOO_LARGE {
		t.Fatalf("too-large ack = %+v, want ERR_FILE_TOO_LARGE", ack)
	}

	// Quota: 9-byte file fits the per-file cap but not the 16-byte inbox quota once the sidecar is counted.
	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "q1", Name: "q1.bin", Size: 9})
	if ack := recvPutAck(t, c); !ack.Success {
		t.Fatalf("first put failed: %s", ack.Error)
	}
	c.send(t, pb.MessageType_FILE_ABORT, &pb.FileAbort{RequestId: "q1"})
	if env := c.recv(t); env.Type != pb.MessageType_FILE_ABORT_ACK {
		t.Fatalf("abort reply type = %s", env.Type)
	}
	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "q2", Name: "q2.bin", Size: 9})
	if ack := recvPutAck(t, c); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_QUOTA {
		t.Fatalf("quota ack = %+v, want ERR_FILE_QUOTA", ack)
	}
}

func TestFileSessionRejectsBadOffsetAndHash(t *testing.T) {
	inbox := t.TempDir()
	c := startFileSession(t, inbox, nil)

	data := []byte("0123456789")
	c.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "r", Name: "off.txt", Size: uint64(len(data))})
	if ack := recvPutAck(t, c); !ack.Success {
		t.Fatalf("put failed: %s", ack.Error)
	}

	// A sparse/hole write is refused and reports the true offset.
	c.send(t, pb.MessageType_FILE_WRITE, &pb.FileWrite{RequestId: "r", Offset: 4, Data: data[4:]})
	wack := recvWriteAck(t, c)
	if wack.Success || wack.ErrorCode != pb.ErrorCode_ERR_FILE_OFFSET || wack.NextOffset != 0 {
		t.Fatalf("offset ack = %+v, want ERR_FILE_OFFSET with next_offset 0", wack)
	}

	// Correct write, wrong whole-file SHA: the part must be discarded, nothing appears in the inbox.
	c.send(t, pb.MessageType_FILE_WRITE, &pb.FileWrite{RequestId: "r", Offset: 0, Data: data})
	if wack := recvWriteAck(t, c); !wack.Success || wack.NextOffset != uint64(len(data)) {
		t.Fatalf("write ack = %+v", wack)
	}
	wrong := sha256.Sum256([]byte("not the data"))
	c.send(t, pb.MessageType_FILE_PUT_END, &pb.FilePutEnd{RequestId: "r", Sha256: wrong[:]})
	eack := recvPutEndAck(t, c)
	if eack.Success || eack.ErrorCode != pb.ErrorCode_ERR_FILE_HASH {
		t.Fatalf("hash ack = %+v, want ERR_FILE_HASH", eack)
	}
	if _, err := os.Stat(filepath.Join(inbox, "off.txt")); err == nil {
		t.Fatal("a hash mismatch must not produce a final file")
	}
	parts, _ := os.ReadDir(filepath.Join(inbox, filePartDir))
	if len(parts) != 0 {
		t.Errorf("hash mismatch left %d part entries (expected the part to be deleted)", len(parts))
	}
}

// TestFileSessionResumeAcrossSessions: an aborted transfer leaves a .part, and the next session resumes at
// the acknowledged offset instead of restarting.
func TestFileSessionResumeAcrossSessions(t *testing.T) {
	inbox := t.TempDir()
	data := []byte("resume-me-please")
	sum := sha256.Sum256(data)

	// Session 1: declare the file, write the first 6 bytes, then abort.
	c1 := startFileSession(t, inbox, nil)
	c1.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "a", Name: "resume.txt", Size: uint64(len(data))})
	if ack := recvPutAck(t, c1); !ack.Success || ack.ResumeOffset != 0 {
		t.Fatalf("first put ack = %+v", ack)
	}
	c1.send(t, pb.MessageType_FILE_WRITE, &pb.FileWrite{RequestId: "a", Offset: 0, Data: data[:6]})
	if ack := recvWriteAck(t, c1); !ack.Success || ack.NextOffset != 6 {
		t.Fatalf("first write ack = %+v", ack)
	}
	c1.send(t, pb.MessageType_FILE_ABORT, &pb.FileAbort{RequestId: "a"})
	env := c1.recv(t)
	if env.Type != pb.MessageType_FILE_ABORT_ACK {
		t.Fatalf("abort reply type = %s", env.Type)
	}
	var aack pb.FileAbortAck
	if err := proto.Unmarshal(env.Payload, &aack); err != nil {
		t.Fatalf("unmarshal abort ack: %v", err)
	}
	if !aack.Success || aack.ResumeOffset != 6 {
		t.Fatalf("abort ack success=%v resume_offset=%d, want resume_offset 6", aack.Success, aack.ResumeOffset)
	}
	_ = c1.conn.Close()

	// Session 2: same (name,size) resumes at 6 and completes.
	c2 := startFileSession(t, inbox, nil)
	c2.send(t, pb.MessageType_FILE_PUT_META, &pb.FilePutMeta{RequestId: "b", Name: "resume.txt", Size: uint64(len(data))})
	if ack := recvPutAck(t, c2); !ack.Success || ack.ResumeOffset != 6 {
		t.Fatalf("resume put ack = %+v, want resume_offset 6", ack)
	}
	c2.send(t, pb.MessageType_FILE_WRITE, &pb.FileWrite{RequestId: "b", Offset: 6, Data: data[6:]})
	if ack := recvWriteAck(t, c2); !ack.Success || ack.NextOffset != uint64(len(data)) {
		t.Fatalf("resume write ack = %+v", ack)
	}
	c2.send(t, pb.MessageType_FILE_PUT_END, &pb.FilePutEnd{RequestId: "b", Sha256: sum[:]})
	if ack := recvPutEndAck(t, c2); !ack.Success {
		t.Fatalf("resume end ack = %+v", ack)
	}
	got, err := os.ReadFile(filepath.Join(inbox, "resume.txt"))
	if err != nil {
		t.Fatalf("read resumed file: %v", err)
	}
	if string(got) != string(data) {
		t.Errorf("resumed content = %q, want %q", got, data)
	}
}

// TestFileTunnelRoutesToInbox verifies the real dispatch: kind="file" over handleTunnelConn is served by the
// inbox handler and never dials sshd.
func TestFileTunnelRoutesToInbox(t *testing.T) {
	inbox := t.TempDir()
	ConfigureFileService(FileServiceConfig{Enabled: true, InboxDir: inbox, MaxFileSize: 1 << 20, Quota: 1 << 20})
	defer ConfigureFileService(FileServiceConfig{Enabled: false})
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir())

	sshd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer sshd.Close()
	dialed := make(chan struct{}, 1)
	go func() {
		conn, aerr := sshd.Accept()
		if aerr == nil {
			dialed <- struct{}{}
			_ = conn.Close()
		}
	}()

	cli, agentConn, cleanup := newTestTunnel(t)
	defer cleanup()
	go handleTunnelConn(agentConn, sshd.Addr().String(), &peerIntroContext{sessionKind: SessionKindFile})

	c := &fileTestClient{conn: cli}
	c.send(t, pb.MessageType_FILE_SESSION_HELLO, &pb.FileSessionHello{ProtocolVersion: fileProtocolVersion})
	env := c.recv(t)
	if env.Type != pb.MessageType_FILE_SESSION_ACK {
		t.Fatalf("reply type = %s, want FILE_SESSION_ACK", env.Type)
	}
	var ack pb.FileSessionAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil || !ack.Success {
		t.Fatalf("handshake ack success=%v error=%q, unmarshal err %v", ack.Success, ack.Error, err)
	}

	select {
	case <-dialed:
		t.Fatal("file session dialed sshd")
	default:
	}
}
