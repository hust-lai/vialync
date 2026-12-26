//go:build windows

package agent

import (
	"fmt"
	"net"
	"os"
	"testing"
	"time"
)

// TestWorkerPipeConcurrentRW reproduces the production pattern: one goroutine keeps a read pending for the
// next frame while another writes a reply on the same connection.
func TestWorkerPipeConcurrentRW(t *testing.T) {
	name := fmt.Sprintf(`\\.\pipe\vialync-fileworker-test-%d`, os.Getpid())
	l := &workerPipeListener{
		path:  name,
		done:  make(chan struct{}),
		ready: make(chan net.Conn, fileWorkerPipeInstances),
	}
	go l.buildLoop()
	defer l.Close()

	var cli net.Conn
	var err error
	for i := 0; i < 40; i++ {
		cli, err = dialWorkerPipe(name)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cli.Close()

	srv, err := l.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer srv.Close()

	// The server is always reading first: a write into a zero-buffer pipe blocks until a reader is pending.
	go func() {
		if _, _, _, rerr := readWorkerFrame(srv); rerr != nil {
			t.Errorf("srv handshake read: %v", rerr)
			return
		}
		if werr := writeWorkerFrame(srv, 0, "init_ack", []byte("y")); werr != nil {
			t.Errorf("srv handshake write: %v", werr)
			return
		}
		if _, op, _, rerr := readWorkerFrame(srv); rerr != nil || op != "open" {
			t.Errorf("srv open read: op=%q err=%v", op, rerr)
			return
		}
		// worker pattern: the op replies from its own goroutine while the loop keeps a read pending
		go func() {
			time.Sleep(100 * time.Millisecond)
			if werr := writeWorkerFrame(srv, 2, "open_ack", []byte("ack")); werr != nil {
				t.Errorf("srv ack write: %v", werr)
			}
		}()
		_, _, _, _ = readWorkerFrame(srv)
	}()

	if err := writeWorkerFrame(cli, 1, "init", []byte("x")); err != nil {
		t.Fatalf("cli write: %v", err)
	}
	if _, op, _, err := readWorkerFrame(cli); err != nil || op != "init_ack" {
		t.Fatalf("cli init_ack: op=%q err=%v", op, err)
	}

	// request
	if err := writeWorkerFrame(cli, 2, "open", []byte("req")); err != nil {
		t.Fatalf("cli open write: %v", err)
	}

	done := make(chan struct{})
	go func() {
		id, op, body, err := readWorkerFrame(cli)
		if err != nil || id != 2 || op != "open_ack" || string(body) != "ack" {
			t.Errorf("cli reply: id=%d op=%q body=%q err=%v", id, op, body, err)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reply never arrived: concurrent read+write on the pipe hangs")
	}
}
