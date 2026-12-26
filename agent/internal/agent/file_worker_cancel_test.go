package agent

import (
	"context"
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/hust-lai/vialync/core/proto"
)

// TestWorkerRoundTripCancel pins the AGENT-P2-04 cancellation path: a cancelled context sends a cancel frame
// for the in-flight id, returns promptly, and the connection is never reused (a late reply would desync the
// request/reply stream).
func TestWorkerRoundTripCancel(t *testing.T) {
	agentConn, serverConn := net.Pipe()
	defer serverConn.Close()
	ops := &workerFileOps{conn: agentConn}
	defer ops.Close()

	gotCancel := make(chan bool, 1)
	go func() {
		id, op, _, err := readWorkerFrame(serverConn)
		if err != nil || op != "list" {
			gotCancel <- false
			return
		}
		// Do not reply: wait for the agent's cancel frame instead.
		_, cop, body, err := readWorkerFrame(serverConn)
		if err != nil || cop != "cancel" || len(body) != 8 || binary.BigEndian.Uint64(body) != id {
			gotCancel <- false
			return
		}
		gotCancel <- true
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	ack := ops.ListCtx(ctx, &pb.FileList{RootId: "home"})
	if ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("cancelled list = success=%v code=%s", ack.Success, ack.ErrorCode)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancellation took %v", elapsed)
	}
	select {
	case ok := <-gotCancel:
		if !ok {
			t.Fatal("worker did not receive a cancel frame matching the request id")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not receive the cancel frame")
	}

	// The connection is marked broken: the next request fails closed instead of reading a stale reply.
	if again := ops.List(&pb.FileList{RootId: "home"}); again.Success {
		t.Fatal("a cancelled connection must not be reused")
	}
}

// TestLocalFileOpsContextCancel proves the in-process backend honors cancellation too (directory scan and
// digest hashing check ctx between batches/chunks).
func TestLocalFileOpsContextCancel(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.txt"), "hello")
	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: root}})
	svc := &fileService{roots: roots, rootByID: rootMap(roots)}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if ack := ops.ListCtx(ctx, &pb.FileList{RootId: "home"}); ack.Success {
		t.Fatal("cancelled directory scan must fail")
	}
	open := ops.OpenCtx(ctx, &pb.FileOpen{RootId: "home", Path: "a.txt", WantSha256: true})
	if open.Success || open.ErrorCode != pb.ErrorCode_ERR_FILE_WORKER_UNAVAILABLE {
		t.Fatalf("cancelled hash = success=%v code=%s", open.Success, open.ErrorCode)
	}
}
