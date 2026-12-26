package log

import (
	"testing"
	"time"

	"go.uber.org/zap"
)

func resetFatalHookForTest(t *testing.T) {
	t.Helper()
	SetFatalHook(nil)
	t.Cleanup(func() { SetFatalHook(nil) })
}

func TestRunFatalHookBoundedWhenHookHangs(t *testing.T) {
	resetFatalHookForTest(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	exited := make(chan struct{})
	hook := func(string, ...zap.Field) {
		close(entered)
		<-release
		close(exited)
	}
	start := time.Now()
	done := runFatalHook(hook, "boom", 60*time.Millisecond)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("runFatalHook waited %v on a hung hook; Fatal must proceed after the timeout", elapsed)
	}
	select {
	case <-entered:
	default:
		t.Fatal("hook was not invoked")
	}
	close(release)
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("hook goroutine did not exit after release")
	}
	// Wait until the hook goroutine has finished sync.Once bookkeeping before t.Cleanup resets it.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runFatalHook goroutine did not finish after release")
	}
}

func TestRunFatalHookWaitsForFastHook(t *testing.T) {
	resetFatalHookForTest(t)
	called := false
	done := runFatalHook(func(string, ...zap.Field) { called = true }, "boom", time.Second)
	<-done
	if !called {
		t.Fatal("fast hook should complete before Fatal proceeds")
	}
}
