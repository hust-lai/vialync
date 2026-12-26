package agent

import (
	"errors"
	"fmt"
	"testing"

	"github.com/hust-lai/vialync/core/config"
)

func TestRepeatedLoadErrorLogger(t *testing.T) {
	var logger repeatedLoadErrorLogger
	permission := fmt.Errorf("load config: %w", config.ErrConfigUnreadable)
	ioFailure := errors.New("load config: input/output error")

	if !logger.ShouldLog(permission) {
		t.Fatal("first permission failure must be logged")
	}
	if logger.ShouldLog(permission) {
		t.Fatal("identical repeated permission failure must not flood the log")
	}
	if logger.ShouldLog(permission) {
		t.Fatal("third identical failure must still be suppressed")
	}
	if !logger.ShouldLog(ioFailure) {
		t.Fatal("a different failure must be logged even while the previous one repeats")
	}
	if logger.ShouldLog(ioFailure) {
		t.Fatal("repeated I/O failure must be suppressed")
	}
	if logger.ShouldLog(nil) {
		t.Fatal("successful load is not a warning")
	}
	if !logger.ShouldLog(permission) {
		t.Fatal("the same failure after a successful recovery must be logged again")
	}
}
