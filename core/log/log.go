// Package log provides a global wrapper around zap logging.
//
// Usage:
//
//	log.Info("connected", zap.String("addr", addr))
//	log.Fatal("init failed", zap.Error(err))
//
// Defaults to development mode (colored console output); production mode switches to JSON via Init(false).
//
// CLI clients (ssh/sftp/forward/doctor) default to "quiet mode": SetLevel lowers the level to ERROR and
// disables stack traces — candidate failures such as WARN during connection are normal and should not
// print call stacks that scare the user; use -v to switch back to Debug when troubleshooting.
package log

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	loggerPtr atomic.Pointer[zap.Logger]
	devMode   atomic.Bool // records the current mode (set by Init); SetLevel keeps console/JSON encoding accordingly
	// fileSink tracks the file opened by InitFile so switching sinks closes the old descriptor instead of leaking
	// it (on Windows an open handle also blocks deleting the log file).
	fileSink struct {
		mu sync.Mutex
		f  *os.File
	}
)

// closeFileSink flushes and closes a sink previously installed by InitFile (no-op otherwise).
func closeFileSink() {
	fileSink.mu.Lock()
	f := fileSink.f
	fileSink.f = nil
	fileSink.mu.Unlock()
	if f != nil {
		_ = f.Sync()
		_ = f.Close()
	}
}

// fatalHook is invoked (exactly once) right before log.Fatal exits the process. Crash/diagnostic
// reporting hooks wire into this so a fatal error can be reported to the control plane even though
// os.Exit(1) inside Fatal skips deferred functions. The hook runs synchronously, so it should be
// quick (or time-box its own network work); it must not itself log at Fatal level.
var (
	fatalHook     func(msg string, fields ...zap.Field)
	fatalHookOnce sync.Once
	fatalHookMu   sync.Mutex
)

// SetFatalHook installs a callback invoked (at most once) immediately before log.Fatal terminates the
// process. Pass nil to unset it.
func SetFatalHook(h func(msg string, fields ...zap.Field)) {
	fatalHookMu.Lock()
	defer fatalHookMu.Unlock()
	fatalHook = h
	fatalHookOnce = sync.Once{}
}

func init() {
	// Default to development mode; fall back to Nop to avoid a panic on failure
	loggerPtr.Store(zap.NewNop())
	devMode.Store(true)
	build(true, zapcore.DebugLevel)
}

// Init initializes the logger: dev=true is development mode (colored console), false is production (JSON).
func Init(dev bool) {
	closeFileSink()
	devMode.Store(dev)
	build(dev, zapcore.DebugLevel)
}

// InitFile redirects the global logger to append-only JSON written to the file at path (created if missing),
// at Info level and above. Used by the long-lived link daemon when it runs as a Windows SYSTEM service, whose
// stdout/stderr are otherwise discarded in session 0 — without this, establish-time diagnostics that reveal
// where the daemon is stuck are invisible. It is a separate sink: no console output, so nothing is doubled.
// Best-effort diagnostics; callers ignore the error (they keep whatever sink was active before).
func InitFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	core := zapcore.NewCore(
		zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()),
		zapcore.AddSync(f),
		zapcore.InfoLevel,
	)
	loggerPtr.Store(zap.New(core))
	devMode.Store(false)
	// Switch the pointer before retiring the previous file so no new write targets it.
	fileSink.mu.Lock()
	old := fileSink.f
	fileSink.f = f
	fileSink.mu.Unlock()
	if old != nil {
		_ = old.Sync()
		_ = old.Close()
	}
	return nil
}

// SetLevel adjusts the global log level and disables stack traces.
// Used by CLI clients to switch between quiet-by-default (ErrorLevel) and -v debugging (DebugLevel).
// Note: this disables automatic stack traces (zap's development mode prints call stacks from WARN up by
// default) so that normal warnings during connection (e.g. a candidate address timeout) do not become a
// large stack dump.
func SetLevel(lvl zapcore.Level) {
	build(devMode.Load(), lvl)
}

// build rebuilds the logger for the given mode and level.
func build(dev bool, lvl zapcore.Level) {
	var cfg zap.Config
	if dev {
		cfg = zap.NewDevelopmentConfig()
	} else {
		cfg = zap.NewProductionConfig()
	}
	cfg.Level = zap.NewAtomicLevelAt(lvl)
	// Disable automatic stack traces (WARN during connection is normal; do not print a call stack)
	cfg.DisableStacktrace = true
	l, err := cfg.Build()
	if err != nil {
		loggerPtr.Store(zap.NewNop())
		return
	}
	loggerPtr.Store(l)
}

// L returns the underlying zap.Logger, for passing a logger to third-party libraries.
func L() *zap.Logger { return loggerPtr.Load() }

// Debug/Info/Warn/Error/Fatal are convenience functions for the common log levels.
func Debug(msg string, fields ...zap.Field) { loggerPtr.Load().Debug(msg, fields...) }
func Info(msg string, fields ...zap.Field)  { loggerPtr.Load().Info(msg, fields...) }
func Warn(msg string, fields ...zap.Field)  { loggerPtr.Load().Warn(msg, fields...) }
func Error(msg string, fields ...zap.Field) { loggerPtr.Load().Error(msg, fields...) }

// fatalHookTimeout is the hard ceiling for a fatal hook before log.Fatal proceeds to terminate. A hook
// may do best-effort network I/O (crash reporting) but must never prevent a fatal process from exiting:
// a blocked hook keeps systemd seeing an active-but-dead service and prevents automatic restart.
const fatalHookTimeout = 4 * time.Second

func Fatal(msg string, fields ...zap.Field) {
	// Invoke the installed report hook exactly once before terminating. os.Exit inside the underlying
	// logger.Fatal skips defers, so the hook is the only reliable place to report a fatal.
	fatalHookMu.Lock()
	hook := fatalHook
	fatalHookMu.Unlock()
	if hook != nil {
		runFatalHook(hook, msg, fatalHookTimeout, fields...)
	}
	loggerPtr.Load().Fatal(msg, fields...)
}

// runFatalHook invokes h at most once and waits at most timeout for it to return. If the hook hangs
// (e.g. crash-report network I/O on a dead connection), Fatal must still reach logger.Fatal/os.Exit.
// The returned channel is closed when the hook goroutine has fully finished (including sync.Once bookkeeping);
// production callers ignore it, while tests use it to avoid racing SetFatalHook cleanup.
func runFatalHook(h func(string, ...zap.Field), msg string, timeout time.Duration, fields ...zap.Field) <-chan struct{} {
	done := make(chan struct{})
	if h == nil {
		close(done)
		return done
	}
	if timeout <= 0 {
		timeout = fatalHookTimeout
	}
	go func() {
		defer close(done)
		fatalHookOnce.Do(func() { h(msg, fields...) })
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
	return done
}

// Sync flushes the log buffer; call before the program exits.
func Sync() { _ = loggerPtr.Load().Sync() }
