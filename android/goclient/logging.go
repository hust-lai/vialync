package goclient

import (
	"sync/atomic"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/hust-lai/vialync/core/log"
)

// debugLogging mirrors the Kotlin BuildConfig.DEBUG flag. Release builds keep the default Warn
// level and the helpers below strip structured fields (device IDs, peer addresses, raw errors),
// so gomobile's stderr bridge never carries sensitive diagnostics into a release logcat.
var debugLogging atomic.Bool

func init() {
	log.SetLevel(zapcore.WarnLevel)
}

// SetDebugLogging is called once from Kotlin before the client opens any tunnel.
func SetDebugLogging(enabled bool) {
	debugLogging.Store(enabled)
	if enabled {
		log.SetLevel(zapcore.DebugLevel)
		return
	}
	log.SetLevel(zapcore.WarnLevel)
}

func logInfo(msg string, fields ...zap.Field) {
	if debugLogging.Load() {
		log.Info(msg, fields...)
	}
}

// logWarn keeps the static message in release but drops fields that may contain device IDs,
// peer addresses, routes or raw server errors.
func logWarn(msg string, fields ...zap.Field) {
	if debugLogging.Load() {
		log.Warn(msg, fields...)
		return
	}
	log.Warn(msg)
}

func logError(msg string, fields ...zap.Field) {
	if debugLogging.Load() {
		log.Error(msg, fields...)
		return
	}
	log.Error(msg)
}
