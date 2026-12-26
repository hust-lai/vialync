//go:build windows

package main

import (
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// Link-service watchdog: the agent service runs as LocalSystem, so it can restart vialynclink through SCM
// when the daemon is still "Running" but its IPC pipe no longer answers. This is the self-healing backstop
// for the named-pipe leak/hang class: users should never need an admin terminal or Restart-Service.
const (
	linkWatchdogInterval   = 30 * time.Second // how often to probe the daemon
	linkWatchdogFailLimit  = 3                // consecutive failures (~90s) before restarting
	linkWatchdogRetryAfter = 5 * time.Minute  // cooldown after a failed restart attempt
)

func startLinkServiceWatchdog() {
	if !linkDaemonAsService() || !isSuperuser() {
		return // no link service installed, or not running with SCM rights
	}
	go func() {
		failures := 0
		var retryAfter time.Time
		ticker := time.NewTicker(linkWatchdogInterval)
		defer ticker.Stop()
		for range ticker.C {
			if time.Now().Before(retryAfter) {
				continue
			}
			installed, err := LinkServiceInstalled()
			if err != nil || !installed {
				failures = 0
				continue
			}
			if !linkServiceRunning() {
				// A deliberately stopped service is not a hang; the CLI starts it on demand.
				failures = 0
				continue
			}
			info, ierr := readLinkInfo()
			if ierr != nil || !linkInfoUsable(info) || probeLinkIPC(info) != nil {
				failures++
				log.Warn("link watchdog: service unresponsive",
					zap.Int("consecutive", failures), zap.Error(ierr))
			} else {
				failures = 0
				continue
			}
			if failures < linkWatchdogFailLimit {
				continue
			}
			failures = 0
			log.Warn("link watchdog: restarting unresponsive link service", zap.String("service", linkServiceName))
			if serr := stopServiceNamed(linkServiceName); serr != nil {
				log.Warn("link watchdog: stop failed", zap.Error(serr))
				retryAfter = time.Now().Add(linkWatchdogRetryAfter)
				continue
			}
			time.Sleep(500 * time.Millisecond)
			if serr := startServiceNamed(linkServiceName); serr != nil {
				log.Warn("link watchdog: start failed", zap.Error(serr))
				retryAfter = time.Now().Add(linkWatchdogRetryAfter)
				continue
			}
			log.Info("link watchdog: link service restarted")
		}
	}()
}
