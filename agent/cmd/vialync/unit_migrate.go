// unit_migrate.go migrates legacy `vialyncd` systemd units that hardcoded `--cp=<addr>`.
//
// install.sh versions before the Control Plane became config-driven wrote the CP address directly into
// ExecStart (`/usr/local/bin/vialync up --cp=vialync.com:4242 ...`). Once the CP domain changes, that
// stale --cp pins the agent to an unreachable address and the device goes offline — and --cp has the
// highest priority with no fallback (see orderedControlPlaneAddrs), so the newer config.yaml control_plane
// / control_plane_candidates are silently ignored. This helper strips that flag from the unit so the agent
// resolves the CP from config and follows the CP-advertised authoritative list on migration.
//
// It is a silent no-op when: not Linux, the unit is absent, has no --cp, or is not writable (e.g. a
// non-root caller) — callers never fail because of it.
package main

import (
	"os"
	"os/exec"
	"regexp"
	"runtime"
)

// rewriteUnitDropExplicitCP removes a legacy `--cp=` token from the vialyncd ExecStart line (leaving every
// other arg untouched), saves the unit and reloads systemd. It returns whether the unit was actually modified,
// so callers know to daemon-reload/restart and can announce the migration.
func rewriteUnitDropExplicitCP() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	const unit = "/etc/systemd/system/vialyncd.service"
	b, err := os.ReadFile(unit)
	if err != nil {
		return false
	}
	s := string(b)
	re := regexp.MustCompile(`--cp=[^ \t]*`)
	if !re.MatchString(s) {
		return false
	}
	news := re.ReplaceAllString(s, "")
	if news == s {
		return false
	}
	if err := os.WriteFile(unit, []byte(news), 0o644); err != nil {
		return false
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return true
}
