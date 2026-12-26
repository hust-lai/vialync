//go:build windows

// update_apply_windows.go implements the daemon side of the UAC-free Windows self-update (Route B).
//
// `vialync update` (a normal user, no UAC) downloads the new binary and verifies its SHA256 against the signed
// release manifest, then delegates the swap+restart here over IPC ("applyupdate") instead of elevating to replace
// the Program Files exe itself. This daemon runs as LocalSystem, so it can write %ProgramFiles% and control the
// services without a prompt.
//
// Security: the daemon does NOT trust the caller. It re-verifies the file INDEPENDENTLY, resolving the expected
// checksum from the daemon's OWN configured update source (the same chain `vialync update` uses) — never from a
// source named in the request — refuses a non-newer version, and only ever replaces its own single installed
// binPath, never an arbitrary path handed to it. Together with the caller-SID gate in handleIPC (interactive
// logged-on user only), a local attacker cannot swap in a forged binary.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// handleApplyUpdate performs the delegated update. It returns a human-readable outcome for the CLI to print.
func handleApplyUpdate(req *ipcRequest) (string, error) {
	u := req.Upd
	if u == nil || strings.TrimSpace(u.Path) == "" {
		return "", fmt.Errorf("缺少更新文件路径")
	}
	if u.Ver == "" {
		return "", fmt.Errorf("缺少目标版本")
	}
	// The asset must be this platform's release binary; a mismatch means the caller is confused or hostile and the
	// hash below would not line up anyway.
	if u.Filename != assetFilenameForThisGo() {
		return "", fmt.Errorf("资产名不匹配：%q（期望 %q）", u.Filename, assetFilenameForThisGo())
	}
	if fi, derr := os.Stat(u.Path); derr != nil || fi.IsDir() {
		return "", fmt.Errorf("更新文件不可用：%s", u.Path)
	}
	// Never downgrade: only a strictly newer, signed release may replace the running one.
	if !versionNewer(u.Ver, Version) {
		return "", fmt.Errorf("目标版本 %s 不高于当前版本 %s；已拒绝降级", u.Ver, Version)
	}
	// Re-check the file against the daemon's own trusted update source (does NOT trust the caller's verification).
	// The resolved hash is kept in memory and re-checked on the STAGED copy right before the rename (see
	// swapBinaryVerified), closing the TOCTOU window opened by the service-stop wait below.
	expectedHash, verr := verifyDelegatedUpdate(u)
	if verr != nil {
		return "", verr
	}

	installed, _ := ServiceInstalled()
	if !installed {
		return "", fmt.Errorf("系统服务未安装，无法委托更新：请以管理员身份运行 `vialync update`")
	}

	// Stop ONLY the agent service (vialyncd) first: the binary cannot be replaced while it is mapped by a running
	// process. vialyncd is restarted onto the new binary below; the link daemon is refreshed separately at the very
	// end (scheduleLinkServiceRestart) — it cannot restart itself while this function runs inside it.
	//
	// `svc.Stop` is ASYNCHRONOUS: it returns while the old process is still shutting down. We MUST wait for SCM
	// to report STOPPED before starting again, because `sc start` during STOP_PENDING returns
	// ERROR_SERVICE_ALREADY_RUNNING (1056) — which StartService treats as success — and then the pending stop
	// completes, leaving the agent stopped while this function reports a successful upgrade.
	if err := StopService(); err != nil {
		return "", fmt.Errorf("停止 vialyncd 服务失败：%w", err)
	}
	if !waitForServiceStopped() {
		return "", fmt.Errorf("vialyncd 未在 15 秒内停止；未替换二进制，请稍后重试 `vialync update`")
	}
	backup, serr := swapBinaryVerified(machineInstallExe(), u.Path, expectedHash)
	if serr != nil {
		_ = StartService() // bring the agent back on the OLD binary
		return "", serr
	}
	if err := StartService(); err != nil {
		return "", fmt.Errorf("已替换二进制，但重启 vialyncd 服务失败：%w", err)
	}
	// Verify the service actually STAYS up: a process that exits during startup (port held by a leftover
	// process, stale agent.pid, config error, ...) would otherwise be reported as a successful upgrade.
	if !waitForServiceRunning(10 * time.Second) {
		return "", fmt.Errorf("已替换二进制，但 vialyncd 启动后未保持运行；请执行 `sc.exe start vialyncd` 并检查事件日志")
	}
	// The link daemon is still the OLD binary. Its IPC authorization and pipe DACL are part of the contract the
	// freshly installed CLI relies on, so leaving it until the next boot makes `vialync devices`/`ssh` fail with
	// stale "需要管理员权限" refusals after every update. Restart it now, from a detached SYSTEM child (this process
	// IS the link service — stopping it here would kill the caller mid-reply).
	scheduleLinkServiceRestart()
	return fmt.Sprintf("已更新到 %s，并重启 vialyncd 与连接服务（旧版本已备份为 %s）", u.Ver, filepath.Base(backup)), nil
}

// scheduleLinkServiceRestart stops and starts the link daemon a few seconds from now, using a detached SYSTEM
// child so it survives this process exiting. Best-effort: a failure only means the new IPC rules take effect on
// the next boot instead of immediately.
func scheduleLinkServiceRestart() {
	// Wait 3s so the current IPC reply is flushed and the caller can exit; then stop+start the service.
	script := "timeout /t 3 /nobreak >nul & sc.exe stop vialynclink >nul 2>&1 & " +
		"timeout /t 2 /nobreak >nul & sc.exe start vialynclink >nul 2>&1"
	cmd := exec.Command("cmd.exe", "/c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x00000008, // DETACHED_PROCESS: keep running after this (link service) process exits
	}
	_ = cmd.Start()
}

// verifyDelegatedUpdate independently re-checks the delegated binary: it recomputes the file's SHA256 and compares
// it with a checksum resolved from the daemon's OWN trusted update source — exactly the chain `vialync update`
// uses (signed manifest → source .sha256 → latest.json).
//
// Two deliberate properties:
//   - The source is derived from the daemon's machine config / env, NEVER from the request, so a caller cannot
//     redirect the lookup to a server it controls (that would let a local user install a forged SYSTEM binary
//     with no UAC).
//   - If no trusted checksum can be obtained, it returns errApplyUpdateFallback (the CLI then falls back to the
//     elevated replace) — it never silently accepts. A MISMATCH, by contrast, is a hard error: verification must
//     not be bypassable by making it fail.
func verifyDelegatedUpdate(u *updateRequest) (string, error) {
	repo := strings.TrimSpace(os.Getenv("VIALYNC_GITHUB_REPO"))
	if repo == "" {
		repo = "hust-lai/vialync"
	}
	src := resolveUpdateSource(repo)
	// Same best-effort manifest fetch as runUpdate (nil when the source is GitHub/absent), so the latest.json
	// per-asset hash is available as the last-resort fallback on a self-hosted mirror.
	var manifest *latestManifest
	if src.baseURL != "" && !src.isGitee {
		if m, merr := fetchLatestManifest(src.baseURL); merr == nil {
			manifest = m
		}
	}
	usedURL := src.assetURL(repo, u.Ver, u.Filename)
	expected, expectedSize, herr := resolveExpectedHash(src, repo, u.Ver, u.Filename, manifest, usedURL)
	if herr != nil {
		return "", fmt.Errorf("校验和签名验证失败：%w", herr)
	}
	if expected == "" {
		return "", fmt.Errorf("%w（来源 %s，文件 %s）", errApplyUpdateFallback, src.desc, u.Filename)
	}
	// AGENT-P1-08: the daemon re-checks the declared size independently, mirroring the CLI path, so a delegated
	// update cannot smuggle in a different-sized file even if the caller already "verified" it.
	if expectedSize >= 0 {
		fi, statErr := os.Stat(u.Path)
		if statErr != nil || fi.Size() != expectedSize {
			actual := int64(-1)
			if statErr == nil {
				actual = fi.Size()
			}
			return "", fmt.Errorf("委托更新文件大小与签名清单不匹配：期望 %d 字节，实际 %d 字节", expectedSize, actual)
		}
	}
	actual, err := sha256File(u.Path)
	if err != nil {
		return "", fmt.Errorf("读取更新文件失败：%w", err)
	}
	if !strings.EqualFold(expected, actual) {
		return "", fmt.Errorf("SHA256 校验失败：期望 %s，实际 %s", expected, actual)
	}
	return expected, nil
}
