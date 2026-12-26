package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/core/config"
)

func newUpdateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update",
		Short: "更新到最新版本（可用 --check 仅检查）",
		Long: "检查最新版本，与本地版本比较，若有新版本则下载、校验其 SHA256、替换二进制文件并重启代理服务。\n" +
			"下载源：默认使用内置镜像 https://download.vialync.cn（读取 <base>/latest.json 获取版本与校验和，国内无需访问 GitHub）；\n" +
			"若 install.sh 已将镜像或基础 URL（--base-url / --mirror）记录到配置文件，则优先复用该来源。\n" +
			"任一来源不可用时会自动回退到 GitHub Release（多源回退）。\n" +
			"用法：\n" +
			"  vialync update            # 若有新版本则升级；已是最新则不做任何操作\n" +
			"  vialync update --check    # 仅检查是否有新版本，不下载也不替换\n" +
			"  vialync update -y         # 升级前跳过交互式确认\n" +
			"\n" +
			"Linux：替换 /usr/local/bin/vialync（需要 sudo/root 写权限），然后重启 vialyncd 服务；" +
			"桌面会话里的托盘与文件传输 worker 检测到新二进制后会自行重启，无需手动处理。\n" +
			"Windows：系统服务安装下需要管理员权限（确认后弹出 UAC），下载与校验只做一次；已经安装连接守护进程服务（vialynclink）时，" +
			"由它以 SYSTEM 身份完成文件替换与服务重启。便携安装（无系统服务）无需管理员。",
		Run: runUpdate,
	}
	cmd.Flags().Bool("check", false, "仅检查是否存在新版本，不下载也不安装")
	cmd.Flags().BoolP("yes", "y", false, "升级前跳过交互式确认（用于非交互环境）")
	cmd.Flags().String("repo", "", "GitHub 仓库（owner/repo，默认 hust-lai/vialync，或使用 VIALYNC_GITHUB_REPO 环境变量）")
	cmd.Flags().String("version", "", "强制指定版本（如 v0.1.0）；默认为最新版本")
	cmd.Flags().Bool("force", false, "允许用发布版替换开发构建（否则开发构建不会被自动替换）")
	cmd.Flags().String("base-url", "", "本次更新使用的自建源基础 URL（覆盖配置文件，仅对本次生效；例如 https://download.vialync.cn）")
	return cmd
}

// updatePubKeyB64 holds the base64-encoded Ed25519 public key used to verify the offline signature over the
// release checksums manifest (P0-1①). It is injected at build time via `-ldflags "-X main.updatePubKeyB64=..."`.
// Empty disables offline-signature enforcement for builds where no key has been provisioned yet; such builds
// still validate against the (GitHub-authoritative) unsigned per-asset SHA256 from fix P0-1③. This is the
// release-integrity key, distinct from the device signing key.
var updatePubKeyB64 string

// elevateAssumeYes is set before an elevation that follows a confirmation the user already gave (the Y/n prompt
// below). elevateToRoot then appends --yes, so the elevated console does not ask the same question a second time.
// Only meaningful on Windows, where update may re-run itself elevated.
var elevateAssumeYes bool

// defaultUpdateBase is the built-in download source used when config.yaml records no update_base_url.
// It is the project's own mirror (https, gzip_static-enabled), which is far faster than GitHub Releases from
// mainland China; install.sh records the same value into the config at install time, so this default mainly
// covers hand-written configs and installs that predate that. GitHub Release stays available as the last
// candidate in downloadCandidates, so a dead/unpublished mirror degrades instead of breaking.
//
// Like Version it is a var rather than a const so a downstream/enterprise build can repoint it at its own
// mirror without touching the source:
//
//	go build -ldflags "-X main.defaultUpdateBase=https://mirror.example.com"
//
// Setting it to the empty string disables the built-in default (updates then start from GitHub).
var defaultUpdateBase = "https://download.vialync.cn"

// isDevelopmentVersion identifies builds that must not be auto-replaced by a release without --force.
func isDevelopmentVersion(current string) bool {
	return current == "开发构建（无版本）" || strings.HasPrefix(current, "0.0.1-dev") || strings.HasPrefix(current, "dev")
}

// updateAvailable preserves the existing version ordering used by both check-only and actual updates.
func updateAvailable(current, latest string) bool {
	return versionNewer(latest, current)
}

// updateCheckOnly reports whether this invocation only queries and prints the available version.
// It is evaluated in PersistentPreRunE before runUpdate, after Cobra has parsed local flags. A check-only
// invocation neither downloads nor replaces the binary, so it must never trigger sudo/UAC even when the
// machine identity and update configuration are root-only.
func updateCheckOnly(cmd *cobra.Command) bool {
	if cmd == nil || cmd.Name() != "update" {
		return false
	}
	check, err := cmd.Flags().GetBool("check")
	return err == nil && check
}

func runUpdate(cmd *cobra.Command, args []string) {
	checkOnly, _ := cmd.Flags().GetBool("check")
	assumeYes, _ := cmd.Flags().GetBool("yes")
	repo, _ := cmd.Flags().GetString("repo")
	pinVer, _ := cmd.Flags().GetString("version")
	if repo == "" {
		repo = os.Getenv("VIALYNC_GITHUB_REPO")
	}
	if repo == "" {
		repo = "hust-lai/vialync"
	}

	// Resolve the binary download source: install.sh records the source used to install (--mirror gitee or
	// --base-url) into ~/.vialync/config.yaml, so an update reuses the same (fast) source. A --base-url flag
	// overrides that for this run only (handy to try a mirror before committing it to config).
	src := resolveUpdateSource(repo)
	if bu, _ := cmd.Flags().GetString("base-url"); strings.TrimSpace(bu) != "" {
		src = sourceFromBase(forceHTTPS(bu))
	}

	filename := assetFilenameForThisGo()

	// Ask a self-hosted/mirror source for its latest.json FIRST, so version discovery also works without
	// GitHub (api.github.com is frequently unreachable from mainland China). A --version pin bypasses discovery.
	var manifest *latestManifest
	if src.baseURL != "" && !src.isGitee {
		if m, merr := fetchLatestManifest(src.baseURL); merr == nil {
			manifest = m
		} else {
			statusf("自建源 latest.json 不可用（%v），回退到 GitHub 查询版本。", merr)
		}
	}

	current := Version
	if current == "" {
		current = "开发构建（无版本）"
	}

	// 1. discover the target version: --version pin > self-hosted latest.json > GitHub Release API.
	var latest string
	switch {
	case pinVer != "":
		latest = pinVer
		if !strings.HasPrefix(latest, "v") {
			latest = "v" + latest
		}
	case manifest != nil:
		latest = manifest.Version
		statusf("已从自建源获取最新版本：%s", latest)
	default:
		// Public REST API, no token needed; anonymous quota 60/hour/IP is enough.
		statusf("正在检查 %s 的最新版本...", repo)
		release, rerr := fetchGitHubRelease(repo, pinVer)
		if rerr != nil {
			failf("查询发布版失败：%v", rerr)
		}
		latest = release.TagName
	}
	force, _ := cmd.Flags().GetBool("force")
	statusf("当前版本：%s   最新版本：%s", current, latest)

	if checkOnly {
		// Checking must remain useful for development builds too: it performs no replacement and therefore
		// does not need the --force guard that protects actual updates from accidental downgrade.
		if updateAvailable(current, latest) {
			statusf("发现新版本：%s → %s（运行 `vialync update` 升级）", current, latest)
		} else {
			statusf("已是最新版本；无需更新 ✓")
		}
		return
	}

	// P2-30: a dev build (unreleased source build / default "0.0.1-dev" / empty version) must not be silently
	// auto-replaced by an arbitrary release tag — versionNewer treats it as always newer, which would
	// "downgrade" a developer's local build to any published tag. Refuse unless --force is given.
	if !force && isDevelopmentVersion(current) {
		failf("这是开发构建（%s）；拒绝自动用发布版 %s 替换它。传入 --force 可强制执行。",
			current, latest)
	}

	if !updateAvailable(current, latest) {
		statusf("已是最新版本；无需更新 ✓")
		return
	}

	// 2. interactive confirmation
	fmt.Println()
	fmt.Printf("升级到版本 %s 并替换当前 vialync 可执行文件？是否继续？\n", latest)
	if !assumeYes {
		if !readConfirm("[Y/n] ") {
			statusf("已取消。")
			return
		}
	}

	// 2b. Windows system-service install: the binary lives in %ProgramFiles% and the IPC op that swaps it
	// (`applyupdate`) is a machine-wide write, so the SYSTEM link daemon accepts the delegation only from an
	// ELEVATED caller. Elevate HERE — after the user confirmed, before any download — so the package is fetched
	// exactly once and the question is asked exactly once. Previously this decision was made from "is the daemon
	// reachable": the daemon was reachable but refused the non-elevated caller, so the command downloaded and
	// verified the package, fell back to UAC, and the elevated copy downloaded the SAME package again.
	if runtime.GOOS == "windows" && !isWindowsAdmin() {
		if installed, _ := ServiceInstalled(); installed {
			elevateAssumeYes = true       // the Y/n prompt above already answered the elevated copy's prompt
			elevateToRoot(elevateVisible) // never returns
		}
	}

	// 3. locate the current exe path (target replacement location).
	exePath, err := os.Executable()
	if err != nil {
		failf("无法定位当前可执行文件：%v", err)
	}
	statusf("正在下载 %s，来源：%s", filename, src.desc)

	// Multi-source fallback: the configured source is tried first, GitHub last. A user whose mirror works never
	// touches GitHub for the binary, yet a dead mirror does not break the update.
	githubAssetURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, latest, filename)
	var tmp, usedURL string
	var derr error
	for _, cand := range downloadCandidates(src, repo, latest, filename) {
		if tmp, derr = downloadToTemp(cand); derr == nil {
			usedURL = cand
			break
		}
		statusf("  来源不可用（%v），尝试下一个…", derr)
	}
	if tmp == "" {
		failf("下载失败：%v（你可以从 %s 手动下载并替换 %s）", derr, githubAssetURL, exePath)
	}
	defer os.Remove(tmp)

	// 4. SHA256 verification. The hash must not come from the binary's own server alone (a compromised mirror
	//    could pair its binary with a matching checksum). resolveExpectedHash prefers, in order: the signed
	//    checksums.txt manifest (verified against the embedded public key, independent of the binary's server),
	//    the unsigned .sha256 served next to the binary, then the self-hosted latest.json's own hash.
	statusf("正在校验 SHA256 ...")
	expectedHash, expectedSize, herr := resolveExpectedHash(src, repo, latest, filename, manifest, usedURL)
	if herr != nil {
		failfClean(tmp, "%v", herr)
	}
	if expectedHash == "" {
		failfClean(tmp, "无法获取校验和；升级已取消。")
	}
	// AGENT-P1-08: a signed v1 manifest declares the asset size; re-check it against the downloaded file so a
	// truncated/padded download (or a swapped same-hash-impossible — but size binds the metadata) is rejected
	// before the binary is ever executed. Skipped only for the dev-only unsigned fallback (size == -1).
	if expectedSize >= 0 {
		fi, statErr := os.Stat(tmp)
		if statErr != nil || fi.Size() != expectedSize {
			actual := int64(-1)
			if statErr == nil {
				actual = fi.Size()
			}
			failfClean(tmp, "下载文件大小与签名清单不匹配：期望 %d 字节，实际 %d 字节。为安全起见升级已取消。", expectedSize, actual)
		}
	}
	actualHash, err := sha256File(tmp)
	if err != nil {
		failfClean(tmp, "计算 SHA256 失败：%v", err)
	}
	if !strings.EqualFold(expectedHash, actualHash) {
		failfClean(tmp, "SHA256 校验失败：期望 %s，实际得到 %s。为安全起见，请重新运行或手动升级。", expectedHash, actualHash)
	}
	statusf("SHA256 校验通过 ✓")

	// 5. replace the exe (platform-dependent)
	switch runtime.GOOS {
	case "windows":
		// Delegate the swap+restart to the SYSTEM link daemon over IPC when it is available (it re-verifies the
		// binary against the signed manifest itself). This is reached already elevated in system-service mode (see
		// step 2b), so it only decides WHO performs the machine-wide write — never whether one is needed.
		if msg, handled := delegateUpdateToLinkDaemon(tmp, filename, latest); handled {
			statusf("%s", msg)
			break
		}
		// The daemon could not delegate (unreachable, portable mode, or an OLDER daemon that lacks the op). Do the
		// swap in-process. In system-service mode that means writing %ProgramFiles%; the elevation above normally
		// already happened, but keep this guard for the `--no-elevate`/tray context. Portable mode needs no admin.
		if serviceInstalled, _ := ServiceInstalled(); serviceInstalled && !isWindowsAdmin() {
			elevateToRoot(elevateVisible) // never returns on success
		}
		if msg := windowsUpdateReplace(tmp, exePath); msg != "" {
			statusf("%s", msg)
		}
	default:
		// Linux / macOS: the executable can usually be replaced atomically (rename overwrites).
		// Preserve the binary being replaced as <exe>.prev first, so a bad release can be rolled back —
		// automatically (by the self-check below) or by hand on a device we can no longer reach.
		backupPath := exePath + ".prev"
		backupErr := copyFile(exePath, backupPath, 0755)

		// Non-root users fail writing /usr/local/bin; hint sudo friendly then.
		if err := copyFile(tmp, exePath, 0755); err != nil {
			if os.IsPermission(err) || strings.Contains(err.Error(), "permission") {
				// P1-6: os.Exit bypasses the deferred os.Remove(tmp), so drop the downloaded temp file here
				// before hinting, rather than leaking it.
				_ = os.Remove(tmp)
				statusf("替换 %s 需要写权限。请使用 sudo 重新运行：", exePath)
				statusf("  sudo vialync update")
				os.Exit(1)
			}
			// P1-6 residual: this branch also failed to clean up the downloaded binary. Use failfClean so the
			// temp file is removed on any real write error, not just after SHA/signature verification.
			failfClean(tmp, "写入新版本失败：%v", err)
		}
		statusf("已替换：%s ✓", exePath)
		if backupErr == nil {
			statusf("旧版本已备份：%s（异常时可回滚）", backupPath)
		} else {
			statusf("提示：未能备份旧版本（%v）；升级失败时将无法自动回滚。", backupErr)
		}

		// Self-check the freshly installed binary BEFORE restarting the service. Restarting vialyncd tears
		// down every tunnel it hosts, so on a remote-over-tunnel upgrade a binary that cannot even run would
		// drop the connection and take the device off the network with no way back in. `version` is a local,
		// side-effect-free command, so running it proves the platform/arch matches and the file is intact.
		if err := selfCheckBinary(exePath); err != nil {
			if backupErr == nil {
				if rerr := copyFile(backupPath, exePath, 0755); rerr != nil {
					failfClean(tmp, "新版本自检失败（%v），且回滚失败（%v）；服务未重启，请手动修复。", err, rerr)
				}
				statusf("已回滚到升级前的版本 ✓")
			}
			failfClean(tmp, "新版本自检失败：%v；服务未重启，当前仍是旧版本。", err)
		}
		statusf("新版本自检通过 ✓")

		// 6. restart the vialyncd systemd service (Linux only).
		// Give a hint (no error exit) when without root permission.
		if runtime.GOOS == "linux" && commandExists("systemctl") {
			// Drop any legacy hardcoded --cp from the unit (see unit_migrate.go) before restarting, so a
			// migrated CP domain keeps this device connected. Runs as root (update needs it to replace the
			// binary), so the write/reload normally succeeds.
			if rewriteUnitDropExplicitCP() {
				statusf("已从 vialyncd 单元中移除硬编码的控制平面（现从配置解析）✓")
			}
			// If this update is running inside a `vialync ssh` tunnel, restarting vialyncd tears down the very
			// tunnel carrying this session: the user's connection WILL drop, and anything printed after the
			// restart can never reach them (there is no channel left). So warn BEFORE restarting and give the
			// message a moment to render; the restart itself is then the disconnect, which is expected.
			overTunnel := updateRunsOverVialyncTunnel()
			if overTunnel {
				statusf("注意：本机 vialync 代理即将重启，当前连接会断开。")
				statusf("      二进制已替换完成；请稍候几秒后重新连接。")
				_ = os.Stderr.Sync() // best-effort: flush the notice before the tunnel goes away
				time.Sleep(1500 * time.Millisecond)
			}
			statusf("正在重启 vialyncd 服务...")
			// Always queue the restart asynchronously. Restarting vialyncd stops the old agent, and stopping it
			// is exactly what tears down every tunnel it hosts — so when this update runs inside a `vialync ssh`
			// session the blocking form sits at "正在重启…" until the session is gone, and whatever it would
			// have printed afterwards can never reach the user. On a slow shutdown it also keeps the user
			// waiting for systemd's whole stop timeout. A genuine failure (no permission / unit missing) is
			// still reported immediately by systemctl itself.
			restartCmd := exec.Command("systemctl", "--no-block", "restart", "vialyncd")
			out, serr := restartCmd.CombinedOutput()
			if serr != nil {
				// no permission / service not present etc.: friendly hint
				warnMsg := "重启 vialyncd 失败；请手动运行："
				if os.Geteuid() != 0 {
					warnMsg = "重启 vialyncd 需要 sudo；请手动运行："
				}
				statusf("%s  sudo systemctl restart vialyncd", warnMsg)
				if len(out) > 0 {
					statusf("  详情：%s", strings.TrimSpace(string(out)))
				}
			} else if overTunnel {
				// The restart is queued and the session is about to be cut by it; the notice above was printed
				// first on purpose, because this line usually does not make it back to the user.
				statusf("已请求重启 vialyncd 服务 ✓（连接即将断开，请稍后重新连接）")
			} else if waitServiceActive("vialyncd", 15*time.Second) {
				statusf("vialyncd 服务已重启 ✓")
			} else {
				statusf("已请求重启 vialyncd 服务 ✓（服务仍在重启中，可用 `systemctl status vialyncd` 查看）")
			}
			// Also refresh the root link daemon: it is a separate long-running process, and its IPC authorization
			// and socket mode are part of the contract the freshly installed CLI expects. Leaving it until the next
			// boot would make `vialync devices`/`ssh` fail with stale refusals after every update. --no-block keeps
			// this from hanging on its shutdown (the update may itself be holding an IPC connection).
			_ = exec.Command("systemctl", "--no-block", "restart", "vialynclink").Run()
		}
	}

	// 6b. Windows: reconcile the two desktop-facing pieces the agent service cannot handle from Session 0.
	//   - vialyncd must actually be RUNNING. The delegated update is executed BY the link daemon (which schedules
	//     its own restart only after replying), so its stop→start hand-over can race the pending stop; verify and
	//     start it here instead of trusting the delegated success message.
	//   - a tray must be up. The old tray re-execs onto the new binary while the old agent's shutdown may be
	//     killing trays, so wait out that hand-over before deciding whether to spawn (see the helper).
	if runtime.GOOS == "windows" {
		ensureAgentRunningAfterUpdate()
		ensureTrayAfterUpdate()
	}

	statusf("升级完成：%s → %s", current, latest)
	// The tray and the user-context file-worker watch their own binary on disk, so an upgrade needs no logout or
	// manual pkill: they hand over within a few seconds. State it here because the user otherwise has no way to know
	// whether the desktop side also moved to the new build.
	statusf("桌面托盘会在数秒内自动重启以加载新版本（文件传输 worker 也会随之更换），无需手动操作。")
}

// errApplyUpdateFallback signals that the DAEMON could not obtain a trusted checksum for this asset, so it
// declines to install and asks the CLI to fall back to the elevated, in-process replace. It is deliberately
// distinct from a verification FAILURE (a mismatching hash): that must abort, never fall back, or a forged
// binary could be installed by simply making verification impossible.
var errApplyUpdateFallback = errors.New("无法从当前更新源获取校验和")

// isApplyUpdateFallback reports whether a delegated-update error means "cannot verify here, fall back".
func isApplyUpdateFallback(err error) bool { return errors.Is(err, errApplyUpdateFallback) }

// delegateUpdateToLinkDaemon hands the already-downloaded+verified binary to the SYSTEM link daemon over IPC
// ("applyupdate"), so a non-elevated Windows user self-updates with NO UAC. It returns (message, handled):
// handled=false means the daemon is unavailable and the caller should fall back to the in-process replace.
// A daemon that REACHED us and refused (e.g. failed re-verification) is reported as a real error and exits 1 —
// we must not silently fall back to elevation there, which would bypass the daemon's independent check.
func delegateUpdateToLinkDaemon(tmp, filename, ver string) (string, bool) {
	// Delegation only applies in system-service mode: the daemon replaces the single %ProgramFiles% exe. In
	// portable mode there is nothing for it to own, and the in-process replace needs no admin anyway.
	if installed, _ := ServiceInstalled(); !installed {
		return "", false
	}
	if installed, err := LinkServiceInstalled(); err != nil || !installed {
		return "", false
	}
	info, err := readLinkInfo()
	if err != nil {
		return "", false
	}
	c, err := dialLinkIPC(info)
	if err != nil {
		return "", false
	}
	defer c.Close()
	// Only path/filename/version are sent: the daemon resolves the update SOURCE from its own machine config, so
	// a caller can never redirect verification to a server it controls (which would defeat the whole gate).
	req := ipcRequest{T: "applyupdate", Token: info.Token, Upd: &updateRequest{
		Path: tmp, Filename: filename, Ver: ver,
	}}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return "", false
	}
	var rep ipcReply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return "", false
	}
	if rep.T != "ok" {
		// Two refusals mean "the daemon cannot do it here, do it in-process instead":
		//   - "fallback": the daemon could not obtain a trusted checksum for this asset;
		//   - "无效请求": an OLDER daemon (installed before the applyupdate op) does not know this request.
		// The administrative gate is also a fallback, not a hard failure: a non-elevated caller cannot be
		// authorized for this machine-wide write, so the CLI must re-run elevated (UAC) instead of exiting
		// with a bare "需要管理员权限". Any OTHER refusal (e.g. a mismatching hash) is a hard error and is
		// NEVER retried via elevation, which would bypass that check.
		if rep.T == "fallback" || strings.TrimSpace(rep.Msg) == "无效请求" || isAdminRequiredErr(errors.New(rep.Msg)) {
			statusf("连接守护进程无法在当前权限下完成更新（%s），回退为提权更新（将弹出 UAC）。", strings.TrimSpace(rep.Msg))
			return "", false
		}
		failf("委托连接守护进程更新失败：%s", strings.TrimSpace(rep.Msg))
	}
	return strings.TrimSpace(rep.Msg), true
}

// updateSource is the resolved binary download source for `vialync update`. It mirrors what install.sh
// recorded at install (VIALYNC_BASE_URL / --mirror gitee) so an update reuses the same (fast) source that
// installed the binary, instead of a Gitee/self-hosted install silently upgrading from slow GitHub.
type updateSource struct {
	baseURL string // download base ("" = default official GitHub)
	isGitee bool   // true when baseURL is a Gitee release (path shape /releases/download/<tag>/<file>)
	desc    string // human-readable description for progress output
}

// resolveUpdateSource picks the download source: the source recorded in ~/.vialync/config.yaml at install
// wins; when none is recorded the built-in defaultUpdateBase (the project's own mirror) is used, and only
// when that is empty as well does the update start from GitHub. GitHub Release is still appended as the last
// candidate by downloadCandidates, so a mirror that is down or not yet published degrades instead of failing.
//
// P0-1②: the source is forced to https. The core update attack is a local low-privilege user rewriting
// `update_base_url` to point at their own HTTP server: when an admin later runs `vialync update` the binary
// and its same-origin checksum come from the attacker. Requiring https means the hostname must be CA-trusted
// by the system, so the attacker cannot mint a valid certificate for their server. Any non-https configured
// URL is promoted to https (never downgraded); a plaintext source therefore cannot be silently used.
func resolveUpdateSource(repo string) updateSource {
	s := sourceFromBase(forceHTTPS(defaultUpdateBase))
	if c, err := config.Load(); err == nil {
		switch {
		case c.UpdateMirror == "gitee" || (c.UpdateBaseURL != "" && strings.Contains(c.UpdateBaseURL, "gitee.com")):
			s.baseURL = forceHTTPS(c.UpdateBaseURL)
			if s.baseURL == "" { // mirror set without base URL: default the gitee mirror repo (same name as GitHub)
				s.baseURL = "https://gitee.com/" + repo
			}
			s.isGitee = true
			s.desc = "Gitee mirror " + s.baseURL
		case c.UpdateBaseURL != "":
			s.baseURL = forceHTTPS(c.UpdateBaseURL)
			s.isGitee = false
			s.desc = s.baseURL
		}
	}
	return s
}

// forceHTTPS returns base coerced to an https:// URL. A URL with any non-https scheme (e.g. http) is
// rewritten to https; a blank/unparseable value returns "". This guarantees the update source is never a
// plaintext MITM-able endpoint (P0-1②). Official https://gitee.com / https://<self-host>.com pass through.
func forceHTTPS(base string) string {
	base = strings.TrimRight(base, "/")
	if base == "" {
		return ""
	}
	if !strings.Contains(base, "://") {
		return "https://" + base
	}
	u, err := url.Parse(base)
	if err != nil {
		return "https://" + base
	}
	// Loopback may stay on http: it cannot be MITM'd from the network, and it lets a self-hosted source be
	// exercised locally. Anything else is promoted to https (never downgraded), so a remote plaintext source
	// can never serve a binary+checksum pair.
	if !(isLoopbackHost(u.Hostname()) && (u.Scheme == "http" || u.Scheme == "https")) && u.Scheme != "https" {
		u.Scheme = "https"
	}
	return strings.TrimRight(u.String(), "/")
}

// isLoopbackHost reports whether h names the local machine (localhost / 127.0.0.0/8 / ::1).
func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// sourceFromBase wraps a raw base URL into an updateSource (self-hosted, or Gitee when the host is gitee.com).
func sourceFromBase(base string) updateSource {
	if base == "" {
		return updateSource{desc: "GitHub Release"}
	}
	if strings.Contains(base, "gitee.com") {
		return updateSource{baseURL: base, isGitee: true, desc: "Gitee mirror " + base}
	}
	return updateSource{baseURL: base, desc: base}
}

// latestManifest is the metadata document a self-hosted/mirror source serves at <base>/latest.json so the CLI
// can discover the newest version AND the per-asset SHA256 without reaching GitHub. Paths are relative to
// <base>, matching the layout the release workflow publishes and a mirror should rsync:
//
//	<base>/latest.json
//	<base>/v<ver>/vialync-<os>-<arch>[.exe] (+ .sha256, checksums.txt, checksums.txt.sig)
//
// Example: {"version":"v0.3.0",
//
//	"assets":{"vialync-linux-amd64":"<sha256hex>","vialync-windows-amd64.exe":"<sha256hex>"},
//	"checksums":"v0.3.0/checksums.txt",
//	"checksums_sig":"v0.3.0/checksums.txt.sig"}
type latestManifest struct {
	Version      string            `json:"version"`
	Assets       map[string]string `json:"assets"`        // filename -> sha256 (hex)
	Checksums    string            `json:"checksums"`     // checksums.txt path relative to base (optional)
	ChecksumsSig string            `json:"checksums_sig"` // checksums.txt.sig path relative to base (optional)
}

// fetchLatestManifest GETs <base>/latest.json.
func fetchLatestManifest(base string) (*latestManifest, error) {
	body, err := httpGetRaw(strings.TrimRight(base, "/") + "/latest.json")
	if err != nil {
		return nil, err
	}
	var m latestManifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("解析 latest.json 失败：%w", err)
	}
	if strings.TrimSpace(m.Version) == "" {
		return nil, fmt.Errorf("latest.json 缺少 version 字段")
	}
	return &m, nil
}

// downloadCandidates returns the ordered asset URLs to try: the configured source first, GitHub Release last.
func downloadCandidates(src updateSource, repo, tag, filename string) []string {
	var out []string
	add := func(u string) {
		if u == "" {
			return
		}
		for _, x := range out {
			if x == u {
				return
			}
		}
		out = append(out, u)
	}
	add(src.assetURL(repo, tag, filename))
	// A self-hosted base may also serve the asset at its bare root (install.sh's `latest` form).
	if src.baseURL != "" && !src.isGitee {
		add(strings.TrimRight(src.baseURL, "/") + "/" + filename)
	}
	add(fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, filename))
	return out
}

// checksumBase returns the base URL hosting the release's checksums.txt / checksums.txt.sig for the given
// source, or "" when none applies.
func checksumBase(src updateSource, repo, tag string, manifest *latestManifest) string {
	if src.baseURL != "" && !src.isGitee {
		if manifest != nil && manifest.Checksums != "" {
			rel := strings.Trim(manifest.Checksums, "/")
			if i := strings.LastIndex(rel, "/"); i >= 0 {
				return strings.TrimRight(src.baseURL, "/") + "/" + rel[:i]
			}
			return strings.TrimRight(src.baseURL, "/")
		}
		return fmt.Sprintf("%s/v%s", src.baseURL, strings.TrimPrefix(tag, "v"))
	}
	if src.baseURL != "" && src.isGitee {
		return fmt.Sprintf("%s/releases/download/%s", src.baseURL, tag)
	}
	return fmt.Sprintf("https://github.com/%s/releases/download/%s", repo, tag)
}

// resolveExpectedHash returns the trusted SHA256 (and declared byte size) for filename.
//   - non-nil error ⇒ abort (a signed manifest was present but its signature/release/key binding was invalid: fail closed).
//   - "" with nil error ⇒ no hash could be obtained; the caller cancels the update too.
//
// size is -1 when no signed manifest bound it (the dev-only unsigned fallback); a signed v1 manifest always
// returns the declared size, which the caller re-checks against the downloaded file before replacing the exe.
func resolveExpectedHash(src updateSource, repo, tag, filename string, manifest *latestManifest, usedURL string) (hash string, size int64, err error) {
	size = -1
	// P2-10 residual: a release build without the embedded update public key has no signature layer at all, so
	// a mirror/controller could hand out an unsigned same-origin .sha256. Dev builds keep the unsigned path for
	// local testing, but a versioned build refuses to update without the key.
	keys, _, kerr := parseTrustedKeys()
	if kerr != nil {
		return "", -1, kerr
	}
	keyEmbedded := len(keys) > 0
	if !keyEmbedded && !isDevBuild() {
		return "", -1, fmt.Errorf("此构建未内嵌更新校验公钥，签名校验不可用；拒绝执行未签名更新，请重新安装官方发布版")
	}

	if keyEmbedded {
		// AGENT-P2-05: once a signature has been verified it is the ONLY trust source. A missing/malformed entry
		// must abort; falling back to an unsigned .sha256 would let a compromised mirror pair a malicious binary
		// with a matching unsigned checksum. signedChecksumHashAt also enforces the v1 header (release + key_id
		// binding) and returns the declared size.
		h, sz, checked, verr := signedChecksumHashAt(checksumBase(src, repo, tag, manifest), tag, filename)
		if verr != nil {
			return "", -1, fmt.Errorf("校验和签名验证失败：%w", verr)
		}
		if !checked {
			return "", -1, fmt.Errorf("已嵌入更新公钥，但发布版未提供可验证的 checksums.txt；拒绝回退到未签名校验")
		}
		if h == "" {
			return "", -1, fmt.Errorf("已验签的 checksums.txt 未列出资产 %s；拒绝回退到未签名校验", filename)
		}
		return h, sz, nil
	}

	// Unsigned fallback: ONLY for dev builds with no embedded key (checked above). size stays -1 (unbound).
	// b) unsigned per-asset .sha256: alongside the binary just downloaded, then the GitHub asset as a backup.
	shaURLs := make([]string, 0, 2)
	if usedURL != "" {
		shaURLs = append(shaURLs, usedURL+".sha256")
	}
	shaURLs = append(shaURLs, fmt.Sprintf("https://github.com/%s/releases/download/%s/%s.sha256", repo, tag, filename))
	for _, u := range shaURLs {
		if s, err := httpGetTrimmedLimit(u, maxChecksumFileBytes); err == nil {
			if h := shaLineFirstField(s); h != "" {
				return h, -1, nil
			}
		}
	}
	// c) the self-hosted latest.json's own per-asset hash (same-origin as the binary; last resort).
	if manifest != nil {
		if h := strings.ToLower(strings.TrimSpace(manifest.Assets[filename])); validSHA256Hex(h) {
			return h, -1, nil
		}
	}
	return "", -1, nil
}

// validSHA256Hex reports whether s is exactly a 64-character hex SHA-256 (no truncation/expansion).
func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// assetURL returns the release-asset download URL for the resolved source.
func (s updateSource) assetURL(repo, tag, filename string) string {
	if s.baseURL != "" {
		if s.isGitee {
			return fmt.Sprintf("%s/releases/download/%s/%s", s.baseURL, tag, filename)
		}
		// self-hosted pinned path (matches install.sh --base-url with a pinned version)
		return fmt.Sprintf("%s/v%s/%s", s.baseURL, strings.TrimPrefix(tag, "v"), filename)
	}
	return fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, filename)
}

func readConfirm(prompt string) bool {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	line := strings.ToLower(strings.TrimSpace(readLine(reader)))
	if line == "" {
		// Empty answer. (P3-43) Default Yes ONLY on an interactive terminal (the user pressing Enter to
		// accept the [Y/n] default). When stdin is not a terminal (a pipe/script/ProxyCommand re-invocation)
		// an unattended run must not proceed against intent, so an empty piped answer defaults to No.
		if isTTY(os.Stdin) {
			return true
		}
		return false
	}
	return line == "y" || line == "yes"
}

// ghRelease is the minimal GitHub release descriptor we consume for self-update metadata.
type ghRelease struct {
	TagName string `json:"tag_name"`
}

// fetchGitHubRelease fetches the given release entry via the GitHub REST API.
func fetchGitHubRelease(repo, pinVer string) (*ghRelease, error) {
	u := ""
	if pinVer == "" {
		u = fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	} else {
		tag := pinVer
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		u = fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", repo, tag)
	}
	body, err := httpGetTrimmed(u)
	if err != nil {
		return nil, err
	}
	var r ghRelease
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		return nil, fmt.Errorf("解析 GitHub 发布版失败：%w", err)
	}
	if r.TagName == "" {
		return nil, fmt.Errorf("发布版标签为空（仓库：%s，版本：%s）", repo, pinVer)
	}
	return &r, nil
}

// isDevBuild reports whether this binary is an unreleased/dev build (no version injected, or the placeholder
// "0.0.1-dev"). Only such builds may fall back to unsigned update manifests (P2-10).
func isDevBuild() bool {
	v := strings.TrimPrefix(strings.TrimSpace(Version), "v")
	return v == "" || strings.HasPrefix(v, "dev") || strings.HasPrefix(v, "0.0.1-dev")
}

// versionNewer compares whether the tag (possibly with a v prefix) is newer than the current version.
// Rule: strip the v prefix → compare digit by digit across '.' segments; empty/"dev-build" current always counts as newer
func versionNewer(latestTag, current string) bool {
	if current == "" || strings.HasPrefix(current, "dev") || strings.HasPrefix(current, "0.0.1-dev") {
		return true
	}
	a := strings.TrimPrefix(latestTag, "v")
	b := strings.TrimPrefix(current, "v")
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	n := len(aParts)
	if len(bParts) > n {
		n = len(bParts)
	}
	for i := 0; i < n; i++ {
		ai, bi := 0, 0
		if i < len(aParts) {
			ai, _ = strconv.Atoi(aParts[i])
		}
		if i < len(bParts) {
			bi, _ = strconv.Atoi(bParts[i])
		}
		if ai > bi {
			return true
		}
		if ai < bi {
			return false
		}
	}
	return false
}

func assetFilenameForThisGo() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	// Go reports runtime.GOARCH=="arm" for all 32-bit ARM, but we only ship ARMv7 (GOARM=7);
	// the release filename uses armv7 (matching build.yml); map here so update fetches the right asset.
	arch := runtime.GOARCH
	if arch == "arm" {
		arch = "armv7"
	}
	return fmt.Sprintf("vialync-%s-%s%s", runtime.GOOS, arch, ext)
}

// AGENT-P2-06: every metadata fetch has its own small byte cap. These documents are tiny; refusing anything
// larger prevents a hostile/misbehaving source from streaming indefinitely into memory before verification runs.
const (
	maxMetaBytes         = 256 << 10 // latest.json / GitHub release JSON
	maxChecksumsBytes    = 1 << 20   // checksums.txt manifest (many assets, still far below 1 MiB)
	maxSignatureBytes    = 4 << 10   // checksums.txt.sig (base64 Ed25519 signature)
	maxChecksumFileBytes = 4 << 10   // per-asset .sha256 line
)

// httpGetTrimmed makes a simple GET request, returning the body string (trimmed).
func httpGetTrimmed(url string) (string, error) {
	return httpGetTrimmedLimit(url, maxMetaBytes)
}

// httpGetTrimmedLimit is httpGetTrimmed with a hard response-byte cap.
func httpGetTrimmedLimit(url string, limit int64) (string, error) {
	body, err := httpGetBodyLimit(url, limit, false)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

// downloadToTemp downloads the binary to a temp file; returns the temp path.
// maxDownloadBytes caps what we will write (P3-42).
const maxDownloadBytes = 256 << 20 // 256 MiB; any legit vialync release binary is far smaller

func downloadToTemp(url string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "vialync-updater")
	// Ask for gzip explicitly instead of letting net/http add it implicitly: an implicit Accept-Encoding makes
	// the transport transparently gunzip and DROP the Content-Length (resp.ContentLength becomes -1), which
	// would leave the progress bar with no total. Setting the header ourselves keeps the wire Content-Length
	// and lets us decompress below, so progress stays a percentage of the transferred (compressed) bytes —
	// the same quantity curl's --progress-bar reports.
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("HTTP %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	tmp, err := os.CreateTemp("", "vialync-update-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	// The download host may serve the artifact gzip-encoded (nginx gzip/gzip_static, or a CDN object carrying
	// Content-Encoding: gzip). Decompress here: the SHA256 in checksums.txt covers the DECOMPRESSED binary, so
	// verification downstream sees exactly the same bytes whether or not the transfer was compressed.
	// Progress wraps resp.Body (wire bytes, hence the compressed Content-Length as its total), while the size
	// cap below applies to the decompressed output — so a hostile gzip bomb is still bounded by maxDownloadBytes.
	prog := newDownloadProgress(resp.Body, resp.ContentLength)
	var body io.Reader = prog
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, gerr := gzip.NewReader(prog)
		if gerr != nil {
			tmp.Close()
			os.Remove(name)
			prog.finish(false)
			return "", fmt.Errorf("解压下载响应失败：%w", gerr)
		}
		defer gz.Close()
		body = gz
	}
	// P3-42: cap the body we are willing to write, so a compromised/hostile source (or misbehaving CDN)
	// cannot stream an unbounded body and fill the disk. Any legit vialync binary is ≪256 MiB.
	n, err := io.Copy(tmp, io.LimitReader(body, maxDownloadBytes+1))
	prog.finish(err == nil && n <= maxDownloadBytes)
	if err != nil {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	if n > maxDownloadBytes {
		tmp.Close()
		os.Remove(name)
		return "", fmt.Errorf("下载超过 %d 字节（实际 %d）；为避免占满磁盘已拒绝", maxDownloadBytes, n)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// downloadProgress wraps the response body and renders a single-line download progress bar on a terminal's
// stderr, mirroring the `curl --progress-bar` that scripts/install.sh shows. It counts the bytes pulled off
// the wire (so the percentage stays meaningful when the server sends the artifact gzip-compressed), and
// becomes a no-op when stderr is not a TTY (piped/captured output), so scripts and non-interactive runs never
// get control characters in their logs.
type downloadProgress struct {
	src    io.Reader
	silent bool
	total  int64 // wire Content-Length; <0 when the server does not report it
	read   int64
	last   time.Time
	width  int // columns of the last rendered frame, used to blank leftovers when a frame shrinks
}

// progressBarWidth is the width of the bar's fill region, in columns.
const progressBarWidth = 32

func newDownloadProgress(src io.Reader, total int64) *downloadProgress {
	return &downloadProgress{src: src, silent: !isTTY(os.Stderr), total: total}
}

// Read implements io.Reader: the caller's buffer is filled from the wire, and a throttled progress frame is
// drawn to stderr on the side.
func (p *downloadProgress) Read(b []byte) (int, error) {
	n, err := p.src.Read(b)
	p.read += int64(n)
	if !p.silent && time.Since(p.last) >= 100*time.Millisecond {
		p.render()
	}
	return n, err
}

// finish draws the final frame (showing a full bar when the download succeeded) and ends the line, so the
// next status line starts on a clean row.
func (p *downloadProgress) finish(ok bool) {
	if p.silent {
		return
	}
	if ok && p.total > 0 {
		p.read = p.total
	}
	p.render()
	fmt.Fprint(os.Stderr, "\n")
}

func (p *downloadProgress) render() {
	p.last = time.Now()
	var line string
	if p.total > 0 {
		frac := float64(p.read) / float64(p.total)
		if frac > 1 {
			frac = 1
		}
		filled := int(frac * progressBarWidth)
		bar := strings.Repeat("=", filled) + strings.Repeat(" ", progressBarWidth-filled)
		line = fmt.Sprintf("[%s] %3.0f%%  %s/%s", bar, frac*100, humanBytes(p.read), humanBytes(p.total))
	} else {
		line = fmt.Sprintf("已下载 %s", humanBytes(p.read))
	}
	// Pad to the previous frame's width and overwrite from the line start: portable across terminals that
	// mishandle the ANSI "erase line" sequence (see spinner.clear in main.go), and never leaves a stale tail.
	if pad := p.width - len(line); pad > 0 {
		line += strings.Repeat(" ", pad)
	}
	p.width = len(line)
	fmt.Fprintf(os.Stderr, "\r%s", line)
}

// humanBytes formats a byte count as B/KiB/MiB/GiB for the progress display.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func shaLineFirstField(line string) string {
	// Release output: "<hex>  vialync-linux-amd64". Only the first hex segment (space- or newline-separated) is needed.
	// (P3-41) The old check looped over the token's runes but only "continued" on non-hex chars, never
	// rejecting — so a 64-char token that was NOT all hex was still accepted. Now a token must be exactly
	// 64 chars AND all hex to be taken as the checksum; otherwise it is skipped.
	for _, tok := range strings.Fields(line) {
		if len(tok) != 64 {
			continue
		}
		allHex := true
		for _, r := range tok {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				allHex = false
				break
			}
		}
		if allHex {
			return tok
		}
	}
	return ""
}

// keyIDFingerprint returns a stable, compact fingerprint of an Ed25519 public key: the first 8 bytes of
// SHA-256(pub), hex-encoded (16 chars). The release manifest declares which key signed it (key_id=...), and
// the client only trusts a manifest whose declared key_id belongs to its pre-provisioned key set. This lets
// the download source rotate keys without being able to silently swap in an untrusted one: a manifest signed
// by a key the client does not know is rejected even if the signature is cryptographically valid.
func keyIDFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// parseTrustedKeys decodes the embedded update public key(s). updatePubKeyB64 may be a single base64 key or a
// comma-separated list (used during key rotation to pre-trust an upcoming key alongside the current one, so a
// transitional release signed by either is accepted). It returns the ordered keys and a key_id→key map for
// manifest lookups. A malformed entry aborts (fail-closed): a build that claims to enforce signature
// verification must not silently drop a key.
func parseTrustedKeys() ([]ed25519.PublicKey, map[string]ed25519.PublicKey, error) {
	keys := make([]ed25519.PublicKey, 0)
	byID := make(map[string]ed25519.PublicKey)
	for _, raw := range strings.Split(updatePubKeyB64, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("内嵌的更新公钥不是有效的 base64：%w", err)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, nil, fmt.Errorf("内嵌的更新公钥长度错误 %d（期望 %d）", len(pub), ed25519.PublicKeySize)
		}
		k := ed25519.PublicKey(pub)
		keys = append(keys, k)
		byID[keyIDFingerprint(k)] = k
	}
	return keys, byID, nil
}

// manifestHeader is the parsed "# vialync-manifest v1 release=<tag> key_id=<fp>" line that heads every signed
// release manifest. The whole manifest (header + entries) is covered by the Ed25519 signature, so the release
// tag and signing key id are bound to the listed hashes: a mirror cannot serve a v1.2.3 manifest for a v1.2.4
// update, nor re-sign with an untrusted key.
type manifestHeader struct {
	format  string // e.g. "v1"
	release string // e.g. "v1.2.3"
	keyID   string // 16-hex fingerprint of the signing key
}

// parseManifestHeader extracts the manifest header. The header line begins with "# vialync-manifest" and must
// be the first non-blank line. An absent header returns hasHeader=false (callers with an embedded key treat
// that as fatal — no release/key binding).
func parseManifestHeader(manifest []byte) (hdr manifestHeader, hasHeader bool, err error) {
	for _, line := range strings.Split(string(manifest), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "#") {
			// First non-blank line is not a comment → no header present.
			return manifestHeader{}, false, nil
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "#"))
		fields := strings.Fields(rest)
		if len(fields) == 0 || fields[0] != "vialync-manifest" {
			continue
		}
		hdr.format = "v1"
		idx := 1
		if idx < len(fields) && !strings.Contains(fields[idx], "=") {
			hdr.format = fields[idx]
			idx++
		}
		for ; idx < len(fields); idx++ {
			f := fields[idx]
			switch {
			case strings.HasPrefix(f, "release="):
				hdr.release = strings.TrimPrefix(f, "release=")
			case strings.HasPrefix(f, "key_id="):
				hdr.keyID = strings.TrimPrefix(f, "key_id=")
			}
		}
		return hdr, true, nil
	}
	return manifestHeader{}, false, nil
}

// normalizeRelease strips a leading v for comparison, so release="1.2.3" and tag="v1.2.3" match.
func normalizeRelease(s string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "v"))
}

// signedChecksumHashAt verifies the offline Ed25519 signature over the release's checksums.txt manifest served
// from the given base. The manifest's own origin is irrelevant because the signature is checked against the
// EMBEDDED public key, so a compromised mirror can serve it but cannot forge it.
//
// AGENT-P1-08 hardening on top of P0-1①/P2-05:
//   - The v1 manifest header (release + key_id) is REQUIRED when a key is embedded, so the manifest is bound
//     to the requested release and to a key the client pre-trusts (the download source cannot swap keys).
//   - The declared entry size is returned so the caller can re-check it against the downloaded file.
//   - A transitional release may carry checksums.txt.sig (current key) and checksums.txt.sig.alt (previous
//     key). Both are tried; at least one must verify under a trusted key. It never falls back to unsigned.
//
// Returns:
//   - hash: the sha256 for filename taken from the VERIFIED manifest ("" if none listed),
//   - size: the declared byte size (-1 when not bound),
//   - checked: true when a manifest+signature were actually verified,
//   - err: non-nil, fatal, when a signed manifest is present but invalid (fail-closed).
func signedChecksumHashAt(base, tag, filename string) (hash string, size int64, checked bool, err error) {
	size = -1
	keys, byID, err := parseTrustedKeys()
	if err != nil {
		return "", -1, false, err
	}
	if base == "" || len(keys) == 0 {
		return "", -1, false, nil // no manifest base / no embedded public key: signature enforcement not provisioned
	}
	manifest, err := httpGetBodyLimit(base+"/checksums.txt", maxChecksumsBytes, true)
	if err != nil {
		// P2-10: with an update key embedded, a missing checksums.txt is indistinguishable from a release
		// controller deleting it to bypass signature enforcement. Fail closed: an unsigned .sha256 fallback is
		// only acceptable for builds that never provisioned an update public key.
		return "", -1, true, fmt.Errorf("已嵌入更新公钥，但发布版未提供 checksums.txt；拒绝回退到未签名校验：%w", err)
	}
	hdr, hasHeader, herr := parseManifestHeader(manifest)
	if herr != nil {
		return "", -1, true, herr
	}
	if !hasHeader {
		// AGENT-P1-08: a key-embedded v1 client requires the v1 manifest header (release + key_id binding). A
		// headerless manifest cannot bind the release or signing key, so it is rejected even though a signature
		// might verify — otherwise a controller could serve an old-format manifest to dodge the new bindings.
		return "", -1, true, fmt.Errorf("已嵌入更新公钥，但发布版 checksums.txt 缺少 vialync-manifest v1 头（release/key_id 未绑定）；拒绝回退到未绑定校验")
	}
	if hdr.format != "v1" {
		return "", -1, true, fmt.Errorf("不支持的 checksums manifest 格式版本 %q（期望 v1）", hdr.format)
	}
	// Bind the manifest to the requested release: a mirror cannot serve a v1.2.3 manifest for a v1.2.4 update.
	if hdr.release != "" && normalizeRelease(hdr.release) != normalizeRelease(tag) {
		return "", -1, true, fmt.Errorf("checksums manifest 的 release=%q 与请求版本 %q 不匹配；拒绝", hdr.release, tag)
	}
	// Bind the signing key to the client's pre-provisioned trust set: the download source cannot swap in an
	// untrusted key by just re-signing. (The header itself is covered by the signature, so it cannot be edited
	// without breaking verification.)
	if _, trusted := byID[hdr.keyID]; !trusted {
		return "", -1, true, fmt.Errorf("checksums manifest 由 key_id=%q 签名，但该 key 不在客户端预置信任集中；拒绝（下载源不能单方面更换签名密钥）", hdr.keyID)
	}
	// Try the primary signature, then the transitional alternate (.sig.alt, signed by a previous key during key
	// rotation). At least one must verify under a trusted key; never fall back to unsigned.
	sigURLs := []string{base + "/checksums.txt.sig", base + "/checksums.txt.sig.alt"}
	var lastErr error
	verified := false
	for _, su := range sigURLs {
		sig, serr := httpGetBodyLimit(su, maxSignatureBytes, true)
		if serr != nil {
			lastErr = fmt.Errorf("获取 %s 失败：%w", su, serr)
			continue // 404 on the alternate is normal; only fatal if no candidate verifies
		}
		if verr := verifyManifestSig(manifest, sig, keys); verr == nil {
			verified = true
			break
		} else {
			lastErr = verr
		}
	}
	if !verified {
		if lastErr != nil {
			return "", -1, true, fmt.Errorf("checksums.txt 签名验证失败（无可用的受信签名）：%w", lastErr)
		}
		return "", -1, true, fmt.Errorf("发布版发布了 checksums.txt 但没有可验证的签名（.sig 与 .sig.alt 均缺失）；拒绝回退到未签名校验")
	}
	hash, size, _, err = lookupManifestEntry(manifest, filename)
	if err != nil {
		return "", -1, true, err // malformed/conflicting target entry in a VERIFIED manifest → abort
	}
	return hash, size, true, nil
}

// verifyManifestSig checks that sig is a valid Ed25519 signature over manifest made by ANY of the trusted
// keys. Used during key rotation: a transitional release carries a primary .sig (current key) and an .sig.alt
// (previous key), and a client pre-trusting either accepts. Because the manifest header's key_id is already
// validated against the trust set before this is called, accepting any trusted key here does not let the
// source swap in an untrusted signer — it only lets either of the client's own pre-trusted keys sign.
func verifyManifestSig(manifest, sig []byte, keys []ed25519.PublicKey) error {
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil {
		return fmt.Errorf("校验和签名不是有效的 base64：%w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("校验和签名长度错误 %d（期望 %d）", len(sigBytes), ed25519.SignatureSize)
	}
	for _, k := range keys {
		if ed25519.Verify(k, manifest, sigBytes) {
			return nil
		}
	}
	return fmt.Errorf("checksums.txt 签名与任何预置受信更新公钥都不匹配")
}

// verifyEd25519Sig is kept as a single-key convenience wrapper (used by tests / older call sites).
func verifyEd25519Sig(pubKeyB64 string, manifest, sig []byte) error {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubKeyB64))
	if err != nil {
		return fmt.Errorf("嵌入的更新公钥不是有效的 base64：%w", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("嵌入的更新公钥长度错误 %d（期望 %d）", len(pub), ed25519.PublicKeySize)
	}
	return verifyManifestSig(manifest, sig, []ed25519.PublicKey{ed25519.PublicKey(pub)})
}

// lookupManifestEntry extracts the sha256 hex and declared byte size for filename from a manifest entry line.
// Lines are "<hash>  <filename>" (legacy format, size = -1) or "<hash>  <filename>  <size>" (v1, size bound).
// The whole line is covered by the manifest's Ed25519 signature, so the size cannot be tampered with without
// breaking verification.
//
// AGENT-P2-05: a signed manifest is trusted, so a malformed or conflicting entry for the target must abort
// rather than being silently skipped or resolved by line order.
func lookupManifestEntry(manifest []byte, filename string) (hash string, size int64, found bool, err error) {
	size = -1
	for _, line := range strings.Split(string(manifest), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[1], filename) {
			continue
		}
		h := strings.ToLower(fields[0])
		if !validSHA256Hex(h) {
			return "", -1, false, fmt.Errorf("checksums.txt 中 %s 的哈希格式非法", filename)
		}
		sz := int64(-1)
		if len(fields) >= 3 {
			parsed, perr := strconv.ParseInt(fields[2], 10, 64)
			if perr != nil || parsed < 0 {
				return "", -1, false, fmt.Errorf("checksums.txt 中 %s 的大小字段非法：%q", filename, fields[2])
			}
			sz = parsed
		}
		if found && (hash != h || size != sz) {
			return "", -1, false, fmt.Errorf("checksums.txt 中 %s 存在冲突的重复条目", filename)
		}
		hash, size, found = h, sz, true
	}
	return hash, size, found, nil
}

// lookupManifestHash is the size-agnostic view kept for callers/tests that only need the hash.
func lookupManifestHash(manifest []byte, filename string) (hash string, found bool, err error) {
	hash, _, found, err = lookupManifestEntry(manifest, filename)
	return
}

// httpGetRaw fetches url and returns the raw body bytes (capped at maxMetaBytes).
func httpGetRaw(url string) ([]byte, error) {
	return httpGetBodyLimit(url, maxMetaBytes, true)
}

// httpGetBodyLimit performs a GET with a hard cap on how many body bytes are read. Content-Length is only used as
// an early pre-check (it may be absent or lie for chunked responses); the body itself is always wrapped in
// io.LimitReader(limit+1), so a stream that exceeds the cap is rejected promptly instead of being buffered.
func httpGetBodyLimit(url string, limit int64, shortError bool) ([]byte, error) {
	if limit <= 0 {
		limit = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vialync-updater")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if shortError {
			return nil, fmt.Errorf("HTTP %s", resp.Status)
		}
		return nil, fmt.Errorf("HTTP %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	// Pre-check only: a declared larger body is refused before reading, and an absent/understated length is
	// still caught by the LimitReader below.
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("响应过大（声明 %d 字节，上限 %d）", resp.ContentLength, limit)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("响应超过上限 %d 字节", limit)
	}
	return b, nil
}

// failfClean removes a downloaded temp file (if any) and then exits via failf. Because failf calls
// os.Exit(1), normal defers never run, so the temp binary would otherwise be left behind on every
// verification/signature failure — P1-6: this leaks tens of MB per failed update. Cleaning here keeps the
// failed update path tidy. Removing an already-gone or never-created file is a harmless no-op.
func failfClean(tmp string, format string, a ...any) {
	if tmp != "" {
		_ = os.Remove(tmp)
	}
	failf(format, a...)
}

// selfCheckBinary executes the freshly installed binary's `version` subcommand to confirm it actually runs
// on this machine. It is deliberately the cheapest possible probe: a wrong platform/arch (exec format error),
// a truncated/corrupt file, or a missing dynamic loader all fail here, before we restart the service and
// potentially cut the only connection to the device.
func selfCheckBinary(exe string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "version").CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%v: %s", err, msg)
		}
		return err
	}
	return nil
}

// copyFile isn't strongly atomic but is enough for daily use: open src to read, create dst (overwrite), write, chmod.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	// write a .tmp in the same directory first, then rename, to avoid corruption from power loss mid-write.
	tmp := dst + ".update-tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		// cross-volume rename fails; degrade to remove + copy
		_ = os.Remove(tmp)
		return fallbackReplace(src, dst, mode)
	}
	return nil
}

func fallbackReplace(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// P3: stage in the DESTINATION directory and rename, so a cross-volume fallback (the reason the earlier
	// rename failed) is still atomic — a crash mid-copy must not truncate the destination file.
	tmp := dst + ".replace-tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// updateRunsOverVialyncTunnel reports whether this `vialync update` is running inside an SSH session that
// reaches this machine through the local vialync agent's port-forward, i.e. a `vialync ssh` session.
//
// sshd records the peer address in SSH_CONNECTION ("<client_ip> <client_port> <server_ip> <server_port>").
// A tunneled session always arrives from loopback, because the agent forwards TCP to the local sshd — so a
// loopback client address is the reliable signal that restarting vialyncd will cut THIS session. A plain
// (non-tunneled) SSH login from another host, or a local run, has no loopback client and is left alone.
//
// SSH_CONNECTION alone is not enough, though: `vialync update` must run as root (the binary lives in
// /usr/local/bin) and **sudo resets the environment**, dropping SSH_CONNECTION — the well-known sudo/sshd
// interaction that made the tunnel warning silently never fire on a `sudo vialync update`. When the variable
// is missing we therefore fall back to the login record of our own controlling terminal (`who`), which sudo
// does not touch and which reports the same origin host.
func updateRunsOverVialyncTunnel() bool {
	if ip := sshClientIP(); ip != nil {
		return ip.IsLoopback()
	}
	return loginOriginIsLoopback()
}

// sshClientIP parses the client address out of SSH_CONNECTION, or nil when the variable is unset/unparsable.
func sshClientIP() net.IP {
	fields := strings.Fields(os.Getenv("SSH_CONNECTION"))
	if len(fields) == 0 {
		return nil
	}
	return net.ParseIP(fields[0])
}

// loginOriginIsLoopback reports whether the login session that owns our controlling terminal came from a
// loopback address — the SSH_CONNECTION fallback used when sudo stripped the environment.
//
// Best-effort by design: without a controlling tty, without a matching `who` line, or with an unparsable
// origin it returns false, so a non-tunneled run is never misclassified as tunneled.
func loginOriginIsLoopback() bool {
	link, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		return false
	}
	// `who` names the terminal without the /dev/ prefix ("pts/1"), so match on that form.
	tty := strings.TrimPrefix(link, "/dev/")
	if tty == "" || tty == link {
		return false
	}
	out, err := exec.Command("who").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != tty {
			continue
		}
		// A remote login ends with the origin in parentheses: "... 10:00 (127.0.0.1)".
		origin := strings.Trim(fields[len(fields)-1], "()")
		ip := net.ParseIP(origin)
		return ip != nil && ip.IsLoopback()
	}
	return false
}

// waitServiceActive polls the unit until systemd reports it "active", or the timeout elapses. The restart is
// queued with --no-block, so callers need their own wait to keep reporting the outcome truthfully.
func waitServiceActive(unit string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if out, err := exec.Command("systemctl", "is-active", unit).Output(); err == nil &&
			strings.TrimSpace(string(out)) == "active" {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// quicLatency measures the Control Plane QUIC/UDP handshake latency to addr.
// The CP uses QUIC-over-UDP, so it uses transport.Dial for a real handshake (closing immediately after),
