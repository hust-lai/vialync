package main

import (
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
)

// newScpCmd returns the `vialync scp` subcommand: transfer files over the same encrypted tunnel as
// ssh, delegating the actual transfer to the system scp client.
//
// It marks the session kind=scp so the CP can route it to a dedicated file relay (see the
// scp-session-dedicated-relay design). The system scp reaches the device through the same
// ProxyCommand (`vialync ssh <device>`) as ssh; the kind is propagated via the
// VIALYNC_SESSION_KIND env var so the inner tunnel reports "scp" instead of the default "ssh".
//
// DisableFlagParsing keeps cobra from swallowing scp's own options (-r/-P/-i/etc.): all flags are
// passed to Run as raw args, and only the vialync-specific long flags are extracted here.
func newScpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scp [vialync-flags] -- <scp args>",
		Short: "在加密隧道上使用系统 scp 向远程设备传输文件",
		Long: "复用与 ssh 相同的加密隧道，调用系统 scp 客户端进行文件传输。\n" +
			"用法：\n" +
			"  vialync scp ./local-file user@device:/remote/dir\n" +
			"  vialync scp -r user@device:/remote/dir ./local-dir\n" +
			"  vialync scp --no-mux *.tar.gz root@my-device:/opt/\n\n" +
			"文件传输会标记为 kind=scp，以便路由到专用高带宽中继。\n" +
			"如需继续使用裸 `scp` 命令，可通过以下方式设置相同意图：\n" +
			"  export VIALYNC_SESSION_KIND=scp   （或在 rsync 中使用 -e 'VIALYNC_SESSION_KIND=scp ssh'）",
		Args:                  cobra.ArbitraryArgs,
		DisableFlagParsing:    true,
		DisableFlagsInUseLine: true,
		Run:                   runScp,
	}
	return cmd
}

// runScp wraps the system scp: it appends the tunnel ProxyCommand and marks the session kind=scp.
func runScp(cmd *cobra.Command, args []string) {
	// With DisableFlagParsing cobra does not handle -h/--help for us; print help when requested.
	for _, a := range args {
		if a == "-h" || a == "--help" {
			_ = cmd.Help()
			return
		}
	}

	// Extract the vialync-specific flags (long form only, so scp's own short flags like -r/-P/-i/-v
	// pass through untouched). Everything left is handed verbatim to the system scp.
	//
	// (P3-58) Cost of DisableFlagParsing + hand-rolled extraction: `--cp <val>` / `--key <val>` consume
	// the following token as their value, so an scp argument that is exactly "--cp" or "--key" (e.g. a
	// remote path named "--key") would be swallowed. Accepted/pre-documented: such filename flags are a
	// degenerate scp usage (atomics require --, so a literal leading-dash path is itself unusual).
	var cp, key string
	var verbose, noMux, useSecPw bool
	pass := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--verbose":
			verbose = true
		case a == "--no-mux":
			noMux = true
		case a == "--password":
			useSecPw = true
		case a == "--cp" && i+1 < len(args):
			cp, i = args[i+1], i+1
		case strings.HasPrefix(a, "--cp="):
			cp = strings.TrimPrefix(a, "--cp=")
		case a == "--key" && i+1 < len(args):
			key, i = args[i+1], i+1
		case strings.HasPrefix(a, "--key="):
			key = strings.TrimPrefix(a, "--key=")
		default:
			pass = append(pass, a)
		}
	}

	if verbose {
		cliVerbose = true
		log.SetLevel(zapcore.DebugLevel)
	} else {
		// Quiet by default, exactly like the other connection commands (`vialync ssh`/`sftp`/`forward` call
		// applyVerbose, which drops to ERROR). Without this the process-wide default (INFO) leaks internal
		// diagnostics such as "scp via proxy" onto the user's terminal. scp cannot use applyVerbose because
		// DisableFlagParsing leaves cobra with no parsed --verbose flag, so the level is set here instead.
		log.SetLevel(zapcore.ErrorLevel)
	}

	// In Linux system mode a non-root controller (daemonDelegate) cannot read the root-owned config, so the
	// device endpoint is resolved inside the root link daemon instead: the raw name/code is handed to the inner
	// `vialync ssh <device>` ProxyCommand below, which delegates. Skip the load here rather than failing on
	// permission denied — mirrors runSSH.
	var cfg *config.Config
	if !daemonDelegate {
		c, err := config.Load()
		if err != nil {
			failf("加载配置：%v", err)
		}
		cfg = c
	}

	// Find the device endpoint among the scp operands. An endpoint looks like `[user@]dev:path`
	// (or `dev:path`); the part before the last ':' is checked against the known devices.
	deviceID := ""
	for _, arg := range pass {
		idx := strings.LastIndexByte(arg, ':')
		// P1-12: on Windows a drive-letter path (e.g. `C:\file.zip` / `C:/d.zip`) is a local path, not
		// an scp endpoint; its drive-colon must not be mistaken for `host:path`.
		if runtime.GOOS == "windows" && idx == 1 && len(arg) > 2 && (arg[2] == '\\' || arg[2] == '/') {
			continue
		}
		if idx <= 0 || idx == len(arg)-1 {
			continue
		}
		host := arg[:idx]
		if at := strings.LastIndexByte(host, '@'); at >= 0 {
			host = host[at+1:]
		}
		if host == "" {
			continue
		}
		// When delegating to the root link daemon the raw name/code is passed through (the daemon resolves it —
		// see runSSH); otherwise resolve locally through the alias map / Control Plane.
		resolved := host
		if !daemonDelegate {
			r, rerr := resolveDeviceID(cmd, cfg, host)
			if rerr != nil {
				// A duplicated account name (or an unresolvable name) is not a vialync endpoint here; skip it and
				// let the "no vialync device endpoint found" error below surface if nothing matches.
				continue
			}
			if r == "" {
				continue
			}
			resolved = r
		}
		if deviceID != "" && deviceID != resolved {
			failf("不支持多设备 scp；请一次只传输一个设备")
		}
		deviceID = resolved
		break
	}

	if deviceID == "" {
		failf("未找到 vialync 设备端点；期望格式：vialync scp <src...> user@device:<remote>\n" +
			"  例如：vialync scp ./file user@my-device:/home/user/")
	}
	if safeProxyDevice(deviceID) == "" {
		failf("无效的设备：%s", deviceID)
	}

	// Build the tunnel via the inner `vialync ssh <device>` (same mechanism as sftp); mark kind=scp.
	noMuxStr := ""
	if noMux {
		noMuxStr = "--no-mux "
	}
	secPwStr := ""
	if useSecPw {
		secPwStr = "--password "
	}
	proxy := "vialync ssh " + noMuxStr + secPwStr + deviceID
	log.Info("scp via proxy", zap.String("proxy", proxy))

	// Enable SSH compression: plaintext file data is shrunk in the SSH protocol layer (before
	// SSH2 encryption) before entering our SecureConn tunnel, saving relay bandwidth on transfers.
	scpArgs := append([]string{"-o", "Compression=yes", "-o", "ProxyCommand=" + proxy}, pass...)
	cmdX := exec.Command("scp", scpArgs...)
	cmdX.Stdin = os.Stdin
	cmdX.Stdout = os.Stdout
	cmdX.Stderr = os.Stderr

	// Forward the access key to the scp child via an environment variable so the generated ProxyCommand
	// (an inner `vialync ssh`) can authenticate without a second prompt.
	//
	// (P3-57) Accepted/document-decision: the key rides in the child's environment, and on Linux any
	// same-uid process can read another process's env via /proc/<pid>/environ. This is the same exposure
	// class as sftp/common key handling and scoped to an ephemeral short-lived child; fully closing it
	// (e.g. passing via a short-lived fd/file) is not worth the complexity here. Kept as-is.
	env := os.Environ()
	env = append(env, "VIALYNC_SESSION_KIND="+agent.SessionKindSCP)
	if cp != "" {
		env = append(env, "VIALYNC_CP="+cp)
	}
	if key != "" {
		env = append(env, "VIALYNC_ACCESS_KEY="+key)
	}
	cmdX.Env = env

	if err := cmdX.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		failf("scp 执行失败：%v", err)
	}
}
