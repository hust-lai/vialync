// diagreport.go implements client-side diagnostic/crash reporting.
//
// The `vialync` binary reports a small, redacted diagnostic blob to the control plane either
// automatically when the process is about to die from a panic or a log.Fatal, or on demand via
// `vialync report`. Nothing sensitive is sent: Access Keys, the login token/email, and any other
// high-entropy secret that appears in logs are scrubbed before upload. Reporting never blocks the
// normal CLI path and never surfaces a visible error to the user (auto reports are best-effort).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

const (
	// logTailBytes is how much of the tail of ~/.vialync/log is included in a report.
	logTailBytes = 8192
	// stackBytes is the max stack/heap capture size for a crash report.
	stackBytes = 8192
	// reportTimeout is the ceiling for a single auto/report network attempt. Auto reports block the
	// dying process briefly so the report can actually leave before os.Exit / panic; keep it small.
	reportTimeout = 3 * time.Second
)

var (
	// emailRe matches an email address so it can be redacted.
	emailRe = regexp.MustCompile(`\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b`)
	// secretRe matches any high-entropy contiguous token (access keys, tokens, long hex ids, ...).
	secretRe = regexp.MustCompile(`[A-Za-z0-9_-]{24,}`)
)

// installCrashReporting wires the panic and log.Fatal hooks so a dying process reports itself.
// Safe to call once at startup (it is idempotent — the underlying hook sends at most once).
func installCrashReporting() {
	log.SetFatalHook(func(msg string, fields ...zap.Field) {
		autoReport("fatal", msg, formatZapFields(fields))
	})
}

// guardedExecute runs the root command, catching a panic, reporting the crash, and re-panicking so the
// process still terminates abnormally (vs. recovering and exiting 0).
func guardedExecute() (err error) {
	defer func() {
		if r := recover(); r != nil {
			stack := make([]byte, stackBytes)
			n := runtime.Stack(stack, true)
			autoReport("crash", fmt.Sprintf("panic: %v", r), string(stack[:n]))
			panic(r) // keep a panic a panic; defers in main still run
		}
	}()
	// Cobra's own "Error: ..." printing is silenced on the root command (see applyChineseHelp), so the
	// single error line is emitted here, in Chinese, matching the failf path. Cobra still prints the
	// usage block itself (now Chinese) because SilenceUsage is left at its default.
	root := newRootCmd()
	err = root.Execute()
	if err != nil {
		statusf("错误: %s", localizeCobraError(err))
	}
	return err
}

// autoReport best-effortly sends a redacted diagnostic for a crash/fatal. It silently returns on any
// failure (not logged in, offline, CP unreachable) — during a dying process there's no user to bother.
func autoReport(kind, errText, stack string) {
	cfg, err := config.Load()
	if err != nil || cfg.Token == "" {
		return // not logged in: nothing to attribute the report to
	}
	rep := buildDiagnosticReport(cfg, kind, errText, stack, logTailBytes)
	if rep == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	_ = reportDiagnostic(ctx, cfg, rep)
}

// formatZapFields renders zap log fields into a stable "key=value key=value" string for a fatal report.
func formatZapFields(fields []zap.Field) string {
	enc := zapcore.NewMapObjectEncoder()
	for _, f := range fields {
		f.AddTo(enc)
	}
	if len(enc.Fields) == 0 {
		return ""
	}
	data, err := json.Marshal(enc.Fields)
	if err != nil {
		return ""
	}
	return string(data)
}

// buildDiagnosticReport assembles the redacted report blob from the current process + log tail.
func buildDiagnosticReport(cfg *config.Config, kind, errText, stack string, tailBytes int) *pb.DiagnosticReport {
	var secrets []string
	if cfg.Token != "" {
		secrets = append(secrets, cfg.Token)
	}
	for _, k := range cfg.DeviceKeys {
		if k != "" {
			secrets = append(secrets, k)
		}
	}
	if tailBytes < 0 {
		tailBytes = 0
	}
	if tailBytes > 65536 {
		tailBytes = 65536
	}
	return &pb.DiagnosticReport{
		ReporterType: "cli",
		DeviceId:     cfg.DeviceID,
		Version:      Version,
		Os:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Kind:         kind,
		// P3-52: redact BEFORE truncating, so a secret split in half by the size cap is not left half-masked.
		// (redactText replaces the whole secret, so a truncated secret would no longer match the replacement.)
		Error:      truncate(redactText(errText, secrets...), 2000),
		Stack:      truncate(redactText(stack, secrets...), stackBytes),
		LogTail:    truncate(redactText(readLogTail(tailBytes), secrets...), tailBytes),
		OccurredAt: time.Now().Unix(),
	}
}

// redactText scrubs emails and any high-entropy secret token from s, plus the explicit secrets.
func redactText(s string, extra ...string) string {
	out := s
	for _, sec := range extra {
		if sec != "" {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	out = emailRe.ReplaceAllString(out, "[EMAIL]")
	out = secretRe.ReplaceAllString(out, "[REDACTED]")
	return out
}

// truncate keeps at most n bytes of s.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// readLogTail reads the last maxBytes bytes of the agent log ("" if unavailable).
func readLogTail(maxBytes int) string {
	dir, err := transport.MachineLogDir()
	if err != nil || dir == "" {
		return ""
	}
	path := filepath.Join(dir, "log")
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	start := fi.Size() - int64(maxBytes)
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, 0); err != nil {
		return ""
	}
	buf := make([]byte, fi.Size()-start)
	n, _ := f.Read(buf)
	return string(buf[:n])
}

// reportDiagnostic sends one diagnostic report over an authenticated CP connection and waits for ACK.
// The whole exchange is bounded by ctx: a CP that accepts the connection/token but never answers must
// not keep a dying process (log.Fatal / panic hook) alive forever.
func reportDiagnostic(ctx context.Context, cfg *config.Config, rep *pb.DiagnosticReport) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, reportTimeout)
		defer cancel()
	}
	conn, err := transport.Dial(ctx, pickControlPlaneAddr(ctx, cfg, ""), transport.GenerateClientTLSConfig())
	if err != nil {
		return err
	}
	defer conn.Close()
	// Close the connection when the budget expires: this unblocks reads/writes even on transports
	// without deadline support (net.Pipe / relay streams), complementing SetRead/WriteDeadline below.
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	writeWithin := func(fn func() error) error {
		if dl, ok := ctx.Deadline(); ok {
			clear := conn.SetWriteDeadline(time.Until(dl))
			defer clear()
		}
		return fn()
	}
	if err := writeWithin(func() error {
		_, aerr := authenticateWithContext(ctx, conn, cfg)
		return aerr
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := writeWithin(func() error {
		return wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_DIAG_REPORT, rep))
	}); err != nil {
		return err
	}
	_, err = readDiagnosticAck(ctx, conn)
	return err
}

// readDiagnosticAck waits for the DIAG_REPORT_ACK envelope under ctx's budget. Extracted so the exact
// production hang (CP accepted the report but never replied, leaving readFullStrict blocked forever) is
// covered by a focused regression test.
func readDiagnosticAck(ctx context.Context, conn *transport.SecureConn) (*pb.DiagnosticReportAck, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, reportTimeout)
		defer cancel()
	}
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	if dl, ok := ctx.Deadline(); ok {
		clear := conn.SetReadDeadline(time.Until(dl))
		defer clear()
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return nil, err
	}
	var ack pb.DiagnosticReportAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return nil, err
	}
	if !ack.Success {
		return nil, fmt.Errorf("报告被拒绝：%s", ack.Error)
	}
	return &ack, nil
}

// newReportCmd returns the `vialync report` command: manually collect + upload a redacted diagnostic.
func newReportCmd() *cobra.Command {
	var tailBytes int
	cmd := &cobra.Command{
		Use:   "report",
		Short: "向控制平面上传脱敏的诊断报告",
		Long: "向控制平面上传脱敏的诊断报告。\n\n" +
			"报告包含你的版本、操作系统、vialync 日志（" + machineDataLabel() + "）的尾部以及任何崩溃/致命信息。" +
			"临时密码、令牌、邮箱及其他机密在上传前都会被清除。用于帮助" +
			"诊断问题；除非你运行此命令，否则不会上传任何内容。",
		Run: func(cmd *cobra.Command, args []string) {
			cfg, err := config.Load()
			if err != nil {
				failf("加载配置：%v", err)
			}
			if cfg.Token == "" {
				loginRequired(cfg, "vialync report")
			}
			rep := buildDiagnosticReport(cfg, "manual", "", "", tailBytes)
			if rep == nil {
				failf("构建诊断报告失败")
			}

			statusf("正在上传脱敏的诊断报告（设备 %s，日志尾部 %d 字节）...", displayOrEmpty(cfg.DeviceID), len(rep.LogTail))
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()
			if err := reportDiagnostic(ctx, cfg, rep); err != nil {
				failf("上传失败：%v（若当前离线，请保留日志稍后重试）", err)
			}
			statusf("报告已上传。感谢你帮助改进 vialync。")
		},
	}
	cmd.Flags().IntVar(&tailBytes, "tail", logTailBytes, "包含 vialync "+machineDataLabel()+" 日志的尾部字节数（最大 65536）")
	return cmd
}

// displayOrEmpty returns a human-readable device id or "(unknown)".
func displayOrEmpty(id string) string {
	if id == "" {
		return "（未知）"
	}
	return id
}
