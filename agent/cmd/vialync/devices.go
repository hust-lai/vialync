package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/core/config"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/sessionid"
	"github.com/hust-lai/vialync/core/transport"
)

func newDevicesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "devices",
		Short: "列出绑定到此账号的设备（在线 + 离线）",
		Long: "列出绑定到此账号的设备（在线 + 离线），以及仅授权给此账号的设备（标记 ~）。\n" +
			"每台设备可通过设备名或设备识别码访问，例如 `ssh <user>@<name>` 或 `ssh <user>@<code>`。\n",
		Run: runDevices,
	}
	cmd.Flags().BoolP("verbose", "v", false, "打印详细的调试日志（默认：安静）")
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	return cmd
}
func newRelayCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "relay [ip:port#token]",
		Short: "设置/查看此机器的自建中继（ip:port#token）",
		Long: "配置全局自建中继地址。P2P 直连失败后，优先尝试此中继，然后回退到官方中继。\n" +
			"用法：\n" +
			"  vialync relay                        # 显示当前自建中继配置\n" +
			"  vialync relay 1.2.3.4:4243#mytoken  # 设置自建中继（带加入令牌）\n" +
			"  vialync relay --clear                # 清除自建中继，回退到官方中继",
		Run: runRelay,
	}
	cmd.Flags().Bool("clear", false, "清除自建中继配置")
	return cmd
}
func runRelay(cmd *cobra.Command, args []string) {
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}

	clear, _ := cmd.Flags().GetBool("clear")
	if clear {
		clearRelayHint(cfg)
		return
	}

	if len(args) > 0 {
		// Support the positional form `vialync relay clear` (in addition to `--clear`), so a user typing
		// `clear` never accidentally saves the literal string "clear" as the relay address (which then
		// breaks every connection with a "missing port in address" error).
		if strings.EqualFold(args[0], "clear") {
			clearRelayHint(cfg)
			return
		}
		hint := args[0]
		addr, _ := sessionid.SplitRelayHint(hint)
		if addr == "" {
			failf("地址格式应为 ip:port#token，例如 1.2.3.4:4243#my-token")
		}
		cfg.RelayHint = hint
		if err := cfg.Save(); err != nil {
			failf("保存配置失败：%v", err)
		}
		// Push the change to a running link daemon immediately, so the next connection uses it right away
		// (no need to wait for the daemon's on-build self-reload, and no daemon restart required).
		notifyLinkReload()
		fmt.Printf("已设置自建中继：%s\n（P2P 直连失败后，优先尝试此中继，然后回退到官方中继。）\n", hint)
		return
	}

	if cfg.RelayHint == "" {
		fmt.Println("未配置自建中继（当前使用官方中继）。")
		return
	}
	fmt.Printf("自建中继：%s\n", cfg.RelayHint)
}
func clearRelayHint(cfg *config.Config) {
	if cfg.RelayHint == "" {
		fmt.Println("未配置自建中继（当前使用官方中继）。")
		return
	}
	cfg.RelayHint = ""
	if err := cfg.Save(); err != nil {
		failf("保存配置失败：%v", err)
	}
	notifyLinkReload() // let a running link daemon pick up the cleared config immediately
	fmt.Println("已清除自建中继配置；从现在起使用官方中继。")
}
func runDevices(cmd *cobra.Command, args []string) {
	applyVerbose(cmd) // default quiet (Error level); -v shows debug logs
	// In Linux system mode a non-root controller can't read the root-owned config/access key; delegate the
	// whole device-list query to the root link daemon (which renders it) so the user needs no sudo.
	if daemonDelegate {
		readReadDelegated("devices")
		return
	}
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}

	cpAddr, _ := cmd.Flags().GetString("cp")

	// connect to the CP, trying each candidate front-end in turn (identity code / gateway / overseas CP),
	// so a single briefly-unreachable front-end doesn't fail the whole command (mirrors the ssh path).
	cpConn, err := dialControlPlaneWithFallback(cmd.Context(), cfg, cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		failf("连接控制平面失败：%v", err)
	}
	defer cpConn.Close()

	// establish the session identity (guide to login/registration if not logged in)
	if _, err := authenticate(cpConn, cfg); err != nil {
		if isNotLoggedIn(err) {
			loginRequired(cfg, "vialync devices")
		}
		if isTokenRejected(err) {
			reloginRequired("vialync devices", err)
		}
		failf("获取设备列表需要先登录：%v", err)
	}

	// Sync the account's device names into the local alias map + ~/.ssh/config AND fetch the list for display,
	// reusing THIS connection — one round trip, no second Control Plane connection.
	full, ferr := fetchAndSyncDeviceList(cmd.Context(), cpConn, cfg, true)
	if ferr != nil {
		failf("从控制平面获取设备列表失败：%v", ferr)
	}

	if len(full.Devices) == 0 {
		fmt.Println("此账号尚未绑定任何设备（运行 `vialync bind <DEVICE_ID>` 添加）")
		return
	}

	// group: own devices (auto) / manually bound (manual) / authorized-only; within each group sort by most
	// recent connection time descending.
	var own, bound, authz []*pb.DeviceInfo
	for _, d := range full.Devices {
		switch d.BoundBy {
		case "auto":
			own = append(own, d)
		case "authorized":
			authz = append(authz, d)
		default: // "" (legacy) or "manual"
			bound = append(bound, d)
		}
	}
	sortByRecent(own)
	sortByRecent(bound)
	sortByRecent(authz)

	// Own(automatically bound) devices first, then manually bound, then authorized-only, in one contiguous
	// compact block (marker-driven like `tailscale status`; no blank-line separator between the groups).
	// Column widths are sized to the longest cell per column (name / device ID / OS / status) with a
	// 4-space gap, computed across ALL results so every group stays aligned with the others.
	w := computeDeviceWidths(full.Devices)
	collide := deviceNameCollisions(full.Devices)
	printDeviceRows(own, cfg, w, collide)
	if len(bound) > 0 {
		printDeviceRows(bound, cfg, w, collide)
	}
	if len(authz) > 0 {
		printDeviceRows(authz, cfg, w, collide)
	}
}
func sortByRecent(devs []*pb.DeviceInfo) {
	sort.SliceStable(devs, func(i, j int) bool {
		return devs[i].LastConnectedAt > devs[j].LastConnectedAt
	})
}

// deviceNameCollisions returns the set of device names that map to MORE THAN ONE device in the list. Within an
// account these names are ambiguous (you cannot tell which device `ssh user@<name>` targets) and their ssh-config
// alias is skipped; flagged here so the listing can tell the user to use the unique identity code instead.
func deviceNameCollisions(devs []*pb.DeviceInfo) map[string]bool {
	count := make(map[string]int, len(devs))
	for _, d := range devs {
		if n := displayDeviceName(d); n != "" {
			count[n]++
		}
	}
	out := make(map[string]bool)
	for name, n := range count {
		if n > 1 {
			out[name] = true
		}
	}
	return out
}

// displayDeviceName returns the name shown for a device (alias over hostname, matching printDeviceRows).
func displayDeviceName(d *pb.DeviceInfo) string {
	if d == nil {
		return ""
	}
	if d.Alias != "" {
		return d.Alias
	}
	return d.DeviceName
}

// printDeviceRows prints a device list with a per-row status marker in its own column, keeping rows aligned:
//   - "*"  the current machine's own device
//   - "•"  another device of this account (automatically bound)
//   - "+"  a manually bound device
//   - "~"  a device merely AUTHORIZED to this account (third identity state; reach it with a security password)
//
// Group headers are dropped for a compact, Tailscale-`status`-style listing; the marker is derived per device
// from its bound_by relation (see deviceMarker).
func printDeviceRows(devs []*pb.DeviceInfo, cfg *config.Config, w deviceWidths, collide map[string]bool) {
	for _, d := range devs {
		marker := deviceMarker(d, cfg)
		// Effective name: the cloud account alias takes precedence; otherwise fall back to the device's
		// reported hostname. (When the alias is empty, a machine's historical custom alias is used only
		// for connecting, not for display.)
		name := displayDeviceName(d)
		// An ambiguous name (shared by another device in this account) has no ssh-config alias; add a compact
		// inline hint so the user knows to reach it by its unique identity code instead of the name.
		note := ""
		if collide[name] {
			note = " " + ambiguousNameNote
		}
		// Trailing "last seen" column: '-'-while-online / relative time once offline. It is left-flushed
		// with no padding (no following column to align against) for a compact, Tailscale-style view.
		// (P3-50) Printf's %-*s width is measured in runes, but CJK glyphs occupy 2 terminal columns, so
		// padding by runes misaligns multibyte names; pad by display width (East-Asian-wide = 2) instead.
		fmt.Printf("%s %s%s%s%s %s%s\n",
			marker,
			padCell(name, w.name),
			padCell(FormatDeviceID(d.DeviceId), w.id),
			padCell(d.Os, w.os),
			padCell(statusText(d), w.status),
			lastSeenText(d), note)
	}
}

// deviceMarker returns the status marker for one device row (see printDeviceRows): "*" this machine, "•" another
// auto-bound device of the account, "+" a manually bound device, "~" a merely-authorized device.
func deviceMarker(d *pb.DeviceInfo, cfg *config.Config) string {
	switch d.BoundBy {
	case "auto":
		if d.DeviceId == cfg.DeviceID {
			return "*"
		}
		return "•"
	case "authorized":
		return "~"
	default: // "" (legacy) or "manual"
		return "+"
	}
}

// ambiguousNameNote is the inline hint appended to a device whose display name is not unique within the account.
const ambiguousNameNote = "（名称已被占用 —— 请通过其识别码访问）"

// deviceWidths holds the printable width (cell length + 4-space gap) for each column of the device table.
type deviceWidths struct {
	name, id, os, status int
}

// runeDisplayWidth reports the terminal column width of one rune: East-Asian-wide (CJK/Kana/fullwidth) chars
// occupy 2 columns, everything else 1. ASCII control chars are treated as width 0 because they are not
// printable, but device names/values here are plain text so this rarely applies.
func runeDisplayWidth(r rune) int {
	if r < 32 {
		return 0
	}
	// East Asian Wide / Fullwidth / Hangul / CJK map to 2 terminal columns. Rather than pulling in the full
	// UAX#11 table, the common wide scripts and the Fullwidth Forms block (U+FF00–U+FFEF) cover what a device
	// name realistically contains (Han, Hangul, Kana, fullwidth glyphs).
	switch {
	case unicode.Is(unicode.Han, r), unicode.Is(unicode.Hangul, r),
		unicode.Is(unicode.Hiragana, r), unicode.Is(unicode.Katakana, r):
		return 2
	}
	if r >= 0xFF00 && r <= 0xFFEF { // Halfwidth and Fullwidth Forms
		return 2
	}
	return 1
}

// displayWidth returns the total terminal display width of s (East-Asian-wide runes count double).
func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeDisplayWidth(r)
	}
	return w
}

// padCell right-pads s with spaces to the given display width (never truncates; returns s unchanged when
// it already fills or exceeds the width). This matches how computeDeviceWidths sums displayWidth so the
// columns line up even with multibyte CJK names (P3-50).
func padCell(s string, width int) string {
	if pad := width - displayWidth(s); pad > 0 {
		return s + strings.Repeat(" ", pad)
	}
	return s
}

// statusText returns "online" or "offline" for the device.
func statusText(d *pb.DeviceInfo) string {
	if d.Online {
		return "在线"
	}
	return "离线"
}

// computeDeviceWidths measures the longest cell in each column over devs (name / device ID / OS / status)
// using the same rules as printing (alias over hostname, formatted device ID), then adds a 4-space gap so
// no two columns collide. Multi-byte names (e.g. CJK) are measured by rune width, not raw bytes.
func computeDeviceWidths(devs []*pb.DeviceInfo) deviceWidths {
	var w deviceWidths
	grow := func(cur *int, s string) {
		if v := displayWidth(s); v > *cur {
			*cur = v
		}
	}
	for _, d := range devs {
		name := d.DeviceName
		if d.Alias != "" {
			name = d.Alias
		}
		grow(&w.name, name)
		grow(&w.id, FormatDeviceID(d.DeviceId))
		grow(&w.os, d.Os)
		grow(&w.status, statusText(d))
	}
	w.name += 4
	w.id += 4
	w.os += 4
	w.status += 4
	return w
}

// lastSeenText renders the device's last-online moment for the trailing column: "-" while the device is
// still connected (no "last seen" yet — the status column already says online), a relative time once
// offline, or "-" if it has never come online.
func lastSeenText(d *pb.DeviceInfo) string {
	if d.Online {
		return "-"
	}
	if d.LastSeenAt <= 0 {
		return "-"
	}
	elapsed := time.Since(time.Unix(d.LastSeenAt, 0))
	switch {
	case elapsed < 0:
		return "刚刚"
	case elapsed < time.Minute:
		return fmt.Sprintf("%d秒前", int(elapsed.Seconds()))
	case elapsed < time.Hour:
		return fmt.Sprintf("%d分钟前", int(elapsed.Minutes()))
	case elapsed < 24*time.Hour:
		return fmt.Sprintf("%d小时前", int(elapsed.Hours()))
	default:
		return fmt.Sprintf("%d天前", int(elapsed.Hours()/24))
	}
}
