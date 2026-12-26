// files.go `vialync files` — the authorization entry for the browse surface (stage 2 read-only, stage 3 write).
//
// Browsing is open by default: `file_read_all` (absent = on) exposes the fixed disks (Windows) or "/" plus the home
// directory (Unix) as read-only roots, and the single user folder Downloads/Vialync as the writable one. Explicit
// `vialync files allow <dir> [--rw]` entries are merged in ahead of those and always win for their path, and the
// exclusion list (built-in system locations + `file_deny_paths`) still applies. Authorization is machine-wide
// state, so the write goes straight to config.yaml when this process may write it, is delegated to the root/SYSTEM
// link daemon otherwise, and only escalates as a last resort (see updateFilesConfig).
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
)

func newFilesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "files",
		Short: "文件共享授权：允许控制端浏览 / 下载 / 写入本机文件夹",
		Long: "管理本机授权给控制端（手机 / 另一台电脑）的文件夹。\n" +
			"默认：全盘只读可浏览（file_read_all 开启，可配置 file_read_all: false 关闭）；\n" +
			"      ~/Downloads/Vialync 作为唯一的文件接收目录自动加入（file_write_enabled 缺省开启，vialync files upload-dir 可改）；删除默认是永久删除。\n" +
			"  vialync files list                     # 查看生效根（显式 + 自动）\n" +
			"  vialync files allow <dir> --rw         # 授权其它文件夹可写（新建 / 覆盖 / 重命名 / 删除）\n" +
			"  vialync files allow <dir>              # 设为只读（也可用来关掉某个默认可写目录）\n" +
			"  vialync files upload-dir <dir>         # 修改手机上传的唯一目标目录\n" +
			"  vialync files read on|off              # 开启/关闭全盘只读浏览\n" +
			"  vialync files write on|off             # 开启/关闭文件接收（可写上传目录）\n" +
			"  vialync files deny <dir|root-id>       # 取消授权 / 撤销某个只读覆盖\n" +
			"  vialync files trash on                 # 启用 7 天回收站（默认关闭）\n" +
			"  vialync files trash list               # 查看回收站条目\n" +
			"  vialync files trash restore <条目>     # 恢复到删除前的位置\n" +
			"系统目录（Windows\\Program Files、/etc 等）与 file_deny_paths 中的路径始终禁止访问。",
	}
	allow := &cobra.Command{
		Use:   "allow <dir>",
		Short: "授权一个文件夹（默认只读，--rw 开启写入）",
		Long: "把本机的一个文件夹授权给控制端。\n" +
			"路径会被解析为规范化的绝对路径（符号链接解析到真实目录），重复授权同一目录是幂等的。\n" +
			"默认只读；追加 --rw（或 --ro=false）才授予写权限：新建、覆盖写、重命名与删除（删除默认为永久删除）。",
		Args: cobra.ExactArgs(1),
		Run:  runFilesAllow,
	}
	allow.Flags().Bool("ro", true, "只读授权（默认）；传 --ro=false 等同于 --rw")
	allow.Flags().Bool("rw", false, "授予写权限：写入 / 新建 / 重命名 / 删除")
	deny := &cobra.Command{
		Use:     "deny <dir|root-id>",
		Aliases: []string{"rm", "remove"},
		Short:   "取消一个文件夹的授权",
		Args:    cobra.ExactArgs(1),
		Run:     runFilesDeny,
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "列出已授权给控制端的文件夹",
		Args:  cobra.NoArgs,
		Run:   runFilesList,
	}
	uploadDir := &cobra.Command{
		Use:   "upload-dir [<dir>]",
		Short: "查看或修改手机上传的唯一目标目录",
		Long: "手机 / 控制端上传的文件只落在一个目录（根 ID 固定为 vialync），默认 ~/Downloads/Vialync。\n" +
			"  vialync files upload-dir           # 显示当前上传目录\n" +
			"  vialync files upload-dir <dir>     # 改为指定文件夹（必须是已存在的目录）\n" +
			"  vialync files upload-dir --reset   # 恢复默认 ~/Downloads/Vialync\n" +
			"同一时间只能有一个上传目录（配置键 file_upload_dir），不会像 file_roots 那样出现多个可写根。",
		Args: cobra.MaximumNArgs(1),
		Run:  runFilesUploadDir,
	}
	uploadDir.Flags().Bool("reset", false, "恢复默认上传目录 ~/Downloads/Vialync")
	readCmd := &cobra.Command{
		Use:   "read <on|off>",
		Short: "开启/关闭全盘只读浏览（file_read_all）",
		Long: "开启后控制端可只读浏览整机（固定盘 / “/” + 家目录）；关闭后只保留显式 file_roots 的根。\n" +
			"与写权限（files write）相互独立：关闭读权限不影响手机向接收目录传文件。",
		Args: cobra.ExactArgs(1),
		Run:  func(cmd *cobra.Command, args []string) { runFilesPermission(args[0], "read") },
	}
	writeCmd := &cobra.Command{
		Use:   "write <on|off>",
		Short: "开启/关闭文件接收（唯一的可写上传目录）",
		Long: "开启后控制端可向接收目录上传文件（默认 ~/Downloads/Vialync，files upload-dir 可改）；\n" +
			"关闭后该可写目录被移除，上传被拒绝、客户端隐藏入口；读权限不受影响。",
		Args: cobra.ExactArgs(1),
		Run:  func(cmd *cobra.Command, args []string) { runFilesPermission(args[0], "write") },
	}
	trash := &cobra.Command{
		Use:   "trash <on|off>",
		Short: "回收站：开关、列出已删除条目、恢复",
		Long: "管理可写目录中的回收站（默认关闭）。\n" +
			"  vialync files trash on|off                # 设置删除行为\n" +
			"  vialync files trash list [目录]           # 列出回收站条目（默认遍历所有可写目录，含自动加入的）\n" +
			"  vialync files trash restore <条目> [目录] # 恢复到删除前的位置\n" +
			"  on：删除的文件移入该目录的 .vialync-trash，保留 7 天后自动清理。\n" +
			"  off（默认）：删除立即生效并不可恢复。\n" +
			"该开关是设备级的，作用于所有可写授权目录；list/restore 由当前用户直接操作本机目录。",
		Args: cobra.ExactArgs(1),
		Run:  runFilesTrash,
	}
	trashList := &cobra.Command{
		Use:   "list [dir]",
		Short: "列出回收站条目",
		Long: "列出回收站中由本 agent 删除的条目（最新在前）。\n" +
			"不指定目录时遍历所有可写目录；指定目录时只查看该目录，不需要读取授权配置。\n" +
			"恢复时把「条目」列的值原样传给 vialync files trash restore。",
		Args: cobra.MaximumNArgs(1),
		Run:  runFilesTrashList,
	}
	trashRestore := &cobra.Command{
		Use:   "restore <entry> [dir]",
		Short: "把回收站条目恢复到删除前的位置",
		Long: "把一条回收站记录移回它被删除时的相对路径。\n" +
			"目标已存在时默认拒绝（加 --overwrite 可覆盖普通文件或空目录）；没有原始路径记录的旧条目无法恢复。\n" +
			"不指定目录时会在所有可写授权目录中查找该条目，命中多个时需要显式指定目录。",
		Args: cobra.RangeArgs(1, 2),
		Run:  runFilesTrashRestore,
	}
	trashRestore.Flags().Bool("overwrite", false, "覆盖已存在的普通文件或空目录")
	trash.AddCommand(trashList, trashRestore)
	cmd.AddCommand(allow, deny, list, uploadDir, readCmd, writeCmd, trash)
	return cmd
}

// runFilesUploadDir shows, replaces or resets the single upload folder (`file_upload_dir`). One folder only: the
// client never picks a destination, so an upload always has one predictable landing point.
func runFilesUploadDir(cmd *cobra.Command, args []string) {
	reset, _ := cmd.Flags().GetBool("reset")
	if reset && len(args) > 0 {
		failf("--reset 不能与目录参数同时使用。")
	}
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	switch {
	case reset:
		if err := updateFilesConfig(ipcRequest{Op: "upload-dir-reset"}); err != nil {
			failf("恢复默认上传目录失败：%v", err)
		}
		_, def := agent.UploadRootPath(nil)
		fmt.Printf("已恢复默认上传目录：%s\n", def)
		fmt.Println("代理运行中时数秒内生效；本机代理未运行则在下次启动后生效。")
	case len(args) == 1:
		dir, cerr := canonicalBrowseDir(args[0])
		if cerr != nil {
			failf("%v", cerr)
		}
		if err := updateFilesConfig(ipcRequest{Op: "upload-dir", Path: dir}); err != nil {
			failf("修改上传目录失败：%v", err)
		}
		fmt.Printf("上传目录已改为：%s\n", dir)
		fmt.Println("代理运行中时数秒内生效；本机代理未运行则在下次启动后生效。")
	default:
		cur, def := agent.UploadRootPath(cfg)
		fmt.Printf("上传目录：%s\n", cur)
		if cfg == nil || strings.TrimSpace(cfg.FileUploadDir) == "" {
			fmt.Println("  （默认；vialync files upload-dir <dir> 可修改，--reset 恢复默认）")
		} else {
			fmt.Printf("  默认目录：%s（vialync files upload-dir --reset 恢复）\n", def)
		}
	}
}

// runFilesPermission toggles the device-wide read (`file_read_all`) or write (`file_write_enabled`) permission.
func runFilesPermission(arg, op string) {
	on, ok := parseOnOff(arg)
	if !ok {
		failf("用法：vialync files %s <on|off>", op)
	}
	if err := updateFilesConfig(ipcRequest{Op: op, Enabled: on}); err != nil {
		failf("保存权限设置失败：%v", err)
	}
	switch {
	case op == "read" && on:
		fmt.Println("读权限已开启：控制端可只读浏览整机（固定盘 / “/” + 家目录）。")
	case op == "read":
		fmt.Println("读权限已关闭：控制端只能看到显式授权的目录（file_roots）。")
	case on:
		fmt.Println("写权限已开启：控制端可向唯一的文件接收目录上传文件。")
	default:
		fmt.Println("写权限已关闭：文件接收目录被移除，上传会被拒绝。")
	}
	fmt.Println("代理运行中时数秒内生效；本机代理未运行则在下次启动后生效。")
}

func parseOnOff(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "enable", "enabled", "true", "1":
		return true, true
	case "off", "disable", "disabled", "false", "0":
		return false, true
	}
	return false, false
}

// runFilesAllow authorizes one folder, read-only unless write access was explicitly requested.
func runFilesAllow(cmd *cobra.Command, args []string) {
	ro, _ := cmd.Flags().GetBool("ro")
	rw, _ := cmd.Flags().GetBool("rw")
	if rw && cmd.Flags().Changed("ro") && ro {
		failf("--rw 与 --ro 不能同时使用。")
	}
	write := rw || !ro
	dir, err := canonicalBrowseDir(args[0])
	if err != nil {
		failf("%v", err)
	}
	if err := updateFilesConfig(ipcRequest{Op: "allow", Path: dir, ReadWrite: write}); err != nil {
		failf("保存文件授权失败：%v", err)
	}
	mode := "只读"
	if write {
		mode = "读写"
	}
	fmt.Printf("已授权（%s）：%s\n", mode, dir)
	fmt.Printf("  根 ID：%s  显示名：%s\n", config.DeriveFileRootID(dir), filepath.Base(dir))
	if write {
		fmt.Println("写权限已开启：控制端可新建/覆盖/重命名/删除；删除默认移入该目录的 .vialync-trash（保留 7 天）。")
	}
	fmt.Println("代理运行中时数秒内生效；本机代理未运行则在下次启动后生效。")
	fmt.Println("控制端需重新连接（或刷新设备信息）后才能看到该入口。")
}

// runFilesDeny revokes one folder by path or by root id.
func runFilesDeny(cmd *cobra.Command, args []string) {
	arg := strings.TrimSpace(args[0])
	if arg == "" {
		failf("用法：vialync files deny <dir|root-id>")
	}
	req := ipcRequest{Op: "deny"}
	if strings.HasPrefix(arg, "root-") {
		req.RootID = arg
	} else {
		req.Path = canonicalRootPathForRemove(arg)
	}
	if err := updateFilesConfig(req); err != nil {
		failf("取消文件授权失败：%v", err)
	}
	fmt.Printf("已取消文件授权（若此前存在）：%s\n", arg)
}

// runFilesTrash toggles the device-wide recycle bin for deletes through writable roots.
func runFilesTrash(cmd *cobra.Command, args []string) {
	var disabled bool
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "on", "enable", "enabled":
		disabled = false
	case "off", "disable", "disabled":
		disabled = true
	default:
		failf("用法：vialync files trash <on|off>")
	}
	if err := updateFilesConfig(ipcRequest{Op: "trash", TrashDisabled: disabled}); err != nil {
		failf("保存回收站设置失败：%v", err)
	}
	if disabled {
		fmt.Println("回收站已关闭（默认）：授权目录中的删除将立即永久删除，无法恢复。")
	} else {
		fmt.Println("回收站已开启：删除的文件移入各目录的 .vialync-trash，保留 7 天后自动清理。")
	}
	fmt.Println("代理运行中时数秒内生效；本机代理未运行则在下次启动后生效。")
}

// runFilesTrashList prints the recycle bin of one folder (when given) or of every writable authorized root.
func runFilesTrashList(cmd *cobra.Command, args []string) {
	var dirArg string
	if len(args) > 0 {
		dirArg = args[0]
	}
	roots := trashTargetRoots(dirArg)
	printed := 0
	for _, r := range roots {
		items, err := agent.ListTrashEntries(r.Path)
		if err != nil {
			if dirArg != "" {
				failf("读取回收站失败：%v", err)
			}
			continue
		}
		if len(items) == 0 {
			continue
		}
		if printed == 0 {
			fmt.Printf("%-20s %-8s %-19s %-16s %s\n", "条目", "类型", "删除时间", "大小", "原路径")
			fmt.Println(strings.Repeat("-", 96))
		}
		printed += len(items)
		for _, it := range items {
			kind := "文件"
			if it.IsDir {
				kind = "目录"
			}
			path := it.Path
			if !it.Restorable {
				path = "（无原始路径记录，不可恢复）"
			} else if len(roots) > 1 {
				path = filepath.Join(r.Path, filepath.FromSlash(it.Path))
			}
			fmt.Printf("%-20s %-8s %-19s %-16s %s\n",
				it.Entry, kind, time.Unix(it.DeletedUnix, 0).Format("2006-01-02 15:04"), formatTrashSize(it.Size, it.IsDir), path)
		}
	}
	if printed == 0 {
		fmt.Println("回收站为空（或回收站已关闭、当前没有可写目录）。")
		fmt.Println("回收站默认关闭（删除即永久删除），vialync files trash on 可启用；它只存在于可写目录中")
	}
	fmt.Println("恢复：vialync files trash restore <条目> [目录]    保留 7 天后自动清理")
}

// runFilesTrashRestore restores one entry, locating the owning root when the folder was not given explicitly.
func runFilesTrashRestore(cmd *cobra.Command, args []string) {
	entry := strings.TrimSpace(args[0])
	if entry == "" {
		failf("用法：vialync files trash restore <条目> [目录]")
	}
	var dirArg string
	if len(args) > 1 {
		dirArg = args[1]
	}
	overwrite, _ := cmd.Flags().GetBool("overwrite")

	// Locate first, then act: an entry name is only unique inside one folder, so restoring while still scanning
	// could touch the wrong folder and then refuse the duplicate.
	var owners []config.FileRoot
	for _, r := range trashTargetRoots(dirArg) {
		items, err := agent.ListTrashEntries(r.Path)
		if err != nil {
			if dirArg != "" {
				failf("读取回收站失败：%v", err)
			}
			continue
		}
		for _, it := range items {
			if it.Entry == entry {
				owners = append(owners, r)
				break
			}
		}
	}
	if len(owners) == 0 {
		failf("未找到回收站条目：%s", entry)
	}
	if len(owners) > 1 {
		failf("条目 %s 同时存在于多个授权目录，请显式指定目录：vialync files trash restore %s <目录>", entry, entry)
	}
	rel, err := agent.RestoreTrashEntry(owners[0].Path, entry, overwrite)
	if err != nil {
		failf("恢复失败：%v", err)
	}
	fmt.Printf("已恢复：%s\n", filepath.Join(owners[0].Path, filepath.FromSlash(rel)))
}

// trashTargetRoots resolves the folders a trash command operates on: an explicit folder wins (and needs no
// readable config), otherwise every effective writable root is used — explicit read-write entries plus the default
// Downloads/Vialync upload folder. Read-only roots are skipped because a recycle bin only exists where delete was
// allowed.
func trashTargetRoots(dirArg string) []config.FileRoot {
	if dir := strings.TrimSpace(dirArg); dir != "" {
		real, err := canonicalBrowseDir(dir)
		if err != nil {
			failf("%v", err)
		}
		return []config.FileRoot{{
			RootID:      config.DeriveFileRootID(real),
			Path:        real,
			DisplayName: filepath.Base(real),
			ReadWrite:   true,
		}}
	}
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v（可改用 vialync files trash <子命令> <目录> 直接指定目录）", err)
	}
	var roots []config.FileRoot
	for _, r := range agent.EffectiveFileRoots(cfg) {
		if !r.Writable {
			continue
		}
		id := strings.TrimSpace(r.RootID)
		if id == "" {
			id = config.DeriveFileRootID(r.Path)
		}
		roots = append(roots, config.FileRoot{RootID: id, Path: r.Path, DisplayName: r.DisplayName, ReadWrite: true})
	}
	return roots
}

// formatTrashSize renders an entry's size for the listing; directories carry no byte count.
func formatTrashSize(size uint64, isDir bool) string {
	if isDir {
		return "-"
	}
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	value := float64(size)
	for _, u := range units {
		value /= unit
		if value < unit {
			return fmt.Sprintf("%.1f %s", value, u)
		}
	}
	return fmt.Sprintf("%.1f PB", value/unit)
}

// runFilesList prints the authorized folders. In Linux system mode a non-root user cannot read the root-owned
// config, so the query is answered by the root link daemon instead (same path as `vialync devices`). A daemon
// that predates the "fileroots" kind (version skew after a partial update) answers "未知的读取类型"; fall back
// to a direct read instead of failing the listing.
func runFilesList(cmd *cobra.Command, args []string) {
	if daemonDelegate {
		rep, err := requestRead("fileroots")
		if err == nil {
			fmt.Print(rep.Msg)
			return
		}
		if !strings.Contains(err.Error(), "未知的读取类型") {
			failf("%v", err)
		}
	}
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	printFileRoots(cfg)
}

// printFileRoots renders the EFFECTIVE root list — explicit entries plus the automatic ones generated by
// file_read_all — plus the delete behavior. Shared by the CLI and the link daemon's delegated "fileroots" read
// (which renders inside the root process and returns the text), so both paths stay identical.
func printFileRoots(cfg *config.Config) {
	roots := agent.EffectiveFileRoots(cfg)
	readAll := cfg.FileReadAllEnabled() // opt-in: nil config / missing key => off
	writeOn := cfg.FileWriteEnabledOn() // opt-in: nil config / missing key => off
	trashDisabled := cfg.FileTrashOff()
	if readAll {
		fmt.Println("读权限：开启（全盘只读浏览；vialync files read off 可关闭）")
	} else {
		fmt.Println("读权限：关闭（只显示显式授权目录；vialync files read on 可开启）")
	}
	writes := 0
	if len(roots) == 0 {
		fmt.Println("尚未授权任何文件夹（控制端只能投递文件，无法浏览本机目录）")
		fmt.Println("授权：vialync files allow <dir>    例如：vialync files allow ~/Documents")
	} else {
		fmt.Printf("%-24s %-14s %-14s %s\n", "显示名", "根 ID", "模式", "路径")
		fmt.Println(strings.Repeat("-", 80))
		for _, r := range roots {
			name := strings.TrimSpace(r.DisplayName)
			if name == "" {
				name = filepath.Base(r.Path)
			}
			id := strings.TrimSpace(r.RootID)
			if id == "" {
				id = config.DeriveFileRootID(r.Path)
			}
			// Report the mode the agent actually enforces for this root: read-only unless write was granted.
			mode := "只读"
			if r.Writable {
				mode = "读写"
				writes++
			}
			if r.Auto {
				mode += "(自动)"
			}
			if r.Override {
				mode = "只读(覆盖默认)"
			}
			fmt.Printf("%-24s %-14s %-14s %s\n", name, id, mode, r.Path)
		}
	}
	if writeOn && writes == 0 {
		fmt.Println("文件接收目录：无（被显式只读授权覆盖；vialync files deny <root-id> 可恢复）")
	}
	if !writeOn {
		fmt.Println("文件接收：已关闭（vialync files write on 可开启）")
	} else {
		p, def := agent.UploadRootPath(cfg)
		if p != "" {
			hint := ""
			if cfg != nil && strings.TrimSpace(cfg.FileUploadDir) != "" {
				hint = fmt.Sprintf("（默认 %s，vialync files upload-dir --reset 恢复）", def)
			}
			fmt.Printf("文件接收目录：%s%s\n", p, hint)
		}
	}
	if trashDisabled {
		fmt.Println("删除行为：永久删除（默认；vialync files trash on 可启用 7 天回收站）")
	} else {
		fmt.Println("删除行为：移入 <目录>/.vialync-trash，保留 7 天")
	}
}

// canonicalBrowseDir resolves a user-supplied folder into the canonical absolute path that is persisted as a
// browse root: absolute, symlinks resolved (the agent re-resolves too), and verified to be an existing directory.
func canonicalBrowseDir(dir string) (string, error) {
	abs, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return "", fmt.Errorf("无法解析路径：%w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("文件夹不存在或不可访问：%s", abs)
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("文件夹不存在或不可访问：%s", real)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s 不是文件夹", real)
	}
	return real, nil
}

// canonicalRootPathForRemove canonicalizes a deny argument without requiring it to exist: revoking an
// authorization must keep working after the folder was moved or deleted.
func canonicalRootPathForRemove(p string) string {
	abs, err := filepath.Abs(strings.TrimSpace(p))
	if err != nil {
		return filepath.Clean(p)
	}
	if real, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		return real
	}
	return abs
}

// updateFilesConfig applies one browse-root mutation to the machine config, following the same
// write/delegate/elevate ladder as `vialync forward`: write directly when this process may, delegate the
// identical mutation to the root/SYSTEM link daemon when it may not, and elevate only when there is no daemon
// to delegate to. A successful local write never reaches the daemon, so the mutation is never applied twice.
func updateFilesConfig(req ipcRequest) error {
	if err := applyFilesConfigOp(req); err != nil {
		if derr := delegateConfigIPC("filesupdate", req); derr == nil {
			return nil
		}
		elevateMachineWrite()
		return err // report the local failure; the delegation failure is secondary
	}
	return nil
}

// applyFilesConfigOp performs the config mutation for one `vialync files allow/deny/upload-dir/trash`. The same
// function runs in the CLI (direct write) and inside the root link daemon (delegated write), so validation,
// canonicalization and dedupe are identical on both paths — including for the untrusted IPC payload.
func applyFilesConfigOp(req ipcRequest) error {
	switch req.Op {
	case "allow":
		p := filepath.Clean(strings.TrimSpace(req.Path))
		if p == "" || p == "." || !filepath.IsAbs(p) {
			return fmt.Errorf("需要绝对路径：%q", req.Path)
		}
		if len(p) > 4096 || strings.ContainsAny(p, "\x00\r\n") {
			return fmt.Errorf("路径非法：%q", req.Path)
		}
		return config.Update(func(c *config.Config) error {
			id := config.DeriveFileRootID(p)
			for i := range c.FileRoots {
				if sameFileRootPath(c.FileRoots[i].Path, p) {
					// Idempotent: keep one entry per folder and apply the requested mode (default read-only).
					c.FileRoots[i].ReadWrite = req.ReadWrite
					if c.FileRoots[i].RootID == "" {
						c.FileRoots[i].RootID = id
					}
					if c.FileRoots[i].DisplayName == "" {
						c.FileRoots[i].DisplayName = filepath.Base(p)
					}
					return nil
				}
			}
			c.FileRoots = append(c.FileRoots, config.FileRoot{
				RootID:      id,
				Path:        p,
				DisplayName: filepath.Base(p),
				ReadWrite:   req.ReadWrite,
			})
			return nil
		})
	case "deny":
		id := strings.TrimSpace(req.RootID)
		p := filepath.Clean(strings.TrimSpace(req.Path))
		if id == "" && p == "" {
			return errors.New("需要文件夹路径或根 ID")
		}
		return config.Update(func(c *config.Config) error {
			kept := c.FileRoots[:0]
			for _, r := range c.FileRoots {
				if (id != "" && r.RootID == id) || (p != "" && sameFileRootPath(r.Path, p)) {
					continue
				}
				kept = append(kept, r)
			}
			c.FileRoots = kept
			return nil
		})
	case "read":
		on := req.Enabled
		return config.Update(func(c *config.Config) error {
			c.FileReadAll = &on
			return nil
		})
	case "write":
		on := req.Enabled
		return config.Update(func(c *config.Config) error {
			c.FileWriteEnabled = &on
			return nil
		})
	case "upload-dir":
		p := filepath.Clean(strings.TrimSpace(req.Path))
		if p == "" || p == "." || !filepath.IsAbs(p) {
			return fmt.Errorf("需要绝对路径：%q", req.Path)
		}
		if len(p) > 4096 || strings.ContainsAny(p, "\x00\r\n") {
			return fmt.Errorf("路径非法：%q", req.Path)
		}
		return config.Update(func(c *config.Config) error {
			c.FileUploadDir = p
			return nil
		})
	case "upload-dir-reset":
		return config.Update(func(c *config.Config) error {
			c.FileUploadDir = ""
			return nil
		})
	case "trash":
		return config.Update(func(c *config.Config) error {
			disabled := req.TrashDisabled
			c.FileTrashDisabled = &disabled
			return nil
		})
	default:
		return fmt.Errorf("未知的文件授权操作：%q", req.Op)
	}
}

// sameFileRootPath compares two configured root paths. Windows filesystems are case-insensitive, so the same
// folder must not appear twice just because the user typed a different case.
func sameFileRootPath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
