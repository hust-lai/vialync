//go:build linux || windows || darwin

// tray_files.go: the tray-side "移动端文件传输" menu — two independent permission switches plus the receiving-folder
// actions, the graphical counterpart of `vialync files read|write|upload-dir`.
//
// Read (file_read_all) is whole-machine read-only browsing; write (file_write_enabled) is the single receiving
// folder (default <home>/Downloads/Vialync, changeable to any one folder). They are independent: turning read off
// still lets the phone send files, and turning write off just removes the writable root.
//
// The tray never edits config.yaml itself: it shells out to the same CLI verbs through a hidden child process
// (os.Executable() + `files ...`), exactly like the "轮换临时密码" row does. That keeps ONE implementation of the
// rules — path canonicalization, the single upload folder, delegation to the root/SYSTEM link daemon and the
// elevation fallback (see files.go) — and means the tray needs no IPC plumbing or privileges of its own.

package agent

import (
	"fmt"
	"os"
	"strings"

	"github.com/hust-lai/vialync/core/config"
)

// setReadPermissionFromTray toggles whole-machine read-only browsing (`vialync files read on|off`).
func setReadPermissionFromTray(on bool) string {
	state := "off"
	if on {
		state = "on"
	}
	out, err := runVialyncHidden("files", "read", state)
	if err != nil {
		return "切换失败：" + cliFailureMessage(out, err)
	}
	if on {
		return "读权限已开启：控制端可只读浏览整机"
	}
	return "读权限已关闭：控制端只能看到显式授权的目录"
}

// setWritePermissionFromTray toggles the single receiving folder (`vialync files write on|off`).
func setWritePermissionFromTray(on bool) string {
	state := "off"
	if on {
		state = "on"
	}
	out, err := runVialyncHidden("files", "write", state)
	if err != nil {
		return "切换失败：" + cliFailureMessage(out, err)
	}
	if on {
		return "写权限已开启：控制端可以向文件接收目录传文件"
	}
	return "写权限已关闭：文件接收目录已移除，上传会被拒绝"
}

// openUploadDirFromTray opens the receiving folder in the file manager. The tray runs as the logged-in user, so
// it creates the folder in the same place the file worker will use.
func openUploadDirFromTray(cfg *config.Config) string {
	dir, _ := UploadRootPath(cfg)
	if dir == "" {
		return "无法打开：未找到文件接收目录"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "打开失败：" + err.Error()
	}
	if err := openFolder(dir); err != nil {
		return "打开失败：" + err.Error()
	}
	return "已打开文件接收目录：" + dir
}

// changeUploadDirFromTray asks the user for a folder and makes it the single phone-upload destination
// (`vialync files upload-dir <dir>`). There is never more than one, so the client still needs no target picker.
func changeUploadDirFromTray() string {
	dir, err := pickBrowseFolder()
	if err != nil {
		return fmt.Sprintf("无法选择文件夹：%v", err)
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "已取消（上传目录未修改）"
	}
	out, err := runVialyncHidden("files", "upload-dir", dir)
	if err != nil {
		return "修改失败：" + cliFailureMessage(out, err)
	}
	return fmt.Sprintf("文件接收目录已改为：%s", dir)
}

// runVialyncHidden runs one vialync CLI verb in a hidden child process and returns its combined output, so a
// failure can be reported to the user instead of being swallowed.
func runVialyncHidden(args ...string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("无法定位可执行文件：%v", err)
	}
	cmd := hiddenCommand(exe, args...)
	// The tray has no terminal to answer a sudo/UAC prompt. Machine-level writes are delegated to the root link
	// daemon over IPC instead (`filesupdate`, see updateFilesConfig), so mark this child "never elevate".
	cmd.Env = append(os.Environ(), "VIALYNC_NO_ELEVATE=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// cliFailureMessage picks the most useful text from a failed CLI run: its own output when it printed something
// (failf does), otherwise the exec error.
func cliFailureMessage(out string, err error) string {
	if msg := strings.TrimSpace(out); msg != "" {
		return msg
	}
	if err == nil {
		return "未知错误"
	}
	return err.Error()
}
