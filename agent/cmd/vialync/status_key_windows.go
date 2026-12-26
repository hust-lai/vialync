//go:build windows

// status_key_windows.go implements the elevated "show the Access Key" paths: `vialync status --reveal`
// (re-runs this command elevated) and `vialync status --key-ui` (spawned by the tray). The key file is
// Administrator-only (P1-03), so a standard user gets it with one UAC confirmation instead of having to
// open an elevated terminal by hand.

package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/hust-lai/vialync/agent/internal/agent"
)

// statusElevated reports whether this process already holds administrator rights.
func statusElevated() bool { return isWindowsAdmin() }

// runStatusKeyUI shows the Access Key in a message box and copies it to the clipboard. A non-elevated call
// re-runs itself elevated with a hidden console (one UAC prompt).
func runStatusKeyUI() {
	if !isWindowsAdmin() {
		elevateToRoot(elevateHidden) // never returns on success
		return
	}
	key := agent.ReadAccessKey()
	if key == "" {
		key = agent.LoadAccessKey()
	}
	if key == "" {
		showKeyMessageBox("vialync 临时密码", "无法读取临时密码：设备可能尚未注册，或密钥文件不可读。")
		os.Exit(1)
	}
	msg := "临时密码：" + key
	if copyToClipboard(key) {
		msg += "\n\n已复制到剪贴板。"
	}
	showKeyMessageBox("vialync 临时密码", msg)
	os.Exit(0)
}

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procMessageBoxW      = modUser32.NewProc("MessageBoxW")
	procOpenClipboard    = modUser32.NewProc("OpenClipboard")
	procEmptyClipboard   = modUser32.NewProc("EmptyClipboard")
	procSetClipboardData = modUser32.NewProc("SetClipboardData")
	procCloseClipboard   = modUser32.NewProc("CloseClipboard")
	procGlobalAlloc      = modKernel32.NewProc("GlobalAlloc")
	procGlobalLock       = modKernel32.NewProc("GlobalLock")
	procGlobalUnlock     = modKernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory    = modKernel32.NewProc("RtlMoveMemory")
)

const (
	cfUnicodeText   = 13
	gmemMoveable    = 0x0002
	mbOK            = 0x00000000
	mbIconInfo      = 0x00000040
	mbSetForeground = 0x00010000
)

// showKeyMessageBox displays a modal message box in the caller's interactive session.
func showKeyMessageBox(title, text string) {
	t, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	c, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), mbOK|mbIconInfo|mbSetForeground)
}

// copyToClipboard puts s on the clipboard as CF_UNICODETEXT.
func copyToClipboard(s string) bool {
	if r, _, _ := procOpenClipboard.Call(0); r == 0 {
		return false
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	utf16, err := windows.UTF16FromString(s)
	if err != nil {
		return false
	}
	h, _, _ := procGlobalAlloc.Call(gmemMoveable, uintptr(len(utf16)*2))
	if h == 0 {
		return false
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return false
	}
	// R-P3-06: copy through RtlMoveMemory(dst, src, bytes) instead of converting the syscall's uintptr back to
	// unsafe.Pointer (which `go vet` correctly rejects). utf16 stays reachable until the copy returns.
	procRtlMoveMemory.Call(p, uintptr(unsafe.Pointer(&utf16[0])), uintptr(len(utf16)*2))
	procGlobalUnlock.Call(h)
	if r, _, _ := procSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		return false
	}
	return true
}
