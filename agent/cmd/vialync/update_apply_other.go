//go:build !windows

// update_apply_other.go is the non-Windows stub for the delegated-update IPC op.
//
// Route B (delegate the binary swap to the SYSTEM link daemon so no UAC is needed) exists only for Windows: on
// Linux/macOS `vialync update` runs with root/sudo and renames the binary itself, so `applyupdate` is never used.
package main

import "fmt"

func handleApplyUpdate(_ *ipcRequest) (string, error) {
	return "", fmt.Errorf("该平台不支持委托更新")
}
