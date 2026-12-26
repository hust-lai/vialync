//go:build !windows

// selfdelete_other.go Non-Windows self-delete: a running file can be removed in place (no delayed task).
package main

import (
	"fmt"
	"os"
)

func removeOwnBinary(exe string) {
	if err := os.Remove(exe); err != nil {
		fmt.Printf("警告：删除二进制文件失败（可能需要 root）：%v\n", err)
	} else {
		fmt.Println("已删除二进制文件：" + exe)
	}
}
