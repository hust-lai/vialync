// sshd_hint.go detects whether the machine this agent runs on actually has an SSH server listening on the
// configured target address. vialync only tunnels TCP to that address; it is not an SSH server itself, and
// Windows does not enable OpenSSH Server by default. Without this check a user sees a perfectly healthy
// "connected" tunnel that dies right after the handshake, with a message that points at the network instead
// of the missing sshd.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/hust-lai/vialync/core/config"
)

// defaultSSHDAddr mirrors the agent's --sshd default.
const defaultSSHDAddr = "localhost:22"

// sshdAddrFromConfig returns the configured sshd target (default localhost:22).
func sshdAddrFromConfig(cfg *config.Config) string {
	if cfg != nil {
		if addr := strings.TrimSpace(cfg.SSHDAddr); addr != "" {
			return addr
		}
	}
	return defaultSSHDAddr
}

// probeSSHD reports whether something accepts TCP connections at addr. Kept short so `vialync status` and
// `doctor` stay snappy; it only needs to answer "is anything listening", not to complete an SSH handshake.
func probeSSHD(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 800*time.Millisecond)
	if err != nil {
		return err
	}
	return conn.Close()
}

// printSSHDHintIfUnavailable checks the local SSH server and prints actionable setup guidance when nothing
// listens on addr. Returns true when the hint was printed. Only call this on the machine running the agent
// (status / doctor / up / install), never on a controller machine (its own sshd is irrelevant).
func printSSHDHintIfUnavailable(addr string) bool {
	if strings.TrimSpace(addr) == "" {
		addr = defaultSSHDAddr
	}
	if err := probeSSHD(addr); err == nil {
		return false
	}
	fmt.Printf("SSH 服务: 未检测到 %s 上的 SSH 服务\n", addr)
	fmt.Println("          ↳ 隧道本身仍可建立，但远端 `vialync ssh` 连进来后无法登录。")
	if runtime.GOOS == "windows" {
		fmt.Println("          Windows 默认不启用 OpenSSH Server；请在被控机以管理员 PowerShell 执行：")
		fmt.Println("            Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0")
		fmt.Println("            Start-Service sshd")
		fmt.Println("            Set-Service -Name sshd -StartupType Automatic")
	} else {
		fmt.Println("          请安装并启动 sshd：")
		fmt.Println("            Debian/Ubuntu: sudo apt install openssh-server")
		fmt.Println("            RHEL/CentOS:   sudo dnf install openssh-server")
	}
	fmt.Println("          开启后重新运行 `vialync status` 验证；详见文档「Windows 被控端：开启 OpenSSH Server」。")
	return true
}

// describeTunnelFirstByteError turns "the tunnel closed before sending an SSH banner" into an actionable
// message. An immediate EOF means the peer agent accepted the tunnel but could not reach its local sshd
// (the common case on Windows without OpenSSH Server), which must not be reported as network packet loss.
func describeTunnelFirstByteError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("已建立到目标设备的加密隧道，但对方在发送 SSH banner 前关闭了连接：最常见原因是目标机未安装或未启动 SSH 服务（Windows 默认不启用 OpenSSH Server）。请在目标机运行 `vialync status` 查看并按提示开启")
	}
	return fmt.Errorf("已连接，但目标在 %v 内未发送任何数据：%w — P2P/中继数据链路可能在丢包；请检查目标网络并运行 `vialync doctor`", firstByteTimeout, err)
}
