package main

import (
	"fmt"
	"github.com/spf13/cobra"
	"net"
	"time"
	"github.com/hust-lai/vialync/agent/internal/agent"
)

func newSessionsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "sessions",
		Short: "显示最近的连接审计（时间/来源/模式/时长）",
		Long: "显示此目标上最近的入站连接记录（stage D）。\n" +
			"数据来自 vialync 会话日志，由代理在每次会话开始/结束时写入。",
		Run: runSessions,
	}
}

func runSessions(cmd *cobra.Command, args []string) {
	// In Linux system mode a non-root user can't read the root-owned session log; delegate to the root daemon.
	if daemonDelegate {
		readReadDelegated("sessions")
		return
	}
	sessions := agent.SessionsFromLog()
	if len(sessions) == 0 {
		fmt.Println("尚未记录任何会话")
		return
	}
	fmt.Printf("%s %s %s %s %s\n",
		padCell("时间", 10), padCell("模式", 6), padCell("类型", 8), padCell("来源", 24), "时长")
	fmt.Println("-----------------------------------------------------------------------")
	for _, s := range sessions {
		kind := s.Kind
		if kind == "" {
			kind = "-"
		}
		fmt.Printf("%-10s %-6s %-8s %-24s %s\n",
			s.Time.Format("15:04:05"), s.Mode, kind, s.Remote, s.Duration.Round(time.Second))
	}
}

func newWhoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "who",
		Short: "显示当前谁连接到此设备",
		Long: "显示当前连接到此设备的控制端（来源 IP/模式/连接时间），" +
			"类似 Unix 的 `who` 命令。数据来自实时会话状态。\n" +
			"与 `vialync sessions`（历史审计）不同，`vialync who` 只反映活动的连接。",
		Run: runWho,
	}
}

func runWho(cmd *cobra.Command, args []string) {
	// In Linux system mode a non-root user can't read the root-owned live session state; delegate to the daemon.
	if daemonDelegate {
		readReadDelegated("who")
		return
	}
	sessions := agent.ActiveSessions()
	if len(sessions) == 0 {
		fmt.Println("没有活动的连接")
		return
	}
	// compact, `who`-style listing, no column header: source IP, mode, start time, connected duration.
	for _, s := range sessions {
		ip := s.Remote
		if h, _, err := net.SplitHostPort(s.Remote); err == nil {
			ip = h
		}
		fmt.Printf("%-20s %-6s %s  （已连接 %s）\n",
			ip, s.Mode, s.StartedAt.Format("15:04:05"), time.Since(s.StartedAt).Round(time.Second))
	}
}
