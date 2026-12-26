package main

import (
	"fmt"
	"os"
	"sort"

	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/core/transport"
)

// newTrustCmd returns the `vialync trust` subcommand: inspect and reset the Control Plane identity
// anchors used by self-hosted Control Planes.
//
// Official Control Planes no longer rely on TOFU: they present a certificate signed by a root key built
// into the client, so rotating their static key needs no user action. This command therefore only
// matters for self-hosted deployments that have not signed a certificate; it stays hidden from the
// normal help output on purpose.
func newTrustCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "trust",
		Hidden: true,
		Short:  "查看/重置自建控制平面的身份记录（TOFU）",
		Long: "自建控制平面若未签证书，vialync 会在首次连接时固定它的 Noise 静态公钥（TOFU），\n" +
			"并在之后拒绝出示不同密钥的连接。官方控制平面使用根签名证书，无需本命令。\n" +
			"用法：\n" +
			"  vialync trust                 # 列出已记录的控制平面身份\n" +
			"  vialync trust reset <cp>      # 遗忘 <cp>（主机名或 host:port）的固定记录，使下次连接重新固定\n" +
			"                                #   —— 仅用于自建控制平面正常轮换其静态密钥后",
		Args: cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			if len(args) > 0 {
				switch args[0] {
				case "reset":
					runTrustReset(cmd, args[1:])
					return
				default:
					fmt.Fprintf(os.Stderr, "未知子命令：%s（支持：list / reset）\n", args[0])
					os.Exit(1)
				}
			}
			runTrustList()
		},
	}
	return cmd
}

// list anchors (also reachable as `vialync trust list`).
func runTrustList() {
	anchors, err := transport.PinnedCPAnchors()
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取控制平面信任库失败：%v\n", err)
		os.Exit(1)
	}
	if len(anchors) == 0 {
		fmt.Println("尚未记录任何控制平面（自建控制平面将在首次连接时记录）。")
		return
	}
	hosts := make([]string, 0, len(anchors))
	for h := range anchors {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	fmt.Println("已记录的控制平面身份：")
	for _, h := range hosts {
		a := anchors[h]
		mode := a.Mode
		if mode == "" {
			mode = "tofu"
		}
		fmt.Printf("  %-24s %-5s %s\n", h, mode, transport.Fingerprint(a.Pub))
	}
}

// reset a single host's pin.
func runTrustReset(cmd *cobra.Command, args []string) {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "用法：vialync trust reset <cp>   (cp 是主机名或 host:port)")
		os.Exit(1)
	}
	host := transport.CPPinHost(args[0])
	hosts, err := transport.PinnedCPHosts()
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取控制平面信任库失败：%v\n", err)
		os.Exit(1)
	}
	if _, have := hosts[host]; !have {
		fmt.Printf("控制平面 %q 未固定；无需重置。\n", host)
		return
	}
	if err := transport.ResetCPPin(host); err != nil {
		fmt.Fprintf(os.Stderr, "重置失败：%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("已重置控制平面 %q 的固定记录。下次连接将重新固定它（请先确认这是你要连接的控制平面）。\n", host)
}
