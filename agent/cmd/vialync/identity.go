package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

// errUnbindRefused is returned by unbindDeviceFromCP when the CP rejects the unbind (e.g. the device is an
// own auto-bound device that must first be logged out). It is distinguished from a network/fault error so a
// caller can offer the "you must logout first" guidance instead of treating it as a transport fault.
var errUnbindRefused = errors.New("控制平面拒绝解绑")

// unbindDeviceFromCP performs the one authenticated UNBIND_DEVICE round-trip and returns a single error,
// wrapping each failure point. (P3-53) The prior inline version nested `if err == nil` four levels deep and
// silently swallowed every intermediate failure; extracting it makes a failed best-effort unbind observable.
func unbindDeviceFromCP(ctx context.Context, cfg *config.Config, cpAddr string) error {
	conn, err := transport.Dial(ctx, cpAddr, transport.GenerateClientTLSConfig())
	if err != nil {
		return fmt.Errorf("connect control plane: %w", err)
	}
	defer conn.Close()
	if _, err := authenticate(conn, cfg); err != nil {
		return fmt.Errorf("authenticate: %w", err)
	}
	req := &pb.UnbindDevice{DeviceId: cfg.DeviceID}
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_UNBIND_DEVICE, req)); err != nil {
		return fmt.Errorf("send unbind: %w", err)
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return fmt.Errorf("read unbind ack: %w", err)
	}
	var ack pb.UnbindDeviceAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return fmt.Errorf("unmarshal unbind ack: %w", err)
	}
	if ack.Error != "" {
		return fmt.Errorf("%w: %s", errUnbindRefused, ack.Error)
	}
	return nil
}

func newIdentityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "identity",
		Short: "管理此机器的身份（设备识别码）",
		Run:   runIdentity,
	}
	cmd.AddCommand(newIdentityResetCmd())
	return cmd
}

func runIdentity(cmd *cobra.Command, args []string) {
	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}
	idDir, _ := transport.DataHomeDir()
	gen := transport.IdentityGeneration()
	fmt.Printf("%s %s\n", padCell("设备识别码：", 16), FormatDeviceID(cfg.DeviceID))
	fmt.Printf("%s %s\n", padCell("身份存储：", 16), idDir)
	fmt.Printf("%s 由本机的 OS 安装 ID + 第 %d 代确定性地生成\n", padCell("身份生成：", 16), gen)
	fmt.Println("此机器在卸载/重装后仍保持相同的设备识别码，")
	fmt.Println("即使身份存储被删除也一样（只要 OS 安装 ID 不变）；")
	fmt.Println("运行 `vialync identity reset` 可获取新的识别码。")
}

func newIdentityResetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reset",
		Short: "抹除此机器的身份，使其在下次启动时获得新的设备识别码",
		Long: "删除可抵御清除的机器身份存储（身份密钥 + 签名密钥 + 派生出的\n" +
			"设备识别码）。此后，下一次 `vialync up` 会派生新的设备识别码。此设备先前的\n" +
			"识别码会尽可能从账号解绑（自有自动绑定设备需先执行 `vialync logout`）。\n" +
			"警告：这将永久改变身份识别码。",
		Run: runIdentityReset,
	}
	// Hidden: ordinary users have no need to change their device code (it is just a locator like a MAC);
	// clone/conflict separation is handled automatically. Kept (non-removed) for internal/support use.
	cmd.Hidden = true
	cmd.Flags().String("cp", "", "控制平面地址（默认：从配置文件读取）")
	cmd.Flags().BoolP("yes", "y", false, "跳过确认")
	return cmd
}

func runIdentityReset(cmd *cobra.Command, args []string) {
	// P2-40: resetting the machine identity is a privileged, destructive mutation (BumpIdentity advances the
	// generation, changing the device code). A standard user doing this locally would be a denial-of-service
	// on the shared device, so non-admin invocations re-run elevated on Windows.
	elevateMachineWrite()

	yes, _ := cmd.Flags().GetBool("yes")
	if !yes {
		fmt.Print("抹除此机器的身份（设备识别码将在下次启动时改变）？[y/N] ")
		var ans string
		fmt.Scanln(&ans)
		if strings.TrimSpace(strings.ToLower(ans)) != "y" && strings.TrimSpace(strings.ToLower(ans)) != "yes" {
			fmt.Println("已取消")
			return
		}
	}

	cfg, err := config.Load()
	if err != nil {
		failf("加载配置失败：%v", err)
	}

	// Best-effort: unbind the previous device code from the account. Own auto-bound devices reject this
	// (you must `vialync logout` first); a failure here does not block the local reset.
	if cfg.DeviceID != "" && cfg.Token != "" {
		cpAddr, _ := cmd.Flags().GetString("cp")
		cpAddr = pickControlPlaneAddr(cmd.Context(), cfg, cpAddr)
		// P3-53: surface the unbind outcome. A CP refusal is a normal "logout first" case (print guidance);
		// any other failure (offline, auth, transport) is logged as a warning rather than swallowed.
		if uerr := unbindDeviceFromCP(cmd.Context(), cfg, cpAddr); uerr != nil {
			if errors.Is(uerr, errUnbindRefused) {
				fmt.Printf("注意：无法从控制平面解绑此设备（%s）——若想移除它，请先运行 `vialync logout`。\n", strings.TrimPrefix(uerr.Error(), "控制平面拒绝解绑: "))
			} else {
				log.Warn("best-effort account unbind failed; device stays bound", zap.Error(uerr))
			}
		} else {
			fmt.Printf("已将设备 %s 从账号解绑\n", FormatDeviceID(cfg.DeviceID))
		}
	}

	// The identity is a deterministic function of (machine id, generation). To yield a genuinely NEW
	// identity, bump the generation: clear the current derived identity + signing key files and advance the
	// generation counter, so the next agent start derives a different code + keys.
	nextGen, berr := transport.BumpIdentity()
	if berr != nil {
		log.Warn("failed to bump machine identity", zap.Uint64("generation", nextGen), zap.Error(berr))
	} else if idDir, derr := transport.DataHomeDir(); derr == nil {
		// Only the identity files are cleared — the machine config (login token, device aliases, forward rules,
		// allowlist) lives in the same directory and is deliberately left alone.
		fmt.Printf("已清除本机身份文件（登录状态与端口转发规则保留）：%s\n", idDir)
		// A manual reset supersedes any record of a previous AUTOMATIC change; drop it so `vialync status`
		// does not keep showing a stale old→new pair after the user intentionally reset.
		agent.ClearIdentityChange()
	}

	// Clear the cached device code so the next start re-derives a fresh one.
	if cfg.DeviceID != "" {
		cfg.DeviceID = ""
		if err := cfg.Save(); err != nil {
			log.Warn("failed to clear device id in config", zap.Error(err))
		}
	}
	fmt.Printf("身份已重置为第 %d 代。启动代理（`vialync up`）以使用新的设备识别码注册。\n", nextGen)
}
