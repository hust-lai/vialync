// link_bind.go bind delegation served over the link daemon's local IPC.
//
// In Linux system single-identity mode the config/login token and the saved alias/key map are root-owned 0600, so a
// non-root controller cannot read the account token (to authenticate to the Control Plane) nor write the machine
// config itself — doing so used to force a sudo password on every `vialync bind`. The link daemon runs as root and
// already holds the config, so we reuse its token-authenticated IPC to perform the machinery of bind: the CP
// round-trips (key verify, bind device, provision key/alias) and the root-config persistence.
//
// The CLI keeps every interactive prompt (Access Key entry/retry, device-name choice with account-uniqueness) as
// well as the user-level ~/.ssh/config write — the daemon is root and must not write an arbitrary user's own file.
//
// The delegation is deliberately STATELESS (one request, one reply, per IPC connection, mirroring the `read`
// queries in link_read.go): two discrete operations, each opening its own CP session. bind is a low-frequency
// interactive command, not a hot path, so the extra CP dial per step is an acceptable trade for keeping the IPC
// session model simple.
package main

import (
	"encoding/json"
	"fmt"
	"net"

	"github.com/hust-lai/vialync/core/config"
)

// handleBindInfo answers a bindinfo request: it verifies the device is not this machine's own, and returns the
// device's existing/default alias plus the account-level set of used names (JSON-encoded) so the CLI can prompt a
// unique name locally. The CLI cannot read the root config or reach the CP itself, so the daemon does it.
func (d *daemon) handleBindInfo(c net.Conn, req *ipcRequest) {
	d.reloadCfg()

	deviceID := NormalizeDeviceID(req.Device)
	// Block binding YOUR OWN device (mirrors a standalone bind self-check): the agent auto-binds it on startup.
	if d.cfg.DeviceID != "" && deviceID == NormalizeDeviceID(d.cfg.DeviceID) {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: selfBindError()})
		return
	}

	bs, err := newBindSession(d.cmd.Context(), pickControlPlaneAddr(d.cmd.Context(), d.cfg, ""), d.cfg)
	if err != nil {
		// Surface "not logged in" distinctly (the CLI strips error identity over IPC), so it can show login
		// guidance instead of a bare connection failure.
		if isNotLoggedIn(err) {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未登录"})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: err.Error()})
		return
	}
	defer bs.close()

	alias := bs.existingAlias(deviceID)
	used, _ := accountUsedNames(bs, deviceID)
	// JSON-encode the used-name set so the CLI can host the uniqueness retry loop without a CP round-trip.
	raw, _ := json.Marshal(used)
	if raw == nil {
		raw = []byte("{}")
	}
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Alias: alias, Used: string(raw)})
}

// handleBindOnline answers a bindonline request: a key-free presence/online check of the target device
// against the Control Plane (KEY_VERIFY with no AccessKey). The CLI runs this BEFORE asking for an Access
// Key, so it can tell the user the device is offline/not found up front instead of making them enter a key
// first. The CP only serves key-free checks to authenticated sessions.
func (d *daemon) handleBindOnline(c net.Conn, req *ipcRequest) {
	d.reloadCfg()
	deviceID := NormalizeDeviceID(req.Device)

	bs, err := newBindSession(d.cmd.Context(), pickControlPlaneAddr(d.cmd.Context(), d.cfg, ""), d.cfg)
	if err != nil {
		if isNotLoggedIn(err) {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未登录"})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: err.Error()})
		return
	}
	defer bs.close()
	if cerr := bs.onlineCheck(deviceID); cerr != nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: cerr.Error()})
		return
	}
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
}

// handleBindKey answers a bindkey request: it verifies an Access Key against the Control Plane (KEY_VERIFY,
// lightweight, no binding, no audit) so the CLI can validate the key BEFORE asking for the device name. This
// fronts the bind flow — a wrong key (or a device already enrolled elsewhere, whose key this account cannot
// validate) is rejected here, before the user commits to a name, so the interactive order becomes
// "key → name → bind" with no redundant re-entry of the key after naming.
func (d *daemon) handleBindKey(c net.Conn, req *ipcRequest) {
	d.reloadCfg()
	deviceID := NormalizeDeviceID(req.Device)
	if req.AccessKey == "" {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
		return
	}
	bs, err := newBindSession(d.cmd.Context(), pickControlPlaneAddr(d.cmd.Context(), d.cfg, ""), d.cfg)
	if err != nil {
		if isNotLoggedIn(err) {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "未登录"})
			return
		}
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: err.Error()})
		return
	}
	defer bs.close()
	if verr := bs.verifyKey(deviceID, req.AccessKey); verr != nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: verr.Error()})
		return
	}
	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok"})
}

// handleBindCommit answers a bindcommit request: it binds the device to the account, persists the chosen alias and
// (when given) the verified Access Key into the root config, and provisions key/alias to the Control Plane.
//
// The Access Key is optional (empty = skip verification); when non-empty it is verified BEFORE binding, so a wrong
// key commits nothing — the CLI detects the "access key" rejection and re-prompts for a fresh one. This keeps the
// "three wrong keys leave nothing bound" guarantee of a standalone bind.
func (d *daemon) handleBindCommit(c net.Conn, req *ipcRequest) {
	d.reloadCfg()

	deviceID := NormalizeDeviceID(req.Device)
	alias := req.Alias
	key := req.AccessKey

	// P2-11: the daemon writes root-owned config on behalf of any local caller, so it must not trust the
	// payload. The CLI already validates the alias, but a direct IPC caller could inject an arbitrary
	// ~/.ssh/config line through it.
	if alias != "" && !validSSHAlias(alias) {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "别名包含不安全字符，已拒绝写入"})
		return
	}

	bs, err := newBindSession(d.cmd.Context(), pickControlPlaneAddr(d.cmd.Context(), d.cfg, ""), d.cfg)
	if err != nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: err.Error()})
		return
	}
	defer bs.close()

	// Verify the Key first (only if one was provided): on rejection we report the cause and bind nothing, so a
	// stale/wrong Key is retried by the CLI (or skipped) rather than claiming the device with an invalid Key.
	if key != "" {
		// P2-11: the daemon also verifies/persists this opaque IPC field; bound its shape first.
		if !validAccessKeyInput(key) {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: "临时密码格式无效"})
			return
		}
		if verr := bs.verifyKey(deviceID, key); verr != nil {
			_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: verr.Error()})
			return
		}
	}

	deviceName, berr := bs.bindDevice(deviceID, false)
	if berr != nil {
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: berr.Error()})
		return
	}

	// Persist alias + key into the ROOT machine config. Use config.Update (atomic load-modify-save) so the daemon's
	// long-lived snapshot never clobbers a token another process just wrote (same race guard as persistDeviceID).
	if uerr := config.Update(func(c *config.Config) error {
		if alias != "" {
			c.SetDeviceAlias(alias, deviceID)
		}
		if key != "" {
			c.SetDeviceKey(deviceID, key)
		}
		return nil
	}); uerr != nil {
		// Persisting locally failing is not fatal to the account bind (the CP still holds the binding), but we must
		// surface it so the CLI does not silently claim the alias/key were saved when they were not.
		_ = json.NewEncoder(c).Encode(ipcReply{T: "err", Msg: fmt.Sprintf("设备已绑定，但本地保存别名/密钥失败：%v", uerr)})
		return
	}

	// Account-level trust: persist key + alias to the CP so other machines of the account connect key-free / by name
	// (best-effort, mirrors standalone finalizeBind).
	bs.provisionKey(deviceID, key)
	bs.provisionAlias(deviceID, alias)

	_ = json.NewEncoder(c).Encode(ipcReply{T: "ok", Msg: deviceName, Alias: alias})
}

// selfBindError is the message shown when a user tries to bind their own device (used by handleBindInfo).
func selfBindError() string {
	return "您正在尝试将本机设备绑定到自己的账号。这不需要：当前设备已自动绑定到您的账号（运行 `vialync devices` 确认）。"
}
