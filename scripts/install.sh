#!/usr/bin/env bash
# install.sh - vialync Agent one-click installer (stage C + I2)
#
# Downloads the binary -> verifies the signed release manifest (Ed25519, pinned key) -> creates a systemd service -> starts
# on boot -> first-run bootstrap. Targets Linux + systemd (e.g. Ubuntu).
#
# Default download source: https://download.vialync.cn (the project's own mirror; fast from mainland China).
# Other channels: --mirror github (official GitHub Releases), --mirror gitee (Gitee), or --base-url <url>.
# For self-hosted/offline deployments, override with VIALYNC_BASE_URL.
#
# This is the single installer (previously two files, install.sh + install.en.sh, were merged):
#   - runs in English by default
#   - auto-switches to Chinese when the Gitee mirror is used (--mirror gitee / VIALYNC_MIRROR=gitee)
#
# Usage (must use bash, not sh):
#   curl -fsSL --compressed https://download.vialync.cn/install.sh | sudo bash                  # default mirror
#   curl -fsSL --compressed https://download.vialync.cn/install.sh | sudo bash -s -- --cp your-server.com:4242
#   curl -fsSL --compressed https://gitee.com/hust-lai/vialync/raw/main/scripts/install.sh | sudo bash -s -- --mirror gitee   # Gitee mirror (Chinese output)
#   curl -fsSL --compressed https://raw.githubusercontent.com/hust-lai/vialync/main/scripts/install.sh | sudo bash -s -- --mirror github   # official GitHub channel
#   bash install.sh --cp your-server.com:4242            # run a local copy
#   bash install.sh --local ./vialync-linux-amd64 --cp 127.0.0.1:4242   # local binary (testing)
#
# Common flags:
#   --cp <addr>        Control Plane address (optional; default official relay vialync.cn:4242).
#                      Written into /var/lib/vialync/config/config.yaml only — the systemd unit no longer pins it,
#                      so the CP can later be migrated without reinstalling/editing the service file.
#   --name <name>      Device name (default: hostname)
#   --tunnel <addr>    Data-channel listen address (default :8443)
#   --sshd <addr>      Local sshd address (default localhost:22)
#   --key-rotation <d> Access Key rotation period (default 24h)
#   --no-readable-config  Keep /var/lib/vialync/config.yaml root-only (0600): read commands then need sudo
#                         (default: config yaml is world-readable so devices/info/ssh need no password)
#   --local <path>     Use a local binary, skip the download
#   --base-url <addr>  Override the binary download source (e.g. https://your-server.com,
#                      no trailing slash; default: the built-in mirror https://download.vialync.cn)
#   --mirror <name>    Pick a download channel by name: github (official GitHub Releases) or gitee (Gitee,
#                      Chinese output). Default empty = the built-in mirror. --base-url wins over --mirror.
#   --control-plane-candidates <host:port>,<...>
#                      Extra Control Plane front-ends (e.g. a domestic gateway) seeded into a fresh config,
#                      so a device that can't reach the overseas CP directly can bootstrap via a closer one.
#                      Default empty. Also settable via VIALYNC_CONTROL_PLANE_CANDIDATES.
#   --local <path>     Use a local binary and skip download + signature verification (testing/offline only).
#                      Network installs verify the signed release manifest (Ed25519 against the public key
#                      pinned into this script). If the local OpenSSL cannot verify Ed25519 (< 3.0,
#                      e.g. Ubuntu 20.04 / Debian 11), the installer fails closed before installation;
#                      upgrade OpenSSL or use --local with a binary whose authenticity you independently trust.
#   -y                 Skip interactive confirmation
#
# Environment variables:
#   VIALYNC_GITHUB_REPO GitHub repository (owner/repo), default hust-lai/vialync
#   VIALYNC_GITEE_REPO   Gitee repository (owner/repo), default hust-lai/vialync (same name as GitHub)
#   VIALYNC_BASE_URL    Binary download base URL (default: the built-in mirror https://download.vialync.cn;
#                       combine with --mirror github for the official GitHub channel)
#                       Must be like https://your-server (no trailing slash) when set
#   VIALYNC_MIRROR      Download channel by name: github or gitee (default empty = built-in mirror; same as --mirror)
#   VIALYNC_CONTROL_PLANE_CANDIDATES  comma-separated alternate Control-Plane front-ends (same as the flag)
#   VIALYNC_VERSION     Version (default latest; GitHub latest Release or a version string)
#   VIALYNC_INSTALL_DIR Install directory (default /usr/local/bin)
#   VIALYNC_CP         Control Plane address (default official relay vialync.cn:4242; same as --cp)
#   (the release public key is pinned into this script at publish time; not configurable at runtime)
#
# Requires root (sudo). Registers the agent as a system service and starts it,
# then shows the Device ID and Access Key.

# This script uses bash syntax. `curl | sh` on Ubuntu spawns dash, which does not
# support [[ ]], set -o pipefail, or arrays, so argument parsing would silently break.
# Print a hint and exit when the current shell is not bash.
if [ -z "${BASH_VERSION:-}" ]; then
  echo "Error: this script must be run with bash (current shell is sh/dash)." >&2
  echo "Usage:" >&2
  echo "  curl -fsSL --compressed https://download.vialync.cn/install.sh | sudo bash -s -- --cp your-server.com:4242" >&2
  echo "  sudo bash install.sh --local ./vialync-linux-amd64 --cp your-server.com:4242" >&2
  exit 1
fi

set -euo pipefail

# ===== Configurable variables =====
VERSION="${VIALYNC_VERSION:-latest}"
GITHUB_REPO="${VIALYNC_GITHUB_REPO:-hust-lai/vialync}"
GITEE_REPO="${VIALYNC_GITEE_REPO:-hust-lai/vialync}"
DEFAULT_BASE_URL="https://download.vialync.cn"  # built-in download channel (fast from mainland China)
BASE_URL="${VIALYNC_BASE_URL:-}"   # also overridable via --base-url (flag wins). Empty = DEFAULT_BASE_URL below.
MIRROR="${VIALYNC_MIRROR:-}"       # also overridable via --mirror; github | gitee (empty = DEFAULT_BASE_URL)
INSTALL_DIR="${VIALYNC_INSTALL_DIR:-/usr/local/bin}"
LOCAL_BIN=""
ASSUME_YES=0
# AGENT-P1-08: pinned release public key (base64 of the raw 32-byte Ed25519 public key). The release
# workflow replaces the @VIALYNC_RELEASE_PUBKEY@ placeholder at publish time with
# vars.VIALYNC_UPDATE_PUB_B64. May be comma-separated to pre-trust several keys during a rotation. While
# it stays the placeholder, network installs fail closed (a release is never installed without an
# independent signature). This key is NOT fetched from the download channel, so a compromised mirror
# cannot substitute the binary even if it also rewrites the checksums.
RELEASE_PUB_KEY='@VIALYNC_RELEASE_PUBKEY@'

CP_ADDR="${VIALYNC_CP:-vialync.cn:4242}"
# Alternate Control Plane front-ends (e.g. a domestic gateway before the overseas CP), comma-separated
# "host:port" list. Seeded into a fresh config so a device that cannot reach the overseas CP directly can
# still bootstrap via the closer front-end. Empty = rely on the binary's bundled default candidates.
CONTROL_PLANE_CANDIDATES="${VIALYNC_CONTROL_PLANE_CANDIDATES:-}"
NAME=""
TUNNEL_ADDR=":8443"
SSHD_ADDR="localhost:22"
KEY_ROTATION="24h"
# Optional "password-free reads": when set (default on), config.yaml is world-readable (0644) so any user can
# run read-only commands (devices/info/ssh) without sudo. Turn off to keep the config root-only (read commands
# then re-exec via sudo; the machine-identity keys stay root-only either way).
CONFIG_READABLE="${VIALYNC_CONFIG_READABLE:-1}"

# ===== Argument parsing =====
while [[ $# -gt 0 ]]; do
  case "$1" in
    --cp) CP_ADDR="$2"; shift 2;;
    --control-plane-candidates) CONTROL_PLANE_CANDIDATES="$2"; shift 2;;
    --name) NAME="$2"; shift 2;;
    --tunnel) TUNNEL_ADDR="$2"; shift 2;;
    --sshd) SSHD_ADDR="$2"; shift 2;;
    --key-rotation) KEY_ROTATION="$2"; shift 2;;
    --no-readable-config) CONFIG_READABLE=0; shift;;
    --local) LOCAL_BIN="$2"; shift 2;;
    --base-url) BASE_URL="$2"; shift 2;;
    --mirror) MIRROR="$2"; shift 2;;
    -y) ASSUME_YES=1; shift;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "Unknown argument: $1 (use --help for usage)" >&2; exit 1;;
  esac
done

# ===== Mirror validation =====
case "$MIRROR" in
  ""|github|gitee) ;;
  *) echo "Unsupported mirror: $MIRROR (supported: github, gitee)" >&2; exit 1;;
esac

# ===== Resolve the download channel =====
# Precedence: explicit --base-url / VIALYNC_BASE_URL > --mirror (github|gitee) > built-in DEFAULT_BASE_URL.
# Resolved only after parsing, so an explicit flag always wins. Note a blank BASE_URL with --mirror github
# stays blank on purpose — that is what selects the official GitHub Release channel below.
if [[ -z "$BASE_URL" && -z "$MIRROR" ]]; then
  BASE_URL="$DEFAULT_BASE_URL"
fi

# ===== Language =====
# GitHub official channel defaults to English; Gitee mirror (--mirror gitee / VIALYNC_MIRROR=gitee)
# auto-switches the installer to Chinese. This is the single merged installer (no more install.en.sh).
LANG_ZH=0
[[ "$MIRROR" == "gitee" ]] && LANG_ZH=1
# msg prints EN ("$1"), or ZH ("$2") when LANG_ZH and a Chinese text is provided.
msg() {
  if [[ "$LANG_ZH" == "1" && -n "${2:-}" ]]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi
}

# ===== Utility functions =====
info()  { echo -e "\033[1;34m[vialync]\033[0m $(msg "$@")"; }
ok()    { echo -e "\033[1;32m[vialync]\033[0m $(msg "$@")"; }
warn()  { echo -e "\033[1;33m[vialync]\033[0m $(msg "$@")"; }
die()   {
  if [[ "$LANG_ZH" == "1" ]]; then
    echo -e "\033[1;31m[vialync] 错误: $(msg "$@") \033[0m" >&2
  else
    echo -e "\033[1;31m[vialync] ERROR: $(msg "$@") \033[0m" >&2
  fi
  exit 1
}

# confirm waits for a y confirmation in interactive mode
confirm() {
  [[ "$ASSUME_YES" == "1" ]] && return 0
  local prompt="$1"
  local ans
  read -r -p "$prompt [Y/n] " ans
  [[ -z "$ans" || "$ans" =~ ^[Yy]$ ]]
}

# ===== Legacy user tray migration helpers =====
# These functions run only during the one-time cleanup of old XDG/user-level tray
# autostart. They never enable lingering, never recurse, and never delete anything
# outside the two exact legacy filenames. Every per-user operation is best-effort.

# Return success only when no component of $path is a symlink and the path has no
# ".." component. In particular this rejects a symlinked home, .config, autostart
# or systemd/user directory before root removes a file through it.
legacy_path_has_no_symlink() {
  local path="$1" part cur=""
  [[ "$path" == /* ]] || return 1
  local IFS='/'
  local -a parts=()
  read -r -a parts <<< "$path" || true
  for part in "${parts[@]}"; do
    case "$part" in
      ""|".") continue ;;
      "..") return 1 ;;
    esac
    cur="$cur/$part"
    [[ ! -L "$cur" ]] || return 1
  done
  return 0
}

remove_legacy_tray_file() {
  local user="$1" uid="$2" home="$3" rel="$4"
  local target="$home/$rel"
  local parent="${target%/*}"
  # Early warning/rejection for symlinked home and parent directories. The final legacy
  # filename may itself be a symlink; `rm` unlinks that link and does not follow it.
  if ! legacy_path_has_no_symlink "$parent"; then
    warn "Skipping unsafe/symlinked legacy tray path for $home: $rel" "跳过 $home 下不安全或含符号链接的旧托盘路径: $rel"
    return 0
  fi
  # Perform the unlink as the target account, closing the root-privilege TOCTOU if a parent
  # is swapped for a symlink after the scan: following it cannot grant root deletion rights.
  if [[ -n "$user" && "$uid" =~ ^[0-9]+$ ]] && command -v runuser >/dev/null 2>&1; then
    runuser -u "$user" -- rm -f -- "$target" 2>/dev/null || true
  elif [[ "$EUID" -ne 0 ]]; then
    # Only an unprivileged/test harness may remove directly. A root installer without
    # runuser must skip deletion rather than reopen the privileged symlink race.
    if [[ -f "$target" || -L "$target" ]]; then
      rm -f -- "$target" 2>/dev/null || true
    fi
  else
    warn "Skipping legacy tray removal for $user: runuser unavailable" "跳过 $user 的旧托盘清理: runuser 不可用"
  fi
  return 0
}

# Run systemctl inside this account's user manager without a shell command line.
# A 5s bus timeout keeps an unreachable/stale manager from stalling installation.
legacy_user_systemctl() {
  local user="$1" uid="$2"
  shift 2
  runuser -u "$user" -- env \
    "XDG_RUNTIME_DIR=/run/user/$uid" \
    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus" \
    "SYSTEMD_BUS_TIMEOUT=5s" \
    systemctl --user "$@" >/dev/null 2>&1
}

migrate_legacy_tray_account() {
  local user="$1" uid="$2" home="$3"
  [[ -n "$user" && -n "$home" && "$home" == /* ]] || return 0

  # Validate home/.config before file removal. An unsafe path only disables file
  # deletion for this account; it must not prevent a best-effort service stop.
  local files_safe=1
  if ! legacy_path_has_no_symlink "$home/.config"; then
    warn "Skipping legacy tray file removal for $user: home/.config contains a symlink" "跳过账号 $user 的旧托盘文件删除: home/.config 路径含符号链接"
    files_safe=0
  fi
  # Old tray autostart/unit files normally live below an existing .config. Skip
  # manager probes for nonexistent ordinary homes, but still probe an unsafe
  # symlinked home so a formerly enabled unit can be stopped when reachable.
  local config_exists=0
  [[ -d "$home" && -d "$home/.config" ]] && config_exists=1

  local manager_active=0
  if [[ ( "$config_exists" == "1" || "$files_safe" == "0" ) \
      && "$uid" =~ ^[0-9]+$ ]] && command -v runuser >/dev/null 2>&1 \
      && legacy_user_systemctl "$user" "$uid" show -p Version --value; then
    manager_active=1
    # Failure here (including a stopped/unreachable manager) must not abort the
    # installer or prevent cleanup for other accounts.
    legacy_user_systemctl "$user" "$uid" disable --now vialync-tray.service || true
  fi

  if [[ "$files_safe" == "1" && -d "$home" && -d "$home/.config" ]]; then
    remove_legacy_tray_file "$user" "$uid" "$home" ".config/autostart/vialync-tray.desktop"
    remove_legacy_tray_file "$user" "$uid" "$home" ".config/systemd/user/vialync-tray.service"
  fi

  # Reload only this account's reachable user manager, after attempting its unit
  # file removal. There is intentionally no global/root-only --user daemon-reload.
  if [[ "$manager_active" == "1" ]]; then
    legacy_user_systemctl "$user" "$uid" daemon-reload || true
  fi
  return 0
}

# Enumerate every passwd account so non-standard home directories are covered.
# If getent is unavailable/fails/empty, use the historical /root + /home/* scan.
# Optional arguments are test-only fallback home paths; normal installation calls
# this with no arguments and therefore uses /root and /home/*.
migrate_legacy_tray_autostart() {
  local passwd_entries="" account pass uid gid gecos home shell
  if passwd_entries="$(getent passwd 2>/dev/null)" && [[ -n "$passwd_entries" ]]; then
    while IFS=: read -r account pass uid gid gecos home shell; do
      [[ -n "$account" && -n "$home" ]] || continue
      migrate_legacy_tray_account "$account" "$uid" "$home" || true
    done <<< "$passwd_entries"
  else
    local fallback_home fallback_user fallback_uid
    local -a homes=("$@")
    if [[ $# -eq 0 ]]; then
      homes=(/root /home/*)
    fi
    for fallback_home in "${homes[@]}"; do
      [[ -d "$fallback_home" ]] || continue
      while [[ "$fallback_home" != "/" && "$fallback_home" == */ ]]; do
        fallback_home="${fallback_home%/}"
      done
      fallback_user="${fallback_home##*/}"
      [[ -n "$fallback_user" ]] || continue
      fallback_uid="$(stat -c '%u' -- "$fallback_home" 2>/dev/null || true)"
      migrate_legacy_tray_account "$fallback_user" "$fallback_uid" "$fallback_home" || true
    done
  fi
  return 0
}

# ===== AGENT-P1-08: signed v1 release-manifest verification =====
# The release public key is pinned into this script at publish time (RELEASE_PUB_KEY, the
# @VIALYNC_RELEASE_PUBKEY@ placeholder is replaced by the release workflow). It is NEVER fetched from the
# download channel, so a fully compromised mirror cannot substitute the binary by also rewriting the
# checksum. This mirrors agent/cmd/vialync/update.go:signedChecksumHashAt.
#
# verify_manifest_asset <file> <asset_name> <manifest_base_url> <want_release>
#   Fetches <manifest_base>/checksums.txt (+ checksums.txt.sig, then .sig.alt for key rotation), verifies
#   the Ed25519 signature against the pinned key(s), binds the manifest header (v1 format + release +
#   key_id), and re-checks <file>'s sha256 and declared size. Dies (fail-closed) on any failure, so the
#   binary is never installed or executed unless the manifest independently authenticates it.
#   <want_release> may be empty (channel "latest" redirect) to skip the release-tag comparison; in that
#   case the hash+size check is the guard that rejects a mismatched/old manifest.
#   When the local OpenSSL cannot verify Ed25519 (< 3.0, no `pkeyutl -rawin`), verification fails closed;
#   checksum-only installation would not authenticate the download channel.
verify_manifest_asset() {
  local file="$1" asset="$2" base="$3" want_release="$4"
  local vdir
  vdir="$(mktemp -d "${TMPDIR:-/tmp}/vialync-verify.XXXXXXXX")" \
    || die "cannot create verification temp directory" "无法创建校验临时目录"

  if [[ "$RELEASE_PUB_KEY" == "@VIALYNC_RELEASE_PUBKEY@" || -z "${RELEASE_PUB_KEY// }" ]]; then
    rm -rf "$vdir"
    die "This installer has no pinned release public key (@VIALYNC_RELEASE_PUBKEY@ was not replaced at publish time), so downloaded assets cannot be independently verified. Refusing to install. Use an official signed release or --local for an offline binary." "此安装脚本未内置发布公钥(@VIALYNC_RELEASE_PUBKEY@ 未在发布时替换),无法独立校验下载资产;拒绝安装。请使用官方签名发布,或用 --local 指定本地二进制。"
  fi

  # Split the pinned key set (comma-separated for key rotation) and precompute each key_id + PEM.
  local -a pub_keys=() pub_key_ids=() pems=()
  local k
  local IFS=','
  for k in $RELEASE_PUB_KEY; do
    k="$(printf '%s' "$k" | tr -d '[:space:]')"
    [[ -n "$k" ]] || continue
    pub_keys+=("$k")
    pub_key_ids+=("$(printf '%s' "$k" | base64 -d | sha256sum | cut -c1-16)")
  done
  unset IFS
  if [[ ${#pub_keys[@]} -eq 0 ]]; then
    rm -rf "$vdir"
    die "Pinned release public key set is empty" "内置发布公钥为空"
  fi

  info "Verifying signed release manifest ..." "校验签名发布清单 ..."
  local manifest="$vdir/checksums.txt"
  if ! curl -fsSL -o "$manifest" "$base/checksums.txt"; then
    rm -rf "$vdir"
    die "Failed to fetch signed release manifest: $base/checksums.txt" "无法获取签名发布清单: $base/checksums.txt"
  fi

  # Parse the v1 header: "# vialync-manifest v1 release=<tag> key_id=<16hex>".
  local hdr_line marker fmt rel kid
  hdr_line="$(awk 'NF{print; exit}' "$manifest")"
  marker="$(printf '%s' "$hdr_line" | awk '{print $2}')"
  fmt="$(printf '%s' "$hdr_line" | awk '{print $3}')"
  rel="$(printf '%s' "$hdr_line" | sed -n 's/.*release=\([^ ]*\).*/\1/p')"
  kid="$(printf '%s' "$hdr_line" | sed -n 's/.*key_id=\([^ ]*\).*/\1/p')"
  if [[ "$marker" != "vialync-manifest" || "$fmt" != "v1" ]]; then
    rm -rf "$vdir"
    die "checksums.txt is missing a valid vialync-manifest v1 header (release/key_id are not bound); refusing to install" "checksums.txt 缺少合法的 vialync-manifest v1 头(release/key_id 未绑定);拒绝安装"
  fi
  # Bind the manifest to the requested release (when the requested version is known).
  if [[ -n "$want_release" ]]; then
    local ntag nrel
    ntag="$(printf '%s' "$want_release" | sed 's/^[vV]//' | tr '[:upper:]' '[:lower:]')"
    nrel="$(printf '%s' "$rel" | sed 's/^[vV]//' | tr '[:upper:]' '[:lower:]')"
    if [[ "$nrel" != "$ntag" ]]; then
      rm -rf "$vdir"
      die "checksums manifest release=$rel does not match requested version $want_release; refusing" "checksums manifest release=$rel 与请求版本 $want_release 不匹配;拒绝"
    fi
  fi
  # Bind the signing key to the pinned trust set: the download source cannot rotate the key unilaterally.
  local trusted=0 id
  for id in "${pub_key_ids[@]}"; do
    [[ "$id" == "$kid" ]] && trusted=1 && break
  done
  if [[ "$trusted" != "1" ]]; then
    rm -rf "$vdir"
    die "checksums manifest is signed by key_id=$kid, which is not in this installer's pre-trusted set; refusing (the download source cannot change the signing key)" "checksums manifest 由 key_id=$kid 签名,不在本脚本预置信任集;拒绝(下载源不能单方面更换签名密钥)"
  fi

  # Build an SPKI PEM for each pinned key. The 12-byte Ed25519 SPKI prefix ends in a NUL byte, which bash
  # variables cannot hold, so write it straight to a file and append the decoded raw public key.
  local i=0 pem
  for k in "${pub_keys[@]}"; do
    pem="$vdir/pub$i.pem"
    printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > "$vdir/spki$i.bin"
    printf '%s' "$k" | base64 -d >> "$vdir/spki$i.bin"
    { echo '-----BEGIN PUBLIC KEY-----'; base64 "$vdir/spki$i.bin"; echo '-----END PUBLIC KEY-----'; } > "$pem"
    pems+=("$pem")
    i=$((i + 1))
  done

  # Verify the signature: try .sig (current key), then .sig.alt (previous key during rotation). Any pinned
  # key that verifies accepts. OpenSSL >= 3.0 is required for Ed25519 via `pkeyutl -rawin`; older builds
  # (OpenSSL 1.1.1 on Ubuntu 20.04 / Debian 11, LibreSSL) must stop rather than install with integrity-only
  # verification. Users can upgrade OpenSSL or explicitly use --local with independently trusted bytes.
  local verified=0 sfx
  if ! openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    rm -rf "$vdir"
    die "Your OpenSSL cannot verify Ed25519 release signatures (OpenSSL 3.0+ with pkeyutl -rawin is required). Refusing to continue with SHA256-only verification. Upgrade OpenSSL or use --local with a binary you independently trust." "本机 OpenSSL 无法校验 Ed25519 发布签名(需支持 pkeyutl -rawin 的 OpenSSL 3.0+);拒绝仅校验 SHA256 后继续安装。请升级 OpenSSL,或使用 --local 指定你独立确认可信的二进制。"
  fi
  for sfx in ".sig" ".sig.alt"; do
    if ! curl -fsSL -o "$vdir/sig.b64" "$base/checksums.txt$sfx"; then
      continue  # 404 on .sig.alt is normal for a non-rotation release
    fi
    if ! base64 -d < "$vdir/sig.b64" > "$vdir/sig.bin"; then
      continue
    fi
    for pem in "${pems[@]}"; do
      if openssl pkeyutl -verify -pubin -inkey "$pem" -rawin \
          -in "$manifest" -sigfile "$vdir/sig.bin" >/dev/null 2>&1; then
        verified=1
        break 2
      fi
    done
  done
  if [[ "$verified" != "1" ]]; then
    rm -rf "$vdir"
    die "checksums.txt signature verification failed (no usable trusted signature); the download channel may be compromised. Refusing to install" "checksums.txt 签名验证失败(无可用受信签名);下载通道可能已被篡改,拒绝安装"
  fi

  # Look up the target asset in the manifest (hash + declared size) and re-check the download.
  local entry exp_hash exp_size act_hash act_size
  entry="$(awk -v f="$asset" '$2==f{print; exit}' "$manifest")"
  if [[ -z "$entry" ]]; then
    rm -rf "$vdir"
    die "The verified checksums.txt does not list asset $asset; refusing to install" "已验签的 checksums.txt 未列出资产 $asset;拒绝安装"
  fi
  exp_hash="$(printf '%s' "$entry" | awk '{print $1}')"
  exp_size="$(printf '%s' "$entry" | awk '{print $3}')"
  if ! printf '%s' "$exp_hash" | grep -Eq '^[0-9a-f]{64}$'; then
    rm -rf "$vdir"
    die "checksums.txt has an invalid hash for $asset" "checksums.txt 中 $asset 的哈希格式非法"
  fi
  act_hash="$(sha256sum "$file" | awk '{print $1}')"
  act_size="$(wc -c < "$file")"
  if [[ "$act_hash" != "$exp_hash" ]]; then
    rm -rf "$vdir"
    die "SHA256 mismatch: expected $exp_hash, got $act_hash. The download channel may be compromised. Refusing to install" "SHA256 不匹配:期望 $exp_hash,实际 $act_hash;下载通道可能已被篡改,拒绝安装"
  fi
  if [[ -n "$exp_size" && "$exp_size" != "-1" && "$act_size" != "$exp_size" ]]; then
    rm -rf "$vdir"
    die "Size mismatch: manifest declares $exp_size bytes, got $act_size; refusing to install" "大小不匹配:清单声明 $exp_size 字节,实际 $act_size 字节;拒绝安装"
  fi

  rm -rf "$vdir"
  ok "Release manifest signature, SHA256 and size verified (key_id=$kid, release=$rel)" "发布清单签名、SHA256 和尺寸校验通过 (key_id=$kid, release=$rel)"
}

# ===== 0. Check root privileges and basic tools =====
if [[ "$(id -u)" != "0" ]]; then
  die "Please run as root (e.g. sudo bash install.sh --cp your-server.com:4242)" "请以 root 运行(如: sudo bash install.sh --cp your-server.com:4242)"
fi

for cmd in curl uname install systemctl sha256sum openssl base64; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    die "Missing command: $cmd" "缺少命令: $cmd"
  fi
done

# ===== 0.5 Determine the agent's run-as account =====
# System-level single-identity model (mirrors Windows %ProgramData%): the agent runs as ROOT so it can create
# and own /var/lib/vialync before anyone logs in (the device is reachable over SSH from boot, no login needed),
# and the whole machine is ONE vialync device/account shared by every user. Installing the service as the
# invoking (sudo) user would make it a per-user agent and split the identity again, so we always use root.
RUN_AS_USER=""
RUN_AS_HOME="/root"
USER_LINE=""
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
  ok "Agent will run as root; normal users manage it via sudo for writes (reads stay password-free)" "agent 将以 root 运行;普通用户读操作免密,写操作经 sudo"
else
  ok "Agent will run as root (HOME=/root)" "agent 将以 root 运行 (HOME=/root)"
fi

# ===== 1. Detect architecture =====
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) GOARCH="amd64";;
  aarch64|arm64) GOARCH="arm64";;
  armv7l|armhf) GOARCH="armv7";;
  *) die "Unsupported architecture: $arch (only amd64/arm64/armv7 are supported)" "暂不支持的架构: $arch (仅支持 amd64/arm64/armv7)";;
esac
ok "Detected architecture: $arch ($GOARCH)" "检测到架构: $arch ($GOARCH)"

# ===== 2. Install the binary =====
info "Install directory: $INSTALL_DIR" "安装目录: $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"

if [[ -n "$LOCAL_BIN" ]]; then
  [[ -f "$LOCAL_BIN" ]] || die "Local binary does not exist: $LOCAL_BIN" "本地二进制不存在: $LOCAL_BIN"
  info "Using local binary: $LOCAL_BIN" "使用本地二进制: $LOCAL_BIN"
  install -m 0755 "$LOCAL_BIN" "$INSTALL_DIR/vialync"
else
  filename="vialync-linux-${GOARCH}"
  # Build the download URL:
  #  - BASE_URL set (built-in mirror, self-hosted, or --base-url): $BASE_URL/$filename or $BASE_URL/v$VERSION/$filename
  #  - MIRROR=gitee (Gitee mirror):
  #    · latest → https://gitee.com/<repo>/releases/download/latest/<filename> (latest is a moving tag always pointing at the newest version)
  #    · tagged  → https://gitee.com/<repo>/releases/download/v<VERSION>/<filename>
  #  - MIRROR=github (official GitHub channel; BASE_URL intentionally blank):
  #    · latest → https://github.com/<repo>/releases/latest/download/<filename>
  #    · tagged → https://github.com/<repo>/releases/download/v<VERSION>/<filename>
  if [[ -n "$BASE_URL" ]]; then
    # Self-hosted source: read <base>/latest.json for version discovery when no version is pinned, so the
    # install works WITHOUT reaching GitHub (which is often unreachable from mainland China). Layout:
    # <base>/latest.json + <base>/v<ver>/{binaries, checksums}. Falls back to the bare path when absent.
    if [[ "$VERSION" == "latest" ]]; then
      _lj="$(curl -fsSL "$BASE_URL/latest.json" 2>/dev/null || true)"
      if [[ -n "$_lj" ]]; then
        _disc="$(printf '%s' "$_lj" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"v\{0,1\}\([^"]*\)".*/\1/p' | head -n1)"
        [[ -n "$_disc" ]] && VERSION="$_disc"
      fi
    fi
    if [[ "$VERSION" == "latest" ]]; then
      url="$BASE_URL/$filename"
    else
      url="$BASE_URL/v$VERSION/$filename"
    fi
    src_desc="mirror $BASE_URL (v$VERSION)"
  elif [[ "$MIRROR" == "gitee" ]]; then
    if [[ "$VERSION" == "latest" ]]; then
      gitee_tag="latest"
    else
      gitee_tag="v$VERSION"
    fi
    url="https://gitee.com/${GITEE_REPO}/releases/download/${gitee_tag}/${filename}"
    src_desc="Gitee mirror ${GITEE_REPO}@${gitee_tag}"
  else
    if [[ "$VERSION" == "latest" ]]; then
      url="https://github.com/${GITHUB_REPO}/releases/latest/download/${filename}"
    else
      url="https://github.com/${GITHUB_REPO}/releases/download/v${VERSION}/${filename}"
    fi
    src_desc="GitHub Release ${GITHUB_REPO}"
  fi

  info "Downloading ${filename} from ${src_desc} (version=${VERSION})" "从 ${src_desc} 下载 ${filename} (版本=${VERSION})"
  info "URL: $url"
  # Create the temp file before building the curl args (with set -u, referencing an
  # unassigned variable errors out, so $tmp must be defined first).
  tmp="$(mktemp /tmp/vialync.XXXXXX)"
  # Show a curl download progress bar on a terminal; stay silent otherwise (e.g. a curl|bash
  # pipe) to avoid polluting the piped output. Note -s (silent) suppresses the progress display,
  # so -s is added only when not on a TTY.
  # --compressed: the download host may serve the artifact gzip-encoded (nginx gzip/gzip_static, or a
  # CDN/OSS object with Content-Encoding: gzip). curl does not decompress on its own, so ask explicitly;
  # the file written to $tmp is then the decompressed binary, which is what the .sha256/checksums compare.
  if [[ -t 2 ]]; then
    download_args=(curl -fL --progress-bar --compressed -o "$tmp")
  else
    download_args=(curl -fsSL --compressed -o "$tmp")
  fi
  "${download_args[@]}" "$url" || { rm -f "$tmp"; die "Download failed: $url (for self-hosting set VIALYNC_BASE_URL, e.g. --base-url https://your-server.com:4242)" "下载失败: $url (若自托管请设 VIALYNC_BASE_URL, 如: --base-url https://your-server.com:4242)"; }

  # AGENT-P1-08: verify the downloaded binary against the signed v1 release manifest BEFORE installing or
  # executing it. The manifest lives next to the binary on the channel, but its signature is checked against
  # the public key pinned into this script — never against anything fetched from the channel — so a
  # compromised mirror cannot substitute the binary by also rewriting the checksum. Verification binds the
  # manifest to the requested release and to a trusted key_id, covers the Ed25519 signature, and re-checks
  # the downloaded file's sha256 and declared size; any failure aborts before `install` or `vialync version`.
  verify_manifest_asset "$tmp" "$filename" "${url%/*}" "$([[ "$VERSION" != "latest" ]] && printf '%s' "$VERSION")"

  install -m 0755 "$tmp" "$INSTALL_DIR/vialync"
  rm -f "$tmp"
fi

ok "Installed: $INSTALL_DIR/vialync" "已安装: $INSTALL_DIR/vialync"
"$INSTALL_DIR/vialync" version

# ===== 3. Control Plane address =====
# Defaults to the official relay vialync.cn:4242; overridable via --cp <addr> or the VIALYNC_CP env var.
ok "Control Plane: $CP_ADDR"

if [[ -z "$NAME" ]]; then
  NAME="$(hostname)"
fi

# ===== 4. Check sshd =====
# The unit name differs across distros (Ubuntu: ssh.service, others: sshd.service, and newer
# releases may enable ssh.socket), so probe the common candidates and treat any active one as present.
SSH_ACTIVE=0
for _svc in ssh sshd ssh.socket sshd.socket; do
  if systemctl is-active --quiet "$_svc" 2>/dev/null; then
    SSH_ACTIVE=1
    break
  fi
done
if [[ "$SSH_ACTIVE" != "1" ]]; then
  warn "No running sshd detected. Please make sure openssh-server is installed:" "未检测到运行中的 sshd。请确保已安装 openssh-server:"
  warn "  sudo apt install openssh-server   # Debian/Ubuntu"
  warn "  sudo yum install openssh-server   # CentOS/RHEL"
  if ! confirm "Continue anyway (start sshd later)?" "继续安装(稍后手动启动 sshd)?"; then
    msg "Cancelled. Install sshd first, then re-run this script." "已取消。请先安装 sshd 再重新运行本脚本。" >&2
    exit 1
  fi
fi

# ===== 5. Create the system data root and user config file (/var/lib/vialync/config.yaml) =====
# The whole machine shares ONE config under a root-owned system root, so the root agent service and every
# interactive user read/write the same data. Directories are 0755 (any user can traverse/read); config.yaml is
# 0644 world-readable by default (config_readable=on) so normal users run read-only commands (devices/info/ssh)
# without sudo, or 0600 root-only when disabled (then read commands re-exec via sudo). Writes always re-exec sudo.
SYS_ROOT="/var/lib/vialync"
mkdir -p "$SYS_ROOT/config" "$SYS_ROOT/log"
chmod 0755 "$SYS_ROOT" "$SYS_ROOT/config" "$SYS_ROOT/log"
if [[ ! -f "$SYS_ROOT/config/config.yaml" ]]; then
  cat > "$SYS_ROOT/config/config.yaml" <<EOF
control_plane: $CP_ADDR
devices: {}
config_readable: $([[ "$CONFIG_READABLE" == "1" ]] && echo true || echo false)
EOF
  if [[ "$CONFIG_READABLE" == "1" ]]; then
    chmod 0644 "$SYS_ROOT/config/config.yaml"
  else
    chmod 0600 "$SYS_ROOT/config/config.yaml"
  fi
  if [[ "$CONFIG_READABLE" == "1" ]]; then
    ok "Created config file: $SYS_ROOT/config/config.yaml (reads password-free)" "已创建配置文件: $SYS_ROOT/config/config.yaml (读操作免密)"
  else
    ok "Created config file: $SYS_ROOT/config/config.yaml (root-only)" "已创建配置文件: $SYS_ROOT/config/config.yaml (仅 root 可读)"
  fi
else
  # Honor the existing file's config_readable to decide file perms; a fresh install defaults it on.
  if [[ "$CONFIG_READABLE" == "1" ]] && ! grep -q "^[[:space:]]*config_readable[[:space:]]*:[[:space:]]*false" "$SYS_ROOT/config/config.yaml"; then
    chmod 0644 "$SYS_ROOT/config/config.yaml"
  else
    chmod 0600 "$SYS_ROOT/config/config.yaml"
  fi
  warn "Config file already exists; kept and perms set to match config_readable (edit it manually to change)" "配置文件已存在,按 config_readable 设好权限(如需修改请手动编辑)"
fi

# ===== 5b. Record the download source for future `vialync update` =====
# Without this a Gitee/self-hosted install would later `vialync update` from slow GitHub. Store the
# mirror/base-url into /var/lib/vialync/config/config.yaml so update reuses the same (fast) source that installed it.
CFG_FILE="$SYS_ROOT/config/config.yaml"
config_add_key() { # key value: append "key: value" only if the key is not already present
  local k="$1" v="$2"
  if [[ -f "$CFG_FILE" ]] && grep -q "^[[:space:]]*$k[[:space:]]*:" "$CFG_FILE"; then
    return 0
  fi
  printf '%s: %s\n' "$k" "$v" >> "$CFG_FILE"
}
if [[ -n "$BASE_URL" ]]; then
  config_add_key "update_base_url" "$BASE_URL"
elif [[ "$MIRROR" == "gitee" ]]; then
  config_add_key "update_base_url" "https://gitee.com/$GITEE_REPO"
  config_add_key "update_mirror" "gitee"
fi

# ===== 5c. Seed alternate control-plane front-ends into a fresh config =====
# Lets a device that cannot reach the overseas CP directly (e.g. behind a restrictive network) bootstrap via
# a closer front-end like a domestic gateway. The binary also seeds its bundled defaults on first `vialync up`;
# this just lets install.sh set a region-specific list explicitly.
if [[ -n "$CONTROL_PLANE_CANDIDATES" && -f "$CFG_FILE" ]] \
  && ! grep -q "^[[:space:]]*control_plane_candidates[[:space:]]*:" "$CFG_FILE"; then
  printf 'control_plane_candidates:\n' >> "$CFG_FILE"
  old_ifs="$IFS"; IFS=','
  for cand in $CONTROL_PLANE_CANDIDATES; do
    cand="$(echo "$cand" | xargs)" # trim spaces
    [[ -n "$cand" ]] && printf '    - "%s"\n' "$cand" >> "$CFG_FILE"
  done
  IFS="$old_ifs"
  ok "Seeded control-plane candidates into config" "已将控制面前端候选写入配置"
fi

# ===== 6. Create the systemd service =====
EXTRA_ARGS=""
if [[ "$KEY_ROTATION" != "24h" ]]; then
  EXTRA_ARGS=" --key-rotation=$KEY_ROTATION"
fi

template="$(dirname "$0")/vialyncd.service"
# P1-07: never stage the unit in a predictable shared path (the old /tmp/vialyncd.service let a local user
# pre-create a symlink to /etc/sudoers or similar and have root overwrite it). curl-pipe installs get a
# root-only random 0700 directory instead, and the trap removes exactly that directory.
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vialync-install.XXXXXXXX")" \
  || die "cannot create a private staging directory" "无法创建私有暂存目录"
chmod 0700 "$STAGE_DIR"
# Also clean up the legacy fixed /tmp templates left by older versions (rm -f removes the link itself).
trap 'rm -rf "$STAGE_DIR"; rm -f /tmp/vialyncd.service /tmp/vialync-tray.service' EXIT

# Fall back to an embedded template for the curl-pipe case, where the script lives in /tmp.
if [[ ! -f "$template" ]]; then
  template="$STAGE_DIR/vialyncd.service"
  cat > "$template" <<'EOF'
[Unit]
Description=vialync Agent (remote SSH target)
After=network.target sshd.service dbus.service systemd-logind.service
# Weak dependency: logind/D-Bus failure must not block the core Agent/SSH/CP path.
Wants=systemd-logind.service
Wants=dbus.service

[Service]
Type=simple
@USER_LINE@
# Compatibility HOME for the root system service only; tray/user workers use the
# target account HOME/runtime. Never enable linger for the graphical tray.
Environment=HOME=@HOME@
ExecStart=/usr/local/bin/vialync up --tunnel=:8443 --sshd=localhost:22@EXTRA_ARGS@
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
# Allow 20s for managed-tray cleanup; mixed sends SIGTERM to the main process,
# then systemd cleans the whole cgroup on timeout instead of stranding children.
TimeoutStopSec=20s
KillMode=mixed

[Install]
WantedBy=multi-user.target
EOF
  chmod 0600 "$template"
fi

# Validate the destination before writing: the unit directory must be a real root-owned directory and the
# target must be absent or a regular file (never a symlink / FIFO / device). This blocks the pre-created
# symlink attack even when the installer itself runs as root.
UNIT_DIR="/etc/systemd/system"
UNIT_PATH="$UNIT_DIR/vialyncd.service"
if [[ -L "$UNIT_DIR" ]]; then
  die "refusing to install through a symlinked unit directory: $UNIT_DIR" "拒绝通过符号链接目录安装: $UNIT_DIR"
fi
if [[ ! -d "$UNIT_DIR" ]]; then
  die "missing systemd unit directory: $UNIT_DIR" "缺少 systemd 单元目录: $UNIT_DIR"
fi
UNIT_DIR_UID="$(stat -c '%u' "$UNIT_DIR" 2>/dev/null || echo x)"
if [[ "$UNIT_DIR_UID" != "0" ]]; then
  die "systemd unit directory is not owned by root: $UNIT_DIR" "systemd 单元目录不属于 root: $UNIT_DIR"
fi
if [[ -L "$UNIT_PATH" || ( -e "$UNIT_PATH" && ! -f "$UNIT_PATH" ) ]]; then
  die "refusing to replace a symlink or non-regular unit: $UNIT_PATH" "拒绝覆盖符号链接或非普通文件: $UNIT_PATH"
fi

# Render into a random temp file in the SAME directory, then rename it into place atomically, so the unit is
# never observed half-written and a concurrent symlink swap cannot redirect the write.
UNIT_TMP="$(mktemp "$UNIT_DIR/.vialyncd.service.XXXXXXXX")" \
  || die "cannot create a temporary unit file in $UNIT_DIR" "无法在 $UNIT_DIR 创建临时单元文件"
chmod 0644 "$UNIT_TMP"
if ! sed -e "s|@EXTRA_ARGS@|$EXTRA_ARGS|g" \
    -e "s|@USER_LINE@|$USER_LINE|g" \
    -e "s|@HOME@|$RUN_AS_HOME|g" \
    "$template" > "$UNIT_TMP"; then
  rm -f "$UNIT_TMP"
  die "failed to render the systemd unit" "渲染 systemd 单元失败"
fi
if [[ "$EUID" -eq 0 ]]; then
  chown 0:0 "$UNIT_TMP"
fi
mv -f "$UNIT_TMP" "$UNIT_PATH"
ok "Created systemd service: $UNIT_PATH" "已创建 systemd 服务: $UNIT_PATH"

systemctl daemon-reload
systemctl enable vialyncd >/dev/null 2>&1
systemctl restart vialyncd

ok "vialyncd started and enabled on boot" "vialyncd 已启动并设为开机自启"

# ===== 6.5 The tray is fully managed by the agent (no XDG autostart / user-level tray unit) =====
# The core agent runs as a system service (headless), so the device is still SSH-able before login.
# `vialync tray` is no longer auto-started at login by the desktop; instead, the agent detects a
# graphical login user at startup and spawns the tray as a background child using that user's
# DISPLAY, terminating it when the agent exits. Thus `systemctl stop/start vialyncd` starts/stops
# the tray as a whole, and binary updates hit no ETXTBSY.
# This section only does a one-time "migration cleanup": enumerate passwd accounts
# (including non-standard homes and root), stop/disable the old user unit where its
# manager is reachable, then remove only the two exact legacy files. Per-user manager
# failures are non-fatal; unsafe symlinked paths are skipped without following them.
migrate_legacy_tray_autostart
ok "Tray is now managed by the agent (systemctl stop/start vialyncd controls it)" "托盘已交由 agent 托管(systemctl stop/start vialyncd 即可整体启停托盘)"

# ===== 7. Bootstrap output: Device ID / Access Key / management commands =====
info "Waiting for the agent to register with the Control Plane ..." "等待 agent 注册到 Control Plane ..."
# Registration success is signaled by "agent connected" / "device_id saved" in the logs (not
# "device registered", which the agent never prints -- older versions waited in vain on it; see main.go runAgentStart).
for i in $(seq 1 30); do
  if journalctl -u vialyncd --no-pager -n 100 2>/dev/null | grep -Eq "agent connected|device_id saved"; then
    break
  fi
  sleep 1
done

# View status. The config is world-readable on the system-level layout, so `vialync status` works for any user
# with no sudo (reads are password-free); write commands are the ones that re-exec via sudo.
STATUS_CMD="vialync status"
STATUS_RUN=(/usr/local/bin/vialync status)

echo ""
echo "================================================================"
if [[ "$LANG_ZH" == "1" ]]; then
  echo "  vialync Agent 安装完成"
  echo "================================================================"
  echo "  查看识别码与 Access Key(连接时需要):"
  echo "      $STATUS_CMD"
  echo ""
  echo "  常用管理:"
  echo "      systemctl status vialyncd    # 查看状态"
  echo "      journalctl -u vialyncd -f    # 查看日志"
  echo "      systemctl restart vialyncd   # 重启"
  echo "      vialync update                    # 一键升级到 GitHub Release latest"
  echo ""
  echo "  卸载:"
  echo "      sudo vialync uninstall            # 卸载(默认本地全删;联网时同时在服务端删除设备并注销登录)"
  echo "      sudo vialync uninstall --keep    # 保留登录配置,下次重装免登录"
  echo ""
  echo "  读操作(devices/info/ssh)免密码;写操作(login/bind/rename/down)会提示 sudo 密码。"
  echo ""
  echo "  托盘(随用户登录自动显示,无需手动启动):"
  echo "      vialync tray                      # 手动启动托盘(调试用)"
  echo ""
  echo "  提示:开机未登录时设备仍在线、可被 SSH(核心 agent 是系统服务);"
  echo "  登录后托盘自动出现。服务器无人登录时托盘不显示,不影响连接。"
  echo ""
  echo "  Access Key 默认每 24 小时自动轮换,旧 Key 立即失效。"
else
  echo "  vialync Agent installation complete"
  echo "================================================================"
  echo "  View the Device ID and Access Key (needed to connect):"
  echo "      $STATUS_CMD"
  echo ""
  echo "  Management:"
  echo "      systemctl status vialyncd    # view status"
  echo "      journalctl -u vialyncd -f    # view logs"
  echo "      systemctl restart vialyncd   # restart"
  echo "      vialync update                   # update to the latest GitHub Release"
  echo ""
  echo "  Uninstall:"
  echo "      sudo vialync uninstall            # uninstall (default: wipes local data; online also removes the device + revokes login on the provider)"
  echo "      sudo vialync uninstall --keep    # keep the login so a reinstall stays logged in"
  echo ""
  echo "  Read commands (devices/info/ssh) need no password; write commands (login/bind/rename/down) prompt for sudo."
  echo ""
  echo "  Tray (appears at login; no manual start needed):"
  echo "      vialync tray                      # start the tray manually (for debugging)"
  echo ""
  echo "  Note: the device stays online and reachable over SSH even when no one is logged"
  echo "  in (the core agent is a system service); the tray shows up once you log in."
  echo ""
  echo "  The Access Key auto-rotates every 24h; the old key is revoked immediately."
fi
echo "================================================================"

# Show the Device ID; when registration has not succeeded yet, print troubleshooting hints (never silently empty).
# The Access Key / rotation lines are dropped from the auto-display: a just-restarted agent may still be
# (re)rotating its key, so showing the on-disk value right now can mislead ("what I saw at install doesn't
# work"). The stable Device ID is safe to show — run `vialync status` yourself for the current, CP-adopted Key.
if command -v systemctl >/dev/null 2>&1; then
  STATUS_OUT=$("${STATUS_RUN[@]}" 2>/dev/null || true)
  echo "$STATUS_OUT" | grep -vE '[[:space:]]*(Access Key|Key rotation)[[:space:]]*:'
  if ! echo "$STATUS_OUT" | grep -qE "Device ID[[:space:]]*:[[:space:]]*[^[:space:]]"; then
    warn "Device ID not obtained yet; the agent may not have registered. Check in order:" "尚未获取到识别码,agent 可能还没注册成功。请按顺序排查:"
    warn "  1. Whether the Control Plane (relay) is running and the address is correct: journalctl -u vialyncd -n 30" "  1. Control Plane(relay)是否在运行、地址是否正确: journalctl -u vialyncd -n 30"
    warn "  2. Whether UDP 4242 is open (cloud security group/firewall)" "  2. UDP 4242 是否放行(云安全组/防火墙)"
    warn "Run '$STATUS_CMD' later to see the Device ID (it usually registers within 30s after connecting to the CP)." "稍后执行 '$STATUS_CMD' 查看识别码(连上 CP 后通常 30 秒内注册成功)。"
  fi
fi

# The Access Key is a device credential, so it is ALWAYS root-only (0600) — never world-readable, regardless of
# config_readable (which only widens config.yaml). A 0644 key let any local user read the key and admit
# themselves to the device (P1-03). Best-effort here: the key may not exist yet on older agents until the first
# rotation, in which case the agent's own SaveAccessKey applies the same 0600 as well.
chmod 0600 "$SYS_ROOT/access_key" 2>/dev/null || true

ok "Installation complete" "安装完成"
