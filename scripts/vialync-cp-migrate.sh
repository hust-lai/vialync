#!/usr/bin/env bash
# vialync-cp-migrate.sh - vialync Control Plane 迁移/身份核查辅助脚本
#
# 用途：海外 → 国内(或任意换机)迁移后，快速定位数据库、列出"持有静态身份锚点"的设备，
#       并给出受控重置(批量清锚点)的使用方法。避免在成百上千设备时靠手写 sqlite3 一台台排查。
#
# 背景：迁移后若设备的"静态身份锚点"(approach A: public_key / approach B: signing_pubkey)与设备当前
#       公钥不一致，CP 会以 `persisted public key mismatch` / `signing key mismatch` 拒绝注册(防劫持)。
#       这通常是设备端身份重装/reset 后的合法漂移。本脚本帮你把"哪些设备带锚点"一次性列出来，
#       再由管理员确认后用 `vialync-cp reset-identity`(可控、可批量、只清指定设备)收敛。
#
# 用法(在 CP 服务器上执行)：
#   sudo bash scripts/vialync-cp-migrate.sh --db /var/lib/vialync/vialync.db list      # 列出带锚点的设备(只读)
#   sudo bash scripts/vialync-cp-migrate.sh --db /var/lib/vialync/vialync.db verify    # 定位库 + 复核大小/表数
#
# 注意：
#   - 只读 "list" 不修改数据库；"verify" 也仅读取。
#   - 真正的批量重置请使用 `vialync-cp reset-identity`(见下)，不要在未确认设备身份前乱清锚点。

set -euo pipefail

DB=""
MODE=""
VTX=""
which vialync-cp >/dev/null 2>&1 && VTX="$(command -v vialync-cp)"

usage() {
  cat <<'EOF'
用法:
  sudo bash scripts/vialync-cp-migrate.sh --db <path> verify
  sudo bash scripts/vialync-cp-migrate.sh --db <path> list

子命令:
  verify  定位/翻开数据库(表数、锚点设备数)，只读，不改数据。
  list    列出所有持有静态身份锚点的设备(device_id / name / public_key锚点 / signing锚点)，只读。

参数:
  --db <path>  CP 的 SQLite 数据库路径(必填;通常与 systemd ExecStart 的 --db 一致)
EOF
}

[[ $# -ge 1 ]] || { usage; exit 1; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --db) DB="$2"; shift 2;;
    verify) MODE="verify"; shift;;
    list)   MODE="list"; shift;;
    -h|--help) usage; exit 0;;
    *) echo "未知参数: $1"; usage; exit 1;;
  esac
done

if [[ -z "$DB" || -z "$MODE" ]]; then
  usage; exit 1
fi
[[ -f "$DB" ]] || { echo "数据库不存在: $DB"; exit 1; }
command -v sqlite3 >/dev/null 2>&1 || { echo "缺少 sqlite3 命令"; exit 1; }

verify() {
  echo "== 数据库定位 =="
  echo "  路径: $DB"
  ls -lh "$DB" "${DB}-wal" "${DB}-shm" 2>/dev/null || true
  echo
  echo "== 设备表统计 =="
  sqlite3 "$DB" "SELECT 'devices_total', count(*) FROM devices; SELECT 'anchor_public_key', count(*) FROM devices WHERE length(public_key)>0; SELECT 'anchor_signing', count(*) FROM devices WHERE signing_claimed=1;"
  echo
  echo "== 提示 =="
  echo "  确认是本人/合法漂移后，用下面命令批量只清指定设备(先看 vialync-cp reset-identity --help):"
  echo "    sudo vialync-cp reset-identity $DB <deviceID> [<deviceID>...]   # 或 --file ids.txt"
}

list() {
  echo "device_id | device_name | public_key_anchor | signing_anchor"
  sqlite3 -separator ' | ' "$DB" \
    "SELECT device_id, device_name,
            CASE WHEN length(public_key)>0 THEN 'yes' ELSE '' END,
            CASE WHEN signing_claimed=1 THEN 'yes' ELSE '' END
     FROM devices
     WHERE length(public_key)>0 OR signing_claimed=1
     ORDER BY device_id;"
}

case "$MODE" in
  verify) verify;;
  list)   list;;
esac