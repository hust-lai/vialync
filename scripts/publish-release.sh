#!/usr/bin/env bash
# publish-release.sh —— 把一次 release 的产物发布到自建下载源（供国内 `vialync update` / install.sh 使用）。
#
# 目录约定（与 `vialync update` 读取 <base>/latest.json 的逻辑一致）：
#   <target>/latest.json
#   <target>/v<版本>/…   该版本的全部产物（二进制、.sha256、checksums.txt(.sig)、install.sh）
#
# 用法：
#   scripts/publish-release.sh v0.3.0 --to user@host:/var/www/download      # 上传到服务器
#   scripts/publish-release.sh v0.3.0 --to /srv/www/download               # 本地目录（不经过 ssh）
#   scripts/publish-release.sh v0.3.0 --to … --dist dist --dry-run
#   scripts/publish-release.sh v0.3.0 --to … --url https://download.vialync.cn   # 发布后校验可达性
#
# 说明：
#   - 依据 checksums.txt 生成 latest.json（version + 文件名→sha256 + checksums 相对路径）；
#     未生成 checksums.txt.sig 时不写 checksums_sig，避免已嵌入公钥的客户端 fail-closed。
#   - 用 rsync 增量上传且不带 --delete，历史版本目录不受影响。
set -euo pipefail

DIST="dist"
TO="${VIALYNC_PUBLISH_TARGET:-}"
URL=""
DRY=0
VERSION=""

usage() {
  cat >&2 <<'EOF'
用法: scripts/publish-release.sh <版本> --to <目标> [--dist <目录>] [--url <基础URL>] [--dry-run]

  <版本>            发布版本标签，如 v0.3.0
  --to <目标>       上传目标：本地目录（/srv/www/download）或远端（user@host:/var/www/download）
                    也可用环境变量 VIALYNC_PUBLISH_TARGET
  --dist <目录>     产物目录，默认 dist（自动识别 dist/ 与 dist/v<版本>/ 两种布局）
  --url <基础URL>   发布后 curl 校验 <基础URL>/latest.json（可选）
  --dry-run         只显示将要上传的内容，不实际传输
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --to) TO="${2:-}"; shift 2;;
    --dist) DIST="${2:-}"; shift 2;;
    --url) URL="${2:-}"; shift 2;;
    --dry-run) DRY=1; shift;;
    -h|--help) usage; exit 0;;
    -*) echo "未知参数：$1" >&2; usage; exit 1;;
    *) VERSION="$1"; shift;;
  esac
done

[[ -n "$VERSION" ]] || { echo "缺少版本号，例如：scripts/publish-release.sh v0.3.0 --to …" >&2; exit 1; }
[[ -n "$TO" ]] || { echo "缺少 --to 目标（或用环境变量 VIALYNC_PUBLISH_TARGET）" >&2; usage; exit 1; }

ver="${VERSION#v}"
vdir="v$ver"
# 兼容两种布局：dist/v0.3.0/ 或 dist/ 扁平存放
src="$DIST/$vdir"
[[ -d "$src" ]] || src="$DIST"

[[ -d "$src" ]] || { echo "产物目录不存在：$DIST" >&2; exit 1; }
[[ -f "$src/checksums.txt" ]] || { echo "未找到 $src/checksums.txt；请在 CI 生成后再发布" >&2; exit 1; }
if ! ls "$src"/vialync-* >/dev/null 2>&1; then
  echo "$src 下没有 vialync-* 产物" >&2
  exit 1
fi

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$vdir"
# 复制该版本的全部产物（排除可能已存在的 latest.json，它会重新生成）
find "$src" -maxdepth 1 -type f ! -name latest.json -exec cp {} "$stage/$vdir/" \;

# 生成 latest.json：assets 为“文件名 -> sha256”，路径相对 <target> 根。
PYTHON="$(command -v python3 || command -v python || true)"
[[ -n "$PYTHON" ]] || { echo "需要 python3（或 python）来生成 latest.json" >&2; exit 1; }
# AGENT-P1-08: the manifest's release binding must match the version being published (a manifest for a
# different release must never be shipped for this version). When a signature exists it must accompany a v1
# header; an unsigned manifest is only allowed as a pre-provisioning stopgap (warn, don't block).
if [[ -f "$stage/$vdir/checksums.txt.sig" ]]; then
  header="$(head -n1 "$stage/$vdir/checksums.txt")"
  case "$header" in
    *"release=$vdir"*) ;;
    *) echo "::error::checksums.txt.sig 存在但清单头 release 与 $vdir 不一致" >&2; exit 1 ;;
  esac
  [[ "$header" == *"key_id="* ]] || { echo "::error::已签名清单缺少 v1 key_id 绑定" >&2; exit 1; }
else
  echo "::warning::checksums.txt.sig 缺失；本次发布未签名清单（仅在签名体系未预置时允许）" >&2
fi

"$PYTHON" - "$vdir" "$stage" <<'PY'
import hashlib, json, os, re, sys
vdir, stage = sys.argv[1], sys.argv[2]
d = os.path.join(stage, vdir)
assets = {}
for fn in sorted(os.listdir(d)):
    if fn.startswith("vialync-") and not fn.endswith(".sha256"):
        with open(os.path.join(d, fn), "rb") as fh:
            assets[fn] = hashlib.sha256(fh.read()).hexdigest()
doc = {"version": vdir, "assets": assets, "checksums": f"{vdir}/checksums.txt"}
# AGENT-P1-08: expose the v1 manifest header's release + key_id and the transitional .sig.alt, so installers
# can cross-check the bound release and signing key id against their pre-trusted set before trusting downloads.
cs = os.path.join(d, "checksums.txt")
if os.path.exists(cs):
    with open(cs, "rb") as fh:
        first = fh.readline().decode("utf-8", "replace").strip()
    m = re.search(r"key_id=([0-9a-f]+)", first)
    if m:
        doc["checksums_key_id"] = m.group(1)
    m = re.search(r"release=(\S+)", first)
    if m:
        doc["checksums_release"] = m.group(1)
if os.path.exists(os.path.join(d, "checksums.txt.sig")):
    doc["checksums_sig"] = f"{vdir}/checksums.txt.sig"
if os.path.exists(os.path.join(d, "checksums.txt.sig.alt")):
    doc["checksums_sig_alt"] = f"{vdir}/checksums.txt.sig.alt"
with open(os.path.join(stage, "latest.json"), "w") as fh:
    json.dump(doc, fh, ensure_ascii=False, indent=2)
    fh.write("\n")
print("生成 latest.json：")
print(json.dumps(doc, ensure_ascii=False, indent=2))
PY

if [[ "$DRY" == "1" ]]; then
  echo "[dry-run] $stage/$vdir/  →  $TO/$vdir/"
  echo "[dry-run] $stage/latest.json  →  $TO/latest.json"
  exit 0
fi

# 远端（含冒号）用 rsync；否则视为本地目录。
if [[ "$TO" == *:* ]]; then
  rsync -av "$stage/$vdir/" "$TO/$vdir/"
  rsync -av "$stage/latest.json" "$TO/latest.json"
else
  mkdir -p "$TO/$vdir"
  cp -a "$stage/$vdir/." "$TO/$vdir/"
  cp -a "$stage/latest.json" "$TO/latest.json"
fi
echo "已发布 $vdir → $TO"

if [[ -n "$URL" ]]; then
  echo "校验：$URL/latest.json"
  curl -fsSL "$URL/latest.json" | "$PYTHON" -c 'import json,sys; d=json.load(sys.stdin); print("  版本:", d.get("version")); print("  产物:", ", ".join(sorted(d.get("assets",{}))))'
fi

base="${URL:-<你的下载源基础URL>}"
cat <<EOF

发布完成。客户端启用自建源（任选其一）：
  vialync update --base-url $base                 # 单次生效，便于验证
  配置 ~/.vialync/config.yaml 加入：update_base_url: $base
  新装：curl -fsSL --compressed <安装脚本> | sudo bash -s -- --base-url $base

注意：请用 Nginx 等静态服务托管该目录（建议开启 Range 断点续传），并确保 HTTPS。
EOF
