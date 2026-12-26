#!/usr/bin/env bash
# Offline regression tests for legacy tray migration and systemd unit directives.
# Only temporary homes and fake getent/runuser/systemctl/stat are used.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALLER="$ROOT/scripts/install.sh"
EXTERNAL_UNIT="$ROOT/scripts/vialyncd.service"
TRAY_UNIT="$ROOT/scripts/vialync-tray.service"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/vialync-tray-test.XXXXXXXX")"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/bin" "$TMP/passwd" "$TMP/homes"
sed '/^# ===== 0\. Check root privileges/,$d' "$INSTALLER" > "$TMP/harness.sh"

cat > "$TMP/bin/getent" <<'EOF'
#!/usr/bin/env bash
[[ "${1:-}" == "passwd" ]] || exit 2
if [[ "${GETENT_FAIL:-0}" == "1" ]]; then
  exit 1
fi
if [[ -n "${GETENT_OUTPUT_FILE:-}" ]]; then
  cat "$GETENT_OUTPUT_FILE"
fi
EOF

cat > "$TMP/bin/runuser" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "-u" && $# -ge 3 ]] || exit 2
user="$2"
shift 2
[[ "${1:-}" == "--" ]] || exit 2
shift
export FAKE_RUNUSER_USER="$user"
if [[ "${1:-}" == "rm" ]]; then
  printf 'user=%s args=' "$user" >> "$SYSTEMCTL_LOG"
  printf '<%s>' "$@" >> "$SYSTEMCTL_LOG"
  printf '\n' >> "$SYSTEMCTL_LOG"
fi
exec "$@"
EOF

cat > "$TMP/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
{
  printf 'user=%s xdg=%s bus=%s timeout=%s args=' \
    "${FAKE_RUNUSER_USER:-unknown}" "${XDG_RUNTIME_DIR:-}" \
    "${DBUS_SESSION_BUS_ADDRESS:-}" "${SYSTEMD_BUS_TIMEOUT:-}"
  printf '<%s>' "$@"
  printf '\n'
} >> "$SYSTEMCTL_LOG"

[[ "${1:-}" == "--user" ]] || exit 90
user="${FAKE_RUNUSER_USER:-unknown}"
case ",${UNREACHABLE_USERS:-}," in
  *",$user,"*) exit 1 ;;
esac
if [[ " $* " == *" disable --now vialync-tray.service "* ]]; then
  case ",${DISABLE_FAIL_USERS:-}," in
    *",$user,"*) exit 1 ;;
  esac
fi
if [[ " $* " == *" show -p Version --value "* ]]; then
  printf '255\n'
fi
if [[ " $* " == *" daemon-reload "* ]]; then
  case ",${RELOAD_FAIL_USERS:-}," in
    *",$user,"*) exit 1 ;;
  esac
fi
exit 0
EOF

cat > "$TMP/bin/stat" <<'EOF'
#!/usr/bin/env bash
# Only support the uid query used by the getent fallback.
if [[ " $* " != *" -c %u "* ]]; then
  exit 90
fi
home="${*: -1}"
name="${home##*/}"
case "$name" in
  root) printf '0\n' ;;
  alice) printf '1001\n' ;;
  *) printf '1000\n' ;;
esac
EOF
chmod +x "$TMP/bin/getent" "$TMP/bin/runuser" "$TMP/bin/systemctl" "$TMP/bin/stat"

export PATH="$TMP/bin:$PATH"
export SYSTEMCTL_LOG="$TMP/systemctl.log"
: > "$SYSTEMCTL_LOG"

pass() { printf 'PASS %s\n' "$1"; }
fail() {
  printf 'FAIL %s\n' "$1" >&2
  if [[ -f "${2:-}" ]]; then cat "$2" >&2; fi
  exit 1
}
assert_absent() { [[ ! -e "$1" && ! -L "$1" ]] || fail "still exists: $1"; }
assert_regular() { [[ -f "$1" && ! -L "$1" ]] || fail "missing regular file: $1"; }
assert_symlink() { [[ -L "$1" ]] || fail "symlink was removed/followed: $1"; }
assert_log() {
  local needle="$1"
  grep -Fq -- "$needle" "$SYSTEMCTL_LOG" || {
    printf 'missing log line fragment: %s\n' "$needle" >&2
    cat "$SYSTEMCTL_LOG" >&2
    exit 1
  }
}
assert_no_log() {
  local needle="$1"
  if grep -Fq -- "$needle" "$SYSTEMCTL_LOG"; then
    printf 'unexpected log line fragment: %s\n' "$needle" >&2
    cat "$SYSTEMCTL_LOG" >&2
    exit 1
  fi
}

make_legacy_home() {
  local home="$1"
  mkdir -p "$home/.config/autostart" "$home/.config/systemd/user"
  printf '[Desktop Entry]\n' > "$home/.config/autostart/vialync-tray.desktop"
  printf '[Unit]\n' > "$home/.config/systemd/user/vialync-tray.service"
  printf 'keep-desktop\n' > "$home/.config/autostart/other.desktop"
  printf 'keep-unit\n' > "$home/.config/systemd/user/other.service"
}

# Source only installer functions/configuration; the root-check and main body are removed.
set --
# shellcheck disable=SC1090
source "$TMP/harness.sh"

# ----- 1. getent enumeration, non-standard home, per-user manager failures -----
ROOT_HOME="$TMP/homes/root"
ALICE_HOME="$TMP/homes/alice home"
BOB_HOME="$TMP/homes/bob"
CAROL_HOME="$TMP/homes/carol"
make_legacy_home "$ROOT_HOME"
make_legacy_home "$ALICE_HOME"
make_legacy_home "$BOB_HOME"
make_legacy_home "$CAROL_HOME"
cat > "$TMP/passwd/enumerated" <<EOF
root:x:0:0:root:$ROOT_HOME:/bin/bash
alice:x:1001:1001:Alice:$ALICE_HOME:/bin/bash
bob:x:1002:1002:Bob:$BOB_HOME:/bin/bash
carol:x:1003:1003:Carol:$CAROL_HOME:/bin/bash
nobody:x:65534:65534:Nobody:$TMP/homes/does-not-exist:/usr/sbin/nologin
EOF
export GETENT_OUTPUT_FILE="$TMP/passwd/enumerated"
export UNREACHABLE_USERS="bob"
export DISABLE_FAIL_USERS="carol"
export RELOAD_FAIL_USERS="alice"
: > "$SYSTEMCTL_LOG"
migrate_legacy_tray_autostart > "$TMP/enumerated.out" 2>&1 \
  || fail "migration aborted on per-user failures" "$TMP/enumerated.out"

for home in "$ROOT_HOME" "$ALICE_HOME" "$BOB_HOME" "$CAROL_HOME"; do
  assert_absent "$home/.config/autostart/vialync-tray.desktop"
  assert_absent "$home/.config/systemd/user/vialync-tray.service"
  assert_regular "$home/.config/autostart/other.desktop"
  assert_regular "$home/.config/systemd/user/other.service"
done
assert_log 'user=alice xdg=/run/user/1001 bus=unix:path=/run/user/1001/bus timeout=5s args=<--user><show><-p><Version><--value>'
assert_log 'user=alice xdg=/run/user/1001'
assert_log 'args=<--user><disable><--now><vialync-tray.service>'
assert_log 'user=alice'
assert_log 'user=carol'
assert_no_log 'user=nobody'
if grep -F 'user=bob' "$SYSTEMCTL_LOG" | grep -Eq '<disable>|<daemon-reload>'; then
  fail "unreachable bob received disable/reload commands" "$SYSTEMCTL_LOG"
fi
assert_no_log 'enable-linger'
unset UNREACHABLE_USERS DISABLE_FAIL_USERS RELOAD_FAIL_USERS
pass "getent homes, root/non-standard paths, cleanup and manager-failure isolation"

# ----- 2. Symlinked home/.config/parents/final file are never followed -----
UNSAFE="$TMP/unsafe"
OUTSIDE="$TMP/outside"
mkdir -p "$UNSAFE" "$OUTSIDE"

# home itself is a symlink.
mkdir -p "$OUTSIDE/home-link/.config/autostart"
printf 'home-link-sentinel\n' > "$OUTSIDE/home-link/.config/autostart/vialync-tray.desktop"
ln -s "$OUTSIDE/home-link" "$UNSAFE/home-link"

# .config is a symlink.
mkdir -p "$UNSAFE/config-link" "$OUTSIDE/config-link/autostart" "$OUTSIDE/config-link/systemd/user"
ln -s "$OUTSIDE/config-link" "$UNSAFE/config-link/.config"
printf 'config-link-sentinel\n' > "$OUTSIDE/config-link/autostart/vialync-tray.desktop"
printf 'config-link-unit-sentinel\n' > "$OUTSIDE/config-link/systemd/user/vialync-tray.service"

# .config/autostart is a symlink.
mkdir -p "$UNSAFE/autostart-link/.config/systemd/user" "$OUTSIDE/autostart-link"
ln -s "$OUTSIDE/autostart-link" "$UNSAFE/autostart-link/.config/autostart"
printf 'autostart-link-sentinel\n' > "$OUTSIDE/autostart-link/vialync-tray.desktop"
printf '[Unit]\n' > "$UNSAFE/autostart-link/.config/systemd/user/vialync-tray.service"

# .config/systemd/user is a symlink.
mkdir -p "$UNSAFE/user-link/.config/autostart" "$UNSAFE/user-link/.config/systemd" "$OUTSIDE/user-link"
ln -s "$OUTSIDE/user-link" "$UNSAFE/user-link/.config/systemd/user"
printf 'user-link-sentinel\n' > "$OUTSIDE/user-link/vialync-tray.service"
printf '[Desktop Entry]\n' > "$UNSAFE/user-link/.config/autostart/vialync-tray.desktop"

# The exact legacy filename is a symlink; do not unlink it or touch its target.
mkdir -p "$UNSAFE/file-link/.config/autostart" "$UNSAFE/file-link/.config/systemd/user"
printf 'file-link-sentinel\n' > "$OUTSIDE/file-link-target"
ln -s "$OUTSIDE/file-link-target" "$UNSAFE/file-link/.config/autostart/vialync-tray.desktop"

cat > "$TMP/passwd/unsafe" <<EOF
home-link:x:2001:2001::$(printf '%s' "$UNSAFE")/home-link:/bin/bash
config-link:x:2002:2002::$(printf '%s' "$UNSAFE")/config-link:/bin/bash
autostart-link:x:2003:2003::$(printf '%s' "$UNSAFE")/autostart-link:/bin/bash
user-link:x:2004:2004::$(printf '%s' "$UNSAFE")/user-link:/bin/bash
file-link:x:2005:2005::$(printf '%s' "$UNSAFE")/file-link:/bin/bash
EOF
export GETENT_OUTPUT_FILE="$TMP/passwd/unsafe"
: > "$SYSTEMCTL_LOG"
migrate_legacy_tray_autostart > "$TMP/unsafe.out" 2>&1 \
  || fail "migration aborted on unsafe paths" "$TMP/unsafe.out"

assert_regular "$OUTSIDE/home-link/.config/autostart/vialync-tray.desktop"
assert_regular "$OUTSIDE/config-link/autostart/vialync-tray.desktop"
assert_regular "$OUTSIDE/config-link/systemd/user/vialync-tray.service"
assert_regular "$OUTSIDE/autostart-link/vialync-tray.desktop"
assert_regular "$OUTSIDE/user-link/vialync-tray.service"
assert_regular "$OUTSIDE/file-link-target"
assert_symlink "$UNSAFE/home-link"
assert_symlink "$UNSAFE/config-link/.config"
assert_symlink "$UNSAFE/autostart-link/.config/autostart"
assert_symlink "$UNSAFE/user-link/.config/systemd/user"
assert_absent "$UNSAFE/file-link/.config/autostart/vialync-tray.desktop"
assert_absent "$UNSAFE/autostart-link/.config/systemd/user/vialync-tray.service"
assert_absent "$UNSAFE/user-link/.config/autostart/vialync-tray.desktop"
for unsafe_user in home-link config-link autostart-link user-link file-link; do
  if ! grep -F "user=$unsafe_user " "$SYSTEMCTL_LOG" \
      | grep -F '<disable><--now><vialync-tray.service>' >/dev/null; then
    fail "unsafe paths incorrectly skipped service stop for $unsafe_user" "$SYSTEMCTL_LOG"
  fi
done
assert_no_log 'enable-linger'
pass "symlink traversal/final-link protection and non-recursive exact-file cleanup"

# ----- 3. getent failure/empty output falls back to root + /home-style homes -----
FALLBACK_ROOT="$TMP/fallback/root"
FALLBACK_ALICE="$TMP/fallback/alice"
make_legacy_home "$FALLBACK_ROOT"
make_legacy_home "$FALLBACK_ALICE"
unset GETENT_OUTPUT_FILE
export GETENT_FAIL=1
: > "$SYSTEMCTL_LOG"
migrate_legacy_tray_autostart "$FALLBACK_ROOT" "$FALLBACK_ALICE" \
  > "$TMP/fallback.out" 2>&1 || fail "getent failure/fallback aborted" "$TMP/fallback.out"
for home in "$FALLBACK_ROOT" "$FALLBACK_ALICE"; do
  assert_absent "$home/.config/autostart/vialync-tray.desktop"
  assert_absent "$home/.config/systemd/user/vialync-tray.service"
done
assert_log 'user=root xdg=/run/user/0'
assert_log 'user=alice xdg=/run/user/1001'
unset GETENT_FAIL

make_legacy_home "$FALLBACK_ROOT"
: > "$TMP/passwd/empty"
export GETENT_OUTPUT_FILE="$TMP/passwd/empty"
migrate_legacy_tray_autostart "$FALLBACK_ROOT" > "$TMP/empty.out" 2>&1 \
  || fail "empty getent output/fallback aborted" "$TMP/empty.out"
assert_absent "$FALLBACK_ROOT/.config/autostart/vialync-tray.desktop"
assert_regular "$FALLBACK_ROOT/.config/autostart/other.desktop"
unset GETENT_OUTPUT_FILE
pass "getent failure/empty-output fallback includes root and is non-fatal"

# ----- 4. External and embedded vialyncd directives stay in sync -----
sed -n "/cat > \"\$template\" <<'EOF'/,/^EOF$/p" "$INSTALLER" \
  | sed '1d;$d' > "$TMP/embedded-vialyncd.service"
[[ -s "$TMP/embedded-vialyncd.service" ]] || fail "cannot extract embedded unit"

DIRECTIVE_RE='^(After|Wants|Type|Environment|ExecStart|Restart|RestartSec|LimitNOFILE|TimeoutStopSec|KillMode|WantedBy)='
grep -E "$DIRECTIVE_RE" "$EXTERNAL_UNIT" > "$TMP/external.directives"
grep -E "$DIRECTIVE_RE" "$TMP/embedded-vialyncd.service" > "$TMP/embedded.directives"
diff -u "$TMP/external.directives" "$TMP/embedded.directives" \
  || fail "external/embedded vialyncd directives differ"

for unit in "$EXTERNAL_UNIT" "$TMP/embedded-vialyncd.service"; do
  grep -qx 'After=network.target sshd.service dbus.service systemd-logind.service' "$unit" \
    || fail "missing logind/D-Bus After ordering in $unit"
  grep -qx 'Wants=systemd-logind.service' "$unit" \
    || fail "missing weak logind Wants in $unit"
  grep -qx 'Wants=dbus.service' "$unit" \
    || fail "missing weak D-Bus Wants in $unit"
  grep -qx 'TimeoutStopSec=20s' "$unit" || fail "missing TimeoutStopSec in $unit"
  grep -qx 'KillMode=mixed' "$unit" || fail "missing KillMode=mixed in $unit"
  grep -qx 'Restart=on-failure' "$unit" || fail "missing restart policy in $unit"
  if grep -Eq '^Requires=.*(logind|dbus)' "$unit"; then
    fail "logind/D-Bus must not be a hard Requires dependency"
  fi
done
grep -q 'DEPRECATED' "$TRAY_UNIT" || fail "tray unit is not marked deprecated"
if grep -Eq '^WantedBy=' "$TRAY_UNIT"; then
  fail "deprecated tray unit still has an active [Install] WantedBy"
fi
if grep -Eq '^[[:space:]]*loginctl[[:space:]]+enable-linger' "$INSTALLER"; then
  fail "installer must not enable linger"
fi
pass "unit ordering/stop/restart parity, weak dependencies and deprecated tray template"

echo "Linux systemd/tray migration tests passed"
