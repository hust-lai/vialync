#!/usr/bin/env bash
# Regression tests for verify_manifest_asset in scripts/install.sh.
# The installer main body is removed before the root-privilege section, so no system install can occur.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALLER="$ROOT/scripts/install.sh"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/vialync-install-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/bin" "$TMP/fixture"
sed '/^# ===== 0\. Check root privileges/,$d' "$INSTALLER" > "$TMP/harness.sh"

# A synthetic pinned key; this is not a real release key.
PUB_B64="$(printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' )"
PUB_RAW="$TMP/pub.raw"
printf '%s' "$PUB_B64" | base64 -d > "$PUB_RAW"
KID="$(sha256sum "$PUB_RAW" | cut -c1-16)"
ASSET="vialync-linux-amd64"
printf 'hello\n' > "$TMP/fixture/$ASSET"
HASH="$(sha256sum "$TMP/fixture/$ASSET" | awk '{print $1}')"
SIZE="$(wc -c < "$TMP/fixture/$ASSET" | tr -d ' ')"
cat > "$TMP/fixture/checksums.txt" <<EOF
# vialync-manifest v1 release=vtest key_id=$KID
$HASH  $ASSET  $SIZE
EOF
printf 'c2ln\n' > "$TMP/fixture/checksums.txt.sig"

cat > "$TMP/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -fsSL) shift ;;
    *) url="$1"; shift ;;
  esac
done
name="${url##*/}"
if [[ "$name" == "checksums.txt.sig.alt" && "${ALT_MODE:-}" == "present" ]]; then
  name="checksums.txt.sig"
elif [[ "$name" == "checksums.txt.sig" && ("${SIG_MODE:-present}" == "missing" || "${ALT_MODE:-}" == "present") ]]; then
  exit 22
elif [[ "$name" == "checksums.txt.sig.alt" ]]; then
  exit 22
fi
cp "$FIXTURE/$name" "$out"
EOF

cat > "$TMP/bin/openssl" <<'EOF'
#!/usr/bin/env bash
if [[ " $* " == *" pkeyutl -help "* || "$*" == "pkeyutl -help" ]]; then
  if [[ "${OPENSSL_MODE:-modern}" == "old" ]]; then
    printf 'Usage: pkeyutl\n'
  else
    printf 'Usage: pkeyutl -rawin\n'
  fi
  exit 0
fi
if [[ "${OPENSSL_VERIFY:-accept}" == "accept" ]]; then
  exit 0
fi
exit 1
EOF
chmod +x "$TMP/bin/curl" "$TMP/bin/openssl"

run_case() {
  local name="$1" expected="$2" expected_text="$3"
  shift 3
  set +e
  (
    export FIXTURE="$TMP/fixture"
    set --
    # shellcheck disable=SC1090
    source "$TMP/harness.sh"
    RELEASE_PUB_KEY="$PUB_B64"
    verify_manifest_asset "$TMP/fixture/$ASSET" "$ASSET" "https://install.test/vtest" "vtest"
  ) >"$TMP/$name.out" 2>&1
  local rc=$?
  set -e
  if [[ "$expected" == "success" ]]; then
    [[ $rc -eq 0 ]] || { echo "FAIL $name: expected success, rc=$rc"; cat "$TMP/$name.out"; return 1; }
  else
    [[ $rc -ne 0 ]] || { echo "FAIL $name: expected failure"; cat "$TMP/$name.out"; return 1; }
    grep -q "$expected_text" "$TMP/$name.out" || {
      echo "FAIL $name: missing expected text: $expected_text"
      cat "$TMP/$name.out"
      return 1
    }
  fi
  echo "PASS $name"
}

export PATH="$TMP/bin:$PATH"
export OPENSSL_MODE=old
run_case old-openssl-fails failure "cannot verify Ed25519"

export OPENSSL_MODE=modern
export OPENSSL_VERIFY=reject
run_case bad-signature-fails failure "signature verification failed"

export SIG_MODE=missing
run_case missing-signature-fails failure "signature verification failed"
unset SIG_MODE

export OPENSSL_VERIFY=accept
run_case valid-signature-and-hash success ""

# A valid signature oracle does not make tampered bytes acceptable.
printf 'tampered' > "$TMP/fixture/$ASSET"
run_case tampered-asset-fails failure "SHA256 mismatch"
printf 'hello\n' > "$TMP/fixture/$ASSET"

# The previous-key signature path must remain available during rotation.
export ALT_MODE=present
run_case alt-signature-success success ""
unset ALT_MODE

echo "install verify regression tests passed"
