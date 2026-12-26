#!/usr/bin/env bash
# check-ci-pins.sh - fail CI when workflow dependencies are mutable (AGENT-P3-02).
#
# Enforced rules:
#   1. Every third-party `uses:` in .github/workflows must reference a full 40-hex
#      commit SHA and keep the reviewed release tag in a trailing `# vX.Y.Z` comment.
#   2. Mutable tool references (`@latest`, or `go run`/`go install` with a version
#      suffix) are rejected: build tooling must come from the audited tools module.
#   3. gosec must stay on the audited module version and module checksum recorded in
#      tools/go.mod + tools/go.sum.
#   4. Go mobile build tools agree with android/toolchain.env.
#   5. AAR builds enforce the pinned JDK and the two-worktree reproducibility gate in CI.
#
# Usage: check-ci-pins.sh [repo-root]
set -uo pipefail

root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
status=0

err() {
	echo "::error::$*" >&2
	status=1
}

# --- 1 + 2: workflow pinning -------------------------------------------------
shopt -s nullglob
workflows=("$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml)
if [ ${#workflows[@]} -eq 0 ]; then
	err "no workflow files found under .github/workflows"
fi

for wf in "${workflows[@]}"; do
	rel="${wf#"$root"/}"

	while IFS= read -r hit; do
		[ -z "$hit" ] && continue
		content="${hit#*:}"
		# A comment may legitimately mention the forbidden pattern; only executables matter.
		[[ "$content" =~ ^[[:space:]]*# ]] && continue
		err "$rel:${hit%%:*} references a mutable '@latest' tool"
	done < <(grep -nE '@latest' "$wf" | tr -d '\r')

	while IFS= read -r hit; do
		[ -z "$hit" ] && continue
		content="${hit#*:}"
		[[ "$content" =~ ^[[:space:]]*# ]] && continue
		err "$rel:${hit%%:*} runs a tool with an inline version; pin it in tools/go.mod instead"
	done < <(grep -nE 'go[[:space:]]+(run|install)[^#]*@[A-Za-z0-9]' "$wf" | tr -d '\r')

	while IFS= read -r entry; do
		[ -z "$entry" ] && continue
		lineno="${entry%%:*}"
		rest="${entry#*:}"
		ref="${rest#*uses:}"
		ref="$(printf '%s' "$ref" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
		case "$ref" in
		./* | docker://*) continue ;;
		esac
		if [[ ! "$ref" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]*v?[0-9][^[:space:]]*$ ]]; then
			err "$rel:$lineno: '$ref' must be a full 40-hex commit SHA with a trailing '# vX.Y.Z' tag comment"
		fi
	done < <(grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' "$wf" | tr -d '\r')
done

# --- 3: audited gosec module version + checksum ------------------------------
readonly GOSEC_MODULE="github.com/securego/gosec/v2"
readonly GOSEC_VERSION="v2.30.0"
readonly GOSEC_H1="h1:67aF6LHa7SAL6QEc4es857GrXTT50gUqmrl0XPhtDx0="

if [ ! -f "$root/tools/go.mod" ]; then
	err "tools/go.mod is missing (pinned tooling module)"
elif ! grep -Fq "$GOSEC_MODULE $GOSEC_VERSION" "$root/tools/go.mod"; then
	err "tools/go.mod must require $GOSEC_MODULE $GOSEC_VERSION"
fi

if [ ! -f "$root/tools/go.sum" ]; then
	err "tools/go.sum is missing (audited tool checksums)"
elif ! grep -Fqx "$GOSEC_MODULE $GOSEC_VERSION $GOSEC_H1" "$root/tools/go.sum"; then
	err "tools/go.sum does not contain the audited checksum for $GOSEC_MODULE $GOSEC_VERSION"
fi

# --- 4: build tools pinned in tools/go.mod and in agreement with android/toolchain.env ---
readonly GOMOBILE_MODULE="golang.org/x/mobile"
readonly WINRES_MODULE="github.com/tc-hib/go-winres"

if ! grep -Eq "^[[:space:]]*$WINRES_MODULE[[:space:]]+v[0-9]" "$root/tools/go.mod" 2>/dev/null; then
	err "tools/go.mod must pin $WINRES_MODULE (a workflow must not install a mutable winres)"
fi

if [ -f "$root/android/toolchain.env" ]; then
	want_gomobile="$(sed -n 's/^GOMOBILE_VERSION=//p' "$root/android/toolchain.env" | tr -d '\r')"
	if [ -z "$want_gomobile" ]; then
		err "android/toolchain.env must pin GOMOBILE_VERSION"
	elif ! grep -Eq "^[[:space:]]*$GOMOBILE_MODULE[[:space:]]+$want_gomobile([[:space:]]|$)" "$root/tools/go.mod"; then
		err "tools/go.mod must pin $GOMOBILE_MODULE $want_gomobile to match android/toolchain.env"
	fi
	jdk_major="$(sed -n 's/^JDK_MAJOR=//p' "$root/android/toolchain.env" | tr -d '\r')"
	if [[ ! "$jdk_major" =~ ^[0-9]+$ ]]; then
		err "android/toolchain.env must pin a numeric JDK_MAJOR"
	fi
else
	err "android/toolchain.env is missing"
fi

# --- 5: AAR reproducibility gate (R-P3-04) ----------------------------------------------------
aar_script="$root/android/build-aar.ps1"
if [ ! -f "$aar_script" ]; then
	err "android/build-aar.ps1 is missing"
else
	# Static guards keep a future refactor from silently turning hard failures back into warnings.
	jdk_block="$(sed -n '/^\$jdkMajorActual =/,/^}/p' "$aar_script" | tr -d '\r')"
	if ! grep -Fq 'if ($jdkMajorActual -ne $toolchain["JDK_MAJOR"])' <<<"$jdk_block" ||
		! grep -Fq 'Write-Error "javac' <<<"$jdk_block"; then
		err "build-aar.ps1 must fail when javac major differs from JDK_MAJOR"
	fi
	if grep -Fq 'Write-Warning "javac' <<<"$jdk_block"; then
		err "build-aar.ps1 must not merely warn about a javac major mismatch"
	fi
	for needle in \
		'if ($ReproducibleCheck -and $AllowDirty)' \
		'$tree = Join-Path ([System.IO.Path]::GetTempPath()) "vialync-aar-repro"' \
		'foreach ($side in @("a", "b"))' \
		'worktree add --detach $tree $commit' \
		'$treeHead = (& git -C $tree rev-parse HEAD).Trim()' \
		'$treeDirty = @(& git -C $tree status --porcelain)' \
		'Invoke-GomobileBind $out (Join-Path $tree "android")' \
		'"-ldflags=-buildid="' \
		'if ($ha -ne $hb)' \
		'$env:GOWORK = "off"' \
		'$actualGoWork = (& go env GOWORK).Trim()' \
		'go list -m -f' \
		'local module replacements would contaminate the AAR'; do
		if ! grep -Fq "$needle" "$aar_script"; then
			err "build-aar.ps1 is missing reproducibility guard: $needle"
		fi
	done
fi

if [ -f "$root/.github/workflows/build.yml" ]; then
	if ! grep -Eq '^[[:space:]]*run:[[:space:]]*\./android/build-aar\.ps1[[:space:]]+-ReproducibleCheck([[:space:]]|$)' \
		"$root/.github/workflows/build.yml"; then
		err "CI must run ./android/build-aar.ps1 -ReproducibleCheck"
	fi
	if ! awk '/^  release:/{in_release=1} in_release && /^    needs:.*android-release-gate/{found=1} END{exit !found}' \
		"$root/.github/workflows/build.yml"; then
		err "release job must depend on android-release-gate (which runs the AAR reproducibility check)"
	fi
fi

if [ "$status" -ne 0 ]; then
	echo "CI pin check failed; see the ::error:: lines above." >&2
fi
exit "$status"
