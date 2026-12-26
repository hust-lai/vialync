# build-aar.ps1: regenerate android/app/libs/core.aar from the goclient module.
#
# ANDROID-P3-05 hardening:
#   - toolchain versions come from toolchain.env and are verified before building;
#   - GOWORK=off, -mod=readonly, -trimpath, fixed SOURCE_DATE_EPOCH, no VCS stamping;
#   - the JDK major and both gomobile/gobind versions must match toolchain.env;
#   - a dirty work tree is refused unless -AllowDirty (CI must be clean);
#   - the AAR is written with a SHA-256 + provenance manifest for the Gradle/CI gate;
#   - -ReproducibleCheck builds from two clean, detached git worktrees at HEAD, asserts that
#     GOWORK=off and the module graph has no local replacements, then compares AAR hashes.
#
# Prerequisites:
#   - Go (pinned in toolchain.env) on PATH, matching gomobile/gobind installed from the same
#     golang.org/x/mobile version: go install golang.org/x/mobile/cmd/gomobile@$env:GOMOBILE_VERSION
#   - JDK 17 (javac; the exact major is pinned in toolchain.env) — set JAVA_HOME if not on PATH
#   - Android SDK with NDK (pinned) and the platform in toolchain.env
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File build-aar.ps1
#   powershell -ExecutionPolicy Bypass -File build-aar.ps1 -ReproducibleCheck

param(
    [string]$AndroidApi = "",
    [switch]$AllowDirty,
    [switch]$ReproducibleCheck
)

$ErrorActionPreference = "Stop"
if ($ReproducibleCheck -and $AllowDirty) {
    Write-Error "-ReproducibleCheck compares two clean HEAD worktrees; do not combine it with -AllowDirty"
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = Split-Path -Parent $root
# Set this before any module-aware Go command; an inherited go.work must never affect tool inspection
# or the AAR dependency graph. "off" is explicit because an empty GOWORK means auto-discovery.
$env:GOWORK = "off"

# --- Pinned toolchain -------------------------------------------------------------------------
$toolchain = @{}
Get-Content (Join-Path $root "toolchain.env") | ForEach-Object {
    if ($_ -match '^\s*([A-Z0-9_]+)\s*=\s*(.+)\s*$') { $toolchain[$matches[1]] = $matches[2].Trim() }
}
if (-not $AndroidApi) { $AndroidApi = $toolchain["ANDROID_API"] }
if ($ReproducibleCheck -and $AndroidApi -ne $toolchain["ANDROID_API"]) {
    Write-Error "-ReproducibleCheck requires pinned ANDROID_API=$($toolchain['ANDROID_API']), not '$AndroidApi'"
}
# Pin before the first go invocation: the launcher may be older than the module/go.work version.
$env:GOTOOLCHAIN = "go" + $toolchain["GO_VERSION"]

$goVersion = (& go version) -replace '^go version go([0-9.]+).*', '$1'
if ($goVersion -ne $toolchain["GO_VERSION"]) {
    Write-Error "Go $goVersion does not match pinned $($toolchain['GO_VERSION'])"
}
function Assert-PinnedMobileTool([string]$name) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if (-not $command) {
        Write-Error "$name not found; install golang.org/x/mobile/cmd/$name@$($toolchain['GOMOBILE_VERSION'])"
    }
    $module = & go version -m $command.Source |
        Select-String '^\s*mod\s+golang.org/x/mobile\s+' | Select-Object -First 1
    $fields = if ($module) { $module.Line.Trim() -split '\s+' } else { @() }
    if ($fields.Count -lt 3 -or $fields[2] -ne $toolchain["GOMOBILE_VERSION"]) {
        Write-Error "$name does not match pinned $($toolchain['GOMOBILE_VERSION']): $($module.Line)"
    }
}
Assert-PinnedMobileTool "gomobile"
Assert-PinnedMobileTool "gobind"

function Get-Javac([string]$javaHome) {
    foreach ($n in @("javac.exe", "javac")) {
        $p = Join-Path $javaHome (Join-Path "bin" $n)
        if (Test-Path $p) { return $p }
    }
    return $null
}
if (-not $env:JAVA_HOME) {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs"),
        "C:\Program Files\Eclipse Adoptium",
        "C:\Program Files\Java"
    )
    foreach ($c in $candidates) {
        if (-not (Test-Path $c)) { continue }
        $jdks = Get-ChildItem $c -Directory -Filter "jdk*" -Recurse -Depth 2 -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending
        foreach ($jdk in $jdks) {
            $candidateJavac = Get-Javac $jdk.FullName
            if (-not $candidateJavac) { continue }
            $candidateMajor = ((& $candidateJavac -version 2>&1) -replace '^javac\s+([0-9]+).*', '$1').Trim()
            if ($candidateMajor -eq $toolchain["JDK_MAJOR"]) {
                $env:JAVA_HOME = $jdk.FullName
                break
            }
        }
        if ($env:JAVA_HOME) { break }
    }
}
# R-P3-04: detect the javac that will be used and require the exact pinned major before any build.
$javac = $null
if ($env:JAVA_HOME) {
    $javac = Get-Javac $env:JAVA_HOME
    if (-not $javac) { Write-Error "JAVA_HOME=$env:JAVA_HOME does not contain a JDK javac" }
} else {
    $javac = (Get-Command javac -ErrorAction SilentlyContinue).Source
}
if (-not $javac) { Write-Error "javac not found; set JAVA_HOME to a JDK $($toolchain['JDK_MAJOR'])" }
$jdkMajorActual = ((& $javac -version 2>&1) -replace '^javac\s+([0-9]+).*', '$1').Trim()
if ($jdkMajorActual -ne $toolchain["JDK_MAJOR"]) {
    Write-Error "javac $jdkMajorActual does not match pinned JDK $($toolchain['JDK_MAJOR']); refusing to build (set JAVA_HOME to JDK $($toolchain['JDK_MAJOR']))"
}
# gomobile invokes javac through PATH; make the verified compiler the first one instead of only recording it.
$env:PATH = (Split-Path -Parent $javac) + [System.IO.Path]::PathSeparator + $env:PATH
if (-not $env:ANDROID_HOME) {
    $env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA "Android\Sdk"
}
if (-not $env:ANDROID_NDK_HOME) {
    $env:ANDROID_NDK_HOME = Join-Path (Join-Path $env:ANDROID_HOME "ndk") $toolchain["ANDROID_NDK"]
}
if ((Split-Path -Leaf $env:ANDROID_NDK_HOME.TrimEnd('/\')) -ne $toolchain["ANDROID_NDK"]) {
    Write-Error "ANDROID_NDK_HOME=$env:ANDROID_NDK_HOME does not match pinned NDK $($toolchain['ANDROID_NDK'])"
}
if (-not (Test-Path $env:ANDROID_NDK_HOME)) {
    Write-Error "NDK $($toolchain['ANDROID_NDK']) not found under $env:ANDROID_HOME\ndk"
}
$sdkPlatform = Join-Path (Join-Path $env:ANDROID_HOME "platforms") ("android-" + $toolchain["ANDROID_SDK"])
if (-not (Test-Path $sdkPlatform)) {
    Write-Error "Android SDK platform $($toolchain['ANDROID_SDK']) not found"
}
if (-not $env:GOPROXY) { $env:GOPROXY = "https://goproxy.cn,direct" }

# --- Reproducibility environment --------------------------------------------------------------
if (-not $AllowDirty) {
    # goclient/agent/core contribute compiled sources; the script and env define the build flags.
    # Kotlin changes do not enter the AAR and therefore need not block this check.
    $dirty = & git -C $repo status --porcelain --untracked-files=all -- `
        android/goclient agent core android/build-aar.ps1 android/toolchain.env 2>$null
    if ($LASTEXITCODE -ne 0) { throw "git status failed with exit code $LASTEXITCODE" }
    if ($dirty) { Write-Error "AAR build inputs are dirty; commit first or pass -AllowDirty (provenance requires clean goclient/agent/core and build configuration)" }
}
$commit = (& git -C $repo rev-parse HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $commit) { Write-Error "could not resolve git HEAD for AAR provenance" }
$commit = $commit.Trim()
$sourceDateEpoch = "1700000000"
# R-P3-04: GOWORK must be the literal "off" — an empty value makes Go auto-discover an ambient go.work, so
# the AAR would depend on workspace replacements instead of the requirement graph of each clean checkout.
$env:GOWORK = "off"
$env:GOFLAGS = "-mod=readonly -trimpath -buildvcs=false"
$env:SOURCE_DATE_EPOCH = $sourceDateEpoch

$libs = Join-Path $root "app\libs"
New-Item -ItemType Directory -Force $libs | Out-Null
$target = Join-Path $libs "core.aar"

function Invoke-GomobileBind([string]$out, [string]$sourceRoot = $root) {
    Push-Location (Join-Path $sourceRoot "goclient")
    try {
        # An empty Go build ID avoids a random action ID in .note.go.buildid. The main-module path is
        # handled by the reproducibility runner below: gomobile otherwise embeds the absolute checkout
        # directory as a file replacement in runtime/debug build info, which -trimpath cannot remove.
        # pion/transport's Android stdnet dependency (wlynxg/anet) uses go:linkname for net.zoneCache.
        # Go 1.23+ rejects that reference unless linkname checks are disabled; upstream documents this flag.
        # Keep it scoped to the Android AAR link step rather than weakening desktop/server builds.
        $buildIDFlag = "-ldflags=-buildid="
        $ldflags = "$buildIDFlag -checklinkname=0"
        & gomobile bind $ldflags "-target=android/arm64,android/amd64" "-androidapi=$AndroidApi" -o $out .
        if ($LASTEXITCODE -ne 0) { throw "gomobile bind failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

function Get-Sha256([string]$path) {
    (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower()
}

function Assert-CleanModuleGraph([string]$sourceRoot) {
    # A relative replace remains effective with GOWORK=off and can silently substitute a sibling checkout.
    # Reproducible release artifacts must resolve vialync/core and vialync/agent from their pinned versions.
    Push-Location (Join-Path $sourceRoot "goclient")
    try {
        $actualGoWork = (& go env GOWORK).Trim()
        if ($LASTEXITCODE -ne 0 -or $actualGoWork -ne "off") {
            throw "GOWORK must resolve to 'off' in $sourceRoot, got '$actualGoWork'"
        }
        $localReplaces = @(& go list -m -f '{{if and .Replace (not .Replace.Version)}}{{.Path}} => {{.Replace.Path}}{{end}}' all |
            Where-Object { $_ })
        if ($LASTEXITCODE -ne 0) { throw "go list -m all failed in $sourceRoot with exit code $LASTEXITCODE" }
        if ($localReplaces.Count -gt 0) {
            throw "local module replacements would contaminate the AAR: $($localReplaces -join '; ')"
        }
    } finally {
        Pop-Location
    }
}

$verifiedAarSha = $null
if ($ReproducibleCheck) {
    $a = Join-Path ([System.IO.Path]::GetTempPath()) ("core-a-" + [guid]::NewGuid() + ".aar")
    $b = Join-Path ([System.IO.Path]::GetTempPath()) ("core-b-" + [guid]::NewGuid() + ".aar")
    # Reuse one canonical path for both independent checkouts. gomobile writes the absolute goclient
    # directory into the generated binding module's replace directives and Go runtime build info;
    # different random temp paths therefore change the .so even with -trimpath. Each run still creates
    # a fresh detached worktree, verifies cleanliness and removes it before the second checkout.
    $tree = Join-Path ([System.IO.Path]::GetTempPath()) "vialync-aar-repro"
    try {
        $hashes = @()
        foreach ($side in @("a", "b")) {
            if (Test-Path -LiteralPath $tree) {
                & git -C $repo worktree remove --force $tree 2>$null | Out-Null
                Remove-Item -LiteralPath $tree -Recurse -Force -ErrorAction SilentlyContinue
            }
            & git -C $repo worktree add --detach $tree $commit | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "git worktree add ($side) failed with exit code $LASTEXITCODE" }
            $treeHead = (& git -C $tree rev-parse HEAD).Trim()
            if ($LASTEXITCODE -ne 0 -or $treeHead -ne $commit) {
                throw "worktree $tree is not at HEAD $commit"
            }
            $treeDirty = @(& git -C $tree status --porcelain)
            if ($LASTEXITCODE -ne 0 -or $treeDirty.Count -gt 0) {
                throw "worktree $tree is not clean: $($treeDirty -join "`n")"
            }
            Assert-CleanModuleGraph (Join-Path $tree "android")
            $out = if ($side -eq "a") { $a } else { $b }
            Invoke-GomobileBind $out (Join-Path $tree "android")
            $hashes += Get-Sha256 $out
            & git -C $repo worktree remove --force $tree 2>$null | Out-Null
        }
        $ha = $hashes[0]
        $hb = $hashes[1]
        if ($ha -ne $hb) {
            Write-Error "AAR is not reproducible: $ha != $hb"
        }
        # Publish one of the exact verified bytes instead of running a third, unchecked build.
        Copy-Item -LiteralPath $b -Destination $target -Force
        $verifiedAarSha = $hb
        Write-Host "Reproducible AAR from two clean detached worktrees at ${commit}: $ha"
    } finally {
        # The successful side already removes its worktree; do not ask git to unregister a missing path.
        if (Test-Path -LiteralPath $tree) {
            & git -C $repo worktree remove --force $tree 2>$null | Out-Null
            Remove-Item -LiteralPath $tree -Recurse -Force -ErrorAction SilentlyContinue
        }
        & git -C $repo worktree prune 2>$null | Out-Null
        Remove-Item -LiteralPath $a, $b -ErrorAction SilentlyContinue
    }
}

if (-not $verifiedAarSha) {
    Invoke-GomobileBind $target
}
$sha = Get-Sha256 $target
if ($verifiedAarSha -and $sha -ne $verifiedAarSha) {
    throw "published AAR changed after reproducibility verification: $sha != $verifiedAarSha"
}
$manifest = [ordered]@{
    version    = 1
    sha256     = $sha
    go         = $toolchain["GO_VERSION"]
    gomobile   = $toolchain["GOMOBILE_VERSION"]
    androidApi = $AndroidApi
    sdk        = $toolchain["ANDROID_SDK"]
    ndk        = $toolchain["ANDROID_NDK"]
    jdkMajor   = $jdkMajorActual
    commit     = $commit
    sourceDateEpoch = $sourceDateEpoch
    targets    = @("android/arm64", "android/amd64")
}
$manifestPath = Join-Path $libs "core.aar.manifest.json"
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Set-Content -LiteralPath (Join-Path $libs "core.aar.sha256") -Value $sha -NoNewline

Write-Host "core.aar generated at $target (sha256 $sha)"
