# release-gate.ps1: ANDROID-P2-13 release gate.
#
# Runs unit tests for both variants, lintRelease and assembleRelease, then checks:
#   - core.aar provenance manifest against the actual hash (P3-05);
#   - the release APK ships exactly the declared ABIs and libgojni.so;
#   - the merged release manifest exports only the expected components.
# Device instrumentation (DownloadRecoveryInstrumentationTest, TunnelServiceInstrumentationTest,
# KeystoreSecretProtectorInstrumentationTest) is run separately with `adb shell am instrument`;
# it is not started here because CI runners have no device.

param(
    [switch]$SkipBuild
)
$ErrorActionPreference = "Stop"
$android = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
# Local runs rarely export the SDK path (CI always does), and Gradle then fails with "SDK location not found".
# Default to the standard per-user install, mirroring build-aar.ps1.
if (-not $env:ANDROID_HOME) {
    $env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA "Android\Sdk"
}
Push-Location $android
try {
    if (-not $SkipBuild) {
        # gradlew.bat is Windows-only; on Linux/macOS (CI) PowerShell would hand the .bat to xdg-open
        # and fail before Gradle even runs, so pick the POSIX wrapper there.
        $gradlew = if ($env:OS -eq "Windows_NT") { ".\gradlew.bat" } else { "./gradlew" }
        & $gradlew :app:testDebugUnitTest :app:testReleaseUnitTest :app:lintRelease :app:assembleRelease `
            "-Pvialync.requireAarManifest=true" --console=plain --stacktrace
        if ($LASTEXITCODE -ne 0) { throw "Gradle release gate failed" }
    }

    $aar = Join-Path $android "app\libs\core.aar"
    $manifest = Join-Path $android "app\libs\core.aar.manifest.json"
    if (-not (Test-Path $manifest)) { throw "core.aar manifest missing; run build-aar.ps1" }
    $expected = (Get-Content -Raw $manifest | ConvertFrom-Json).sha256
    $actual = (Get-FileHash -LiteralPath $aar -Algorithm SHA256).Hash.ToLower()
    if ($expected -ne $actual) { throw "core.aar hash mismatch: $actual != $expected" }

    $apk = Get-ChildItem (Join-Path $android "app\build\outputs\apk\release") -Filter "*.apk" |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $apk) { throw "release APK not found" }
    $libs = & jar tf $apk.FullName | Where-Object { $_ -like "lib/*" }
    $expectedAbis = @("arm64-v8a", "x86_64")
    $abis = $libs | ForEach-Object { ($_ -split '/')[1] } | Sort-Object -Unique
    $unexpectedAbis = $abis | Where-Object { $_ -notin $expectedAbis }
    if ($unexpectedAbis) { throw "APK ships unexpected ABIs: $($unexpectedAbis -join ',')" }
    foreach ($abi in $expectedAbis) {
        if ("lib/$abi/libgojni.so" -notin $libs) { throw "APK is missing lib/$abi/libgojni.so" }
    }
    $allowedLibs = @(
        "lib/arm64-v8a/libgojni.so", "lib/x86_64/libgojni.so",
        "lib/arm64-v8a/libandroidx.graphics.path.so",
        "lib/x86_64/libandroidx.graphics.path.so"
    )
    $extra = $libs | Where-Object { $_ -notin $allowedLibs }
    if ($extra) { throw "APK ships undeclared native libraries: $($extra -join ',')" }

    $merged = Join-Path $android "app\build\intermediates\merged_manifest\release\processReleaseMainManifest\AndroidManifest.xml"
    if (-not (Test-Path $merged)) { throw "merged release manifest not found" }
    [xml]$doc = Get-Content -Raw $merged
    $androidNs = "http://schemas.android.com/apk/res/android"
    $expectedExported = @(
        "com.vialync.android.MainActivity",
        "com.vialync.android.share.HandleShareActivity",
        "com.vialync.android.service.TunnelAuthService",
        "com.vialync.android.service.BootReceiver",
        # AndroidX baseline-profile installer: guarded by android.permission.DUMP, not app data.
        "androidx.profileinstaller.ProfileInstallReceiver"
    )
    $exported = @()
    foreach ($node in @($doc.manifest.application.activity) + @($doc.manifest.application.service) + @($doc.manifest.application.receiver)) {
        if ($null -eq $node) { continue }
        if ($node.GetAttribute("exported", $androidNs) -eq "true") {
            $exported += $node.GetAttribute("name", $androidNs)
        }
    }
    $unexpected = $exported | Where-Object { $_ -notin $expectedExported }
    if ($unexpected) { throw "unexpected exported components: $($unexpected -join ', ')" }

    Write-Host "release gate OK: apk=$($apk.Name) aar=$actual exported=$($exported -join ',')"
} finally {
    Pop-Location
}
