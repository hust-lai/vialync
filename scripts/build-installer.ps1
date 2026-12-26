# build-installer.ps1 - 用 Inno Setup 制作 Windows 安装向导(setup.exe)。
#
# 背景: vialsync 现有 `vialync install` 已实现全部机器级安装(UAC/复制到 %ProgramData%\vialync/
# 机器级 PATH/vialyncd 服务),本脚本仅做"向导 + 薄壳调用",产出正式安装器。
#
# 用法:
#   .\scripts\build-installer.ps1 -Version 0.1.0
#   .\scripts\build-installer.ps1 -Version 0.1.0 -Exe .\bin\vialync.exe -OutDir .\bin
#
# 参数:
#   -Version  发布版本号(可带 -pre/-test,自动派生数值版本);默认取 env:VY_CURRENT_VERSION
#   -Exe      Windows amd64 agent exe 路径;默认 .\bin\vialync.exe
#   -OutDir   输出目录;默认 .\bin
#   -InnoSetupPath  ISCC.exe 完整路径(绿色版/自定义安装),优先级最高;缺省再读 env:VIALYNC_ISCC_PATH
#
# 依赖: Inno Setup 6(ISCC.exe)。未安装时给出 winget 安装指引并退出非 0。
# 产物: <OutDir>/vialync-setup-<Version>-amd64.exe 及同名 .sha256。

param(
    [string]$Version = "",
    [string]$Exe = "",
    [string]$OutDir = "",
    [string]$InnoSetupPath = "",
    # AGENT-P1-08: Authenticode code-signing. When -CertThumbprint (or VIALYNC_WINDOWS_CERT_THUMBPRINT)
    # is set, the cert must already be present in Cert:\CurrentUser\My or Cert:\LocalMachine\My; the core
    # EXE is signed before packaging and Inno signs setup.exe + unins000.exe. Any signing failure aborts
    # the build. When unset, signing is skipped (dev stopgap) unless -Formal is passed, in which case an
    # unsigned build is a release error. install.ps1 rejects unsigned setup.exe regardless.
    [string]$CertThumbprint = "",
    [string]$TimestampUrl = "",
    [switch]$Formal
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot | Split-Path -Parent   # ../(vialsync 根)
$binDir = Join-Path $root "bin"

# --- AGENT-P1-08 helpers: native exe invocation with deterministic quoting ---
# Windows PowerShell 5.1 mangles double-quotes when passing arguments via the & operator, which breaks
# ISCC's /S"name=..." value (it must reach ISCC verbatim). ProcessStartInfo.Arguments is passed through
# unchanged, so we build the full argument line ourselves and quote only what needs quoting.

# Wrap a native argument in double quotes if it contains whitespace. Windows paths cannot contain a
# double quote, so no inner-quote escaping is required for file paths; the /S argument is pre-formatted
# by the caller and passed verbatim (not through this function).
function Format-NativeArg([string]$a) {
    if ($a -match '\s') { return '"' + $a + '"' }
    return $a
}

# Run a native executable with a pre-built argument line; output inherits the current console.
function Invoke-Native {
    param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$ArgLine)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $ArgLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.WaitForExit()
    return $p.ExitCode
}

# Locate signtool.exe (Windows SDK). Returns $null if not found.
function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path $kits) {
        $found = Get-ChildItem -Path $kits -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

# --- 定位 Inno Setup 编译器 ISCC.exe ---
$iscc = $null
if ($InnoSetupPath) { $iscc = $InnoSetupPath }
elseif ($env:VIALYNC_ISCC_PATH) { $iscc = $env:VIALYNC_ISCC_PATH }
foreach ($cand in @(
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
        (Join-Path ${env:ProgramW6432} "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
    )) {
    if ($iscc) { break }
    if ($cand -and (Test-Path $cand)) { $iscc = $cand; break }
}
if (-not $iscc) {
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
}
if (-not $iscc -or -not (Test-Path $iscc)) {
    Write-Host "Inno Setup 6 not found." -ForegroundColor Red
    Write-Host "Install it (requires admin once):" -ForegroundColor Yellow
    Write-Host "  winget install JRSoftware.InnoSetup"
    Write-Host "Or point to a portable/green copy via -InnoSetupPath / VIALYNC_ISCC_PATH." -ForegroundColor Yellow
    exit 1
}
Write-Host "ISCC: $iscc" -ForegroundColor Cyan

# --- 版本号与二进制 ---
if (-not $Version) { $Version = $env:VY_CURRENT_VERSION }
if (-not $Version) {
    Write-Host "No -Version given and VY_CURRENT_VERSION is unset; using 0.0.0" -ForegroundColor Yellow
    $Version = "0.0.0"
}
# Inno 的 AppVersion 只接受数字 x.y.z;派生一个三位整数版本(忽略 -pre/-test 段)
$num = [regex]::Match($Version, '^\d+\.\d+\.\d+')
$numericVersion = if ($num.Success) { $num.Value } else { ($Version -replace '[^\d.]','') -replace '\.+','.' }
if ($numericVersion -notmatch '^\d+\.\d+\.\d+$') { $numericVersion = "0.0.0" }

if (-not $Exe) { $Exe = Join-Path $binDir "vialync.exe" }
$Exe = (Resolve-Path $Exe).Path
if (-not (Test-Path $Exe)) {
    Write-Host "vialync.exe not found: $Exe (build it first with .\build.ps1 -Platform windows)" -ForegroundColor Red
    exit 1
}

# 二进制自报版本必须与安装包标签一致。安装器的 AppVersion 只影响「设置-应用」里的显示，
# 而 `vialync version` 读的是编译进 exe 的 main.Version；两者不一致时会出现「设置里 0.0.16、
# vialync version 却是 0.0.1-dev」，并被 `vialync update` 当成开发构建拒绝自动升级。
$reportedVer = ""
try {
    $verOut = (& $Exe version 2>&1 | Out-String).Trim()
    $lastLine = ($verOut -split "\r?\n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
    if ($lastLine) { $reportedVer = ($lastLine.Trim() -split '\s+')[-1] }
}
catch { }
# 前导 v 不算差异：发布链用 tag（v0.0.37）注入二进制，而安装器用去掉 v 的 semver（0.0.37）。
$normReported = $reportedVer -replace '^[vV]', ''
$normWanted = $Version -replace '^[vV]', ''
if ($normReported -ne $normWanted) {
    Write-Host "Binary version mismatch: $Exe reports '$reportedVer', but -Version is '$Version'." -ForegroundColor Red
    Write-Host "Rebuild the exe with the same version first:" -ForegroundColor Yellow
    Write-Host "  .\build.ps1 -Platform windows -Version $Version" -ForegroundColor Yellow
    exit 1
}

# --- AGENT-P1-08: Authenticode code signing ---
# When a signing cert is configured (thumbprint present in the user/machine store), the core EXE is
# signed before Inno embeds it, and Inno signs setup.exe + unins000.exe via its SignTool directive. Any
# signing failure aborts the build. Without a cert, signing is skipped (dev stopgap) unless -Formal is
# passed, which makes an unsigned build a release error. install.ps1 rejects unsigned setup.exe, so a
# release shipped without a cert cannot be installed via the one-line installer (fail-closed by design).
$tsUrl = if ($TimestampUrl) { $TimestampUrl }
         elseif ($env:VIALYNC_WINDOWS_TS_URL) { $env:VIALYNC_WINDOWS_TS_URL }
         else { 'http://timestamp.digicert.com' }
$thumbprint = if ($CertThumbprint) { $CertThumbprint }
              elseif ($env:VIALYNC_WINDOWS_CERT_THUMBPRINT) { $env:VIALYNC_WINDOWS_CERT_THUMBPRINT }
              else { '' }

$script:doSign = $false
$script:signtoolExe = $null
if ($thumbprint) {
    $signtool = Find-SignTool
    if (-not $signtool) {
        Write-Host "VIALYNC_WINDOWS_CERT_THUMBPRINT 已配置，但找不到 signtool.exe（需 Windows SDK）。" -ForegroundColor Red
        exit 1
    }
    # Half-configured guard: a thumbprint with no actual cert in the store is a release error.
    $cert = Get-ChildItem "Cert:\CurrentUser\My\$thumbprint" -ErrorAction SilentlyContinue
    if (-not $cert) { $cert = Get-ChildItem "Cert:\LocalMachine\My\$thumbprint" -ErrorAction SilentlyContinue }
    if (-not $cert) {
        Write-Host "证书存储中不存在指纹为 $thumbprint 的代码签名证书；请先导入（CI 由 VIALYNC_WINDOWS_CERT_PFX_B64 导入）。" -ForegroundColor Red
        exit 1
    }
    $script:signtoolExe = $signtool
    Write-Host "SignTool: $signtool" -ForegroundColor Cyan
    Write-Host "Cert thumbprint: $thumbprint (subject: $($cert.Subject))" -ForegroundColor Cyan

    function Invoke-AuthenticodeSign {
        param([Parameter(Mandatory)][string]$Target)
        $sigArgs = @(
            'sign', '/sha1', $thumbprint, '/fd', 'sha256',
            '/tr', $tsUrl, '/td', 'sha256',
            '/d', 'Vialync', '/du', 'https://vialync.cn'
        )
        $argLine = (($sigArgs | ForEach-Object { Format-NativeArg $_ }) -join ' ') + ' ' + (Format-NativeArg $Target)
        $code = Invoke-Native $script:signtoolExe $argLine
        if ($code -ne 0) {
            Write-Host "Authenticode 签名失败: $Target (signtool exit $code)" -ForegroundColor Red
            exit $code
        }
        $verifyArgLine = 'verify /pa ' + (Format-NativeArg $Target)
        $vcode = Invoke-Native $script:signtoolExe $verifyArgLine
        if ($vcode -ne 0) {
            Write-Host "Authenticode verify /pa 失败: $Target" -ForegroundColor Red
            exit 1
        }
        Write-Host "  signed + verified: $Target" -ForegroundColor Green
    }

    Write-Host "==> Signing core EXE (Authenticode)" -ForegroundColor Yellow
    Invoke-AuthenticodeSign $Exe
    $script:doSign = $true
}
elseif ($Formal) {
    Write-Host "正式发布 (-Formal) 必须配置 Authenticode 代码签名证书（VIALYNC_WINDOWS_CERT_THUMBPRINT）。停止构建。" -ForegroundColor Red
    exit 1
}
else {
    Write-Host "未配置 Authenticode 签名证书；产出未签名安装器（仅本地开发允许；install.ps1 会拒绝未签名 setup.exe）。" -ForegroundColor Yellow
}

if (-not $OutDir) { $OutDir = $binDir }
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }

$issPath = Join-Path $root "scripts\windows\vialync.iss"
$rawOut = Join-Path $OutDir "vialync-setup"
$finalOut = Join-Path $OutDir "vialync-setup-$Version-amd64.exe"

Write-Host "==> Packaging Windows installer (v$Version)" -ForegroundColor Yellow
Write-Host "  exe:      $Exe" -ForegroundColor Cyan
Write-Host "  numeric:  $numericVersion (for AppVersion)" -ForegroundColor Cyan
Write-Host "  verName:  $Version (for display)" -ForegroundColor Cyan

# ISCC 会按 [Setup] OutputBaseFilename(vialync-setup) 生成到 /O 输出目录;
# 编译后改名为带版本号的最终名。AGENT-P1-08: when signing, pass /D"VIALYNC_USE_SIGNTOOL=1" so the
# conditional SignTool directive in vialync.iss is active, plus /S"vialynccode=..." so Inno signs
# setup.exe and unins000.exe. The /S value uses doubled quotes ("") around the signtool path, which
# Inno's parser turns into a literal quote; $f is Inno's placeholder for the file being signed.
# ProcessStartInfo.Arguments is used (not the & operator) so the verbatim /S string survives PS 5.1.
$isccParts = @(
    (Format-NativeArg "/DMyAppVersion=$numericVersion"),
    (Format-NativeArg "/DMyAppVerName=$Version"),
    (Format-NativeArg "/DMyAppExe=$Exe"),
    (Format-NativeArg "/O$OutDir")
)
if ($script:doSign) {
    $isccParts += '/DVIALYNC_USE_SIGNTOOL=1'
    $signCmd = '""' + $script:signtoolExe + '"" sign /sha1 ' + $thumbprint +
        ' /fd sha256 /tr ' + $tsUrl + ' /td sha256 /d Vialync /du https://vialync.cn $f'
    $isccParts += ('/S"vialynccode=' + $signCmd + '"')
}
$isccParts += (Format-NativeArg $issPath)
$isccCode = Invoke-Native $iscc ($isccParts -join ' ')
if ($isccCode -ne 0) {
    Write-Host "  ISCC failed with exit code $isccCode" -ForegroundColor Red
    exit $isccCode
}

# Inno 输出 <OutDir>/vialync-setup.exe → 改名为带版本号
$generated = Join-Path $OutDir "vialync-setup.exe"
if (-not (Test-Path $generated)) {
    Write-Host "  expected output not found: $generated" -ForegroundColor Red
    exit 1
}
Move-Item -Force $generated $finalOut

# 附带 SHA256(供 winget / 发布校验)
$hash = (Get-FileHash -Algorithm SHA256 -Path $finalOut).Hash.ToLower()
Set-Content -Path "$finalOut.sha256" -Value "$hash  $([IO.Path]::GetFileName($finalOut))" -Encoding ascii

# AGENT-P1-08: when signed, independently re-verify the final setup.exe (signtool verify /pa +
# thumbprint) so a silently-broken Inno signing step never ships an installer that install.ps1 would
# reject. This mirrors the check the CI job performs on the uploaded artifact.
if ($script:doSign) {
    Write-Host "==> Verifying setup.exe Authenticode signature" -ForegroundColor Yellow
    $vcode = Invoke-Native $script:signtoolExe ('verify /pa ' + (Format-NativeArg $finalOut))
    if ($vcode -ne 0) {
        Write-Host "setup.exe verify /pa 失败 (exit $vcode)。" -ForegroundColor Red
        exit 1
    }
    $sig = Get-AuthenticodeSignature -FilePath $finalOut
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        Write-Host "setup.exe 签名无效：$($sig.Status) — $($sig.StatusMessage)" -ForegroundColor Red
        exit 1
    }
    if ($sig.SignerCertificate -and $sig.SignerCertificate.Thumbprint -ne $thumbprint) {
        Write-Host "setup.exe 签名指纹不匹配：期望 $thumbprint，实际 $($sig.SignerCertificate.Thumbprint)。" -ForegroundColor Red
        exit 1
    }
    Write-Host "  setup.exe Authenticode OK: $($sig.SignerCertificate.Subject)" -ForegroundColor Green
}

Write-Host ""
Write-Host "Done:" -ForegroundColor Green
Write-Host "  $finalOut"
Write-Host "  $finalOut.sha256"
Write-Host "  SHA256: $hash" -ForegroundColor Cyan