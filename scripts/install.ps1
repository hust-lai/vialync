#Requires -Version 5.1
<#
.SYNOPSIS
  vialync Windows 一行安装脚本。

.DESCRIPTION
  用法（普通 PowerShell 即可，安装器会自己触发 UAC）：

    irm https://download.vialync.cn/install.ps1 | iex

  流程：读取 latest.json → 下载 vialync-setup-<版本>-amd64.exe → 校验 SHA256 →
  静默运行安装器（/VERYSILENT）。安装器是标准 Windows 安装包，装完会出现在
  “设置 → 应用”，可从那里正常卸载；`vialync uninstall` 也会委托给同一个卸载器。

.PARAMETER BaseUrl
  发布源地址，默认 https://download.vialync.cn。
#>
param(
    [string]$BaseUrl = 'https://download.vialync.cn'
)

$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw '此脚本仅支持 Windows。Linux/macOS 请使用 install.sh。'
}

# Windows PowerShell 5.1 默认可能未启用 TLS 1.2。
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

# AGENT-P1-08: pinned Authenticode publisher / thumbprint. The release workflow replaces these
# placeholders at publish time (vars.VIALYNC_RELEASE_PUBLISHER / VIALYNC_RELEASE_CERT_THUMBPRINT). The
# downloaded setup.exe is verified against these BEFORE it is ever executed, so a compromised mirror
# cannot substitute the installer even if it also rewrites latest.json. While they stay the placeholder
# the default publisher ("Vialync") is still enforced, but formal releases should inject the real values.
#
# 过渡状态（2026-11）：项目暂无代码签名证书，安装器未做 Authenticode 签名。为了不阻断一行安装，
# NotSigned 时给出明确警告并继续；签名无效/被篡改（Invalid、HashMismatch 等）仍然中止。代价是首次
# 安装的完整性锚点退化为 HTTPS + 发布源；安装后的 `vialync update` 仍由内嵌 Ed25519 公钥校验签名
# 清单，不受影响。拿到证书后注入上面两个变量即恢复严格模式。
$ReleasePublisher = '@VIALYNC_RELEASE_PUBLISHER@'
$ReleaseCertThumbprint = '@VIALYNC_RELEASE_CERT_THUMBPRINT@'

function Test-ReleaseAuthenticode {
    param([Parameter(Mandatory)][string]$Path)
    $sig = Get-AuthenticodeSignature -FilePath $Path
    $status = [string]$sig.Status
    if ($status -eq 'NotSigned') {
        # 未签名：允许继续，但调用方必须给出警告（见下方调用处）。
        return @{ Ok = $true; Unsigned = $true }
    }
    if ($status -ne 'Valid') {
        return @{ Ok = $false; Reason = "Authenticode 签名无效（状态：$status）：$($sig.StatusMessage)" }
    }
    $cert = $sig.SignerCertificate
    if (-not $cert) { return @{ Ok = $false; Reason = 'Authenticode 签名缺少签名证书。' } }
    $wantPublisher = if ($ReleasePublisher -and $ReleasePublisher -ne '@VIALYNC_RELEASE_PUBLISHER@') { $ReleasePublisher } else { 'Vialync' }
    if ($cert.Subject -notlike "*$wantPublisher*") {
        return @{ Ok = $false; Reason = "Authenticode 签名者不匹配：期望发布者包含 '$wantPublisher'，实际证书主体为 '$($cert.Subject)'。" }
    }
    if ($ReleaseCertThumbprint -and $ReleaseCertThumbprint -ne '@VIALYNC_RELEASE_CERT_THUMBPRINT@') {
        if ($cert.Thumbprint -ne $ReleaseCertThumbprint) {
            return @{ Ok = $false; Reason = "Authenticode 证书指纹不匹配：期望 $ReleaseCertThumbprint，实际 $($cert.Thumbprint)。" }
        }
    }
    return @{ Ok = $true; Unsigned = $false }
}

$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($arch -eq 'ARM64') {
    throw '暂未提供 Windows ARM64 安装包；请在 x64 设备上安装，或等待后续版本。'
}
if ($arch -ne 'AMD64') {
    throw "不支持的 Windows 架构：$arch（当前仅提供 amd64）。"
}

Write-Host '正在读取最新版本信息…'
try {
    $latest = Invoke-RestMethod -Uri "$BaseUrl/latest.json" -UseBasicParsing
} catch {
    throw "无法读取 $BaseUrl/latest.json：$($_.Exception.Message)"
}

$verTag = [string]$latest.version
if (-not $verTag) { throw 'latest.json 中没有 version 字段。' }
$verNum = $verTag.TrimStart('v')
$asset = "vialync-setup-$verNum-amd64.exe"

$hashProp = $latest.assets.PSObject.Properties[$asset]
if (-not $hashProp -or -not $hashProp.Value) {
    throw "发布清单中没有 $asset，请稍后重试或使用下载页手动安装。"
}
$expected = ([string]$hashProp.Value).ToLowerInvariant()

$url = "$BaseUrl/$verTag/$asset"
$out = Join-Path $env:TEMP $asset

Write-Host "下载 vialync $verNum …"
try {
    Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing
} catch {
    throw "下载失败：$url（$($_.Exception.Message)）"
}

$actual = (Get-FileHash -Path $out -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) {
    Remove-Item $out -Force -ErrorAction SilentlyContinue
    throw "SHA256 校验失败：期望 $expected，实际 $actual。安装已中止。"
}

# AGENT-P1-08: verify the Authenticode signature BEFORE elevating/executing the installer. When the
# publisher/thumbprint are pinned, a mirror that swaps setup.exe for a differently-signed binary is
# rejected here. An unsigned installer is allowed through with a warning (see the transition note above);
# a broken/tampered signature is still fatal.
$auth = Test-ReleaseAuthenticode $out
if (-not $auth.Ok) {
    Remove-Item $out -Force -ErrorAction SilentlyContinue
    throw "$($auth.Reason) 安装已中止（安装包可能已损坏或被篡改）。"
}
if ($auth.Unsigned) {
    Write-Warning '安装包未做 Windows 代码签名（项目暂未购买代码签名证书）。完整性已通过 SHA256 校验，请确认下载来源为官方站点 https://download.vialync.cn。'
} else {
    Write-Host 'Authenticode 签名验证通过。'
}

function Get-InstallDiagnostics {
    param([string]$InstallDir)
    $parts = @()
    foreach ($logPath in @((Join-Path $InstallDir 'install.log'), (Join-Path $env:ProgramData 'Vialync\install-error.log'))) {
        if ($logPath -and (Test-Path $logPath)) {
            try {
                $content = Get-Content -Path $logPath -Raw -ErrorAction Stop
                if ($content) { $parts += "[$logPath]`n$content" }
            } catch { }
        }
    }
    if ($parts.Count -eq 0) { return '（未找到安装诊断日志 install.log / install-error.log）' }
    return ($parts -join "`n")
}

Write-Host '正在安装（如出现 UAC 提示请选择“是”）…'
try {
    $p = Start-Process -FilePath $out `
        -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' `
        -Wait -PassThru
} catch {
    throw "安装程序未能启动：$($_.Exception.Message)"
}

$pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$installDir = Join-Path $pf 'Vialync'
$exe = Join-Path $installDir 'vialync.exe'

if ($p.ExitCode -ne 0) {
    $diag = Get-InstallDiagnostics $installDir
    Remove-Item $out -Force -ErrorAction SilentlyContinue
    throw "安装程序未完成（退出码 $($p.ExitCode)），安装已中止并回滚。`n$diag`n请在管理员终端中重新运行本安装命令或手动运行下载的 setup.exe 重试。"
}

Remove-Item $out -Force -ErrorAction SilentlyContinue

# 装后自检：不信任 setup.exe 的退出码本身。即使旧版安装器忽略了内部 `vialync install` 的失败，
# 也必须在这里拦住，绝不能打印“安装完成”让用户去运行一个不存在的命令。
$failures = @()
if (-not (Test-Path $exe)) {
    $failures += "安装文件不存在：$exe"
}

$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$wantDir = $installDir.TrimEnd('\')
$pathOk = $false
foreach ($entry in ($machinePath -split ';')) {
    $entry = $entry.Trim().TrimEnd('\')
    if ($entry -and $entry.Equals($wantDir, [StringComparison]::OrdinalIgnoreCase)) {
        $pathOk = $true
        break
    }
}
if (-not $pathOk) {
    $failures += "机器级 PATH 未包含安装目录：$installDir"
}

$scProc = Start-Process -FilePath 'sc.exe' -ArgumentList 'query', 'vialyncd' -WindowStyle Hidden -Wait -PassThru
$svcOk = ($scProc.ExitCode -eq 0)
if (-not $svcOk) {
    $failures += '系统服务 vialyncd 未注册'
}

if ($failures.Count -gt 0) {
    $diag = Get-InstallDiagnostics $installDir
    throw ("vialync 安装未完成，检测到以下问题：`n  - " + ($failures -join "`n  - ") + "`n`n$diag`n`n" +
        "修复方法：以管理员身份打开 PowerShell，运行 `"$exe`" install 后重新执行 `vialync status`。")
}

# 刷新当前会话的 PATH，让用户在运行脚本的这同一个窗口里就能直接使用 vialync（无需重开窗口）。
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$env:Path = if ($userPath) { $machinePath.TrimEnd(';') + ';' + $userPath } else { $machinePath }

# 静默安装会跳过安装器里的托盘步骤（[Run] 的托盘带 skipifsilent），这里由「当前、非提升的」
# PowerShell 会话拉起托盘，与交互安装后的效果一致；tray.pid 单实例守卫会避免重复启动。
# 必须走 tray-autostart 而不是直接 `tray`：后者是控制台子系统程序，Start-Process 会给它分配一个
# 控制台窗口，用户关掉那个窗口就等于杀掉托盘。tray-autostart 用 CREATE_NO_WINDOW 重启一次后立即退出，
# 托盘进程不挂在任何控制台上，与登录自启动（HKCU Run）完全一致。
if (Test-Path $exe) {
    try { Start-Process -FilePath $exe -ArgumentList 'tray-autostart' -WindowStyle Hidden | Out-Null } catch { }
}

Write-Host ''
Write-Host "vialync $verNum 安装完成。" -ForegroundColor Green
Write-Host "安装位置：$exe（已加入机器级 PATH，并刷新当前窗口 PATH）"
Write-Host '下一步：'
Write-Host '  vialync login     # 登录账号'
Write-Host '  vialync devices   # 查看设备与在线状态'
Write-Host '提示：若在 Termius / VS Code 等内置终端中其他窗口仍提示找不到 vialync，是因为宿主进程缓存了旧环境变量，' -ForegroundColor Yellow
Write-Host '      需完全退出宿主程序（含托盘图标）后再重新打开。普通 PowerShell 新窗口无此问题。' -ForegroundColor Yellow
