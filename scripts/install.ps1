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

Write-Host '正在安装（如出现 UAC 提示请选择“是”）…'
try {
    $p = Start-Process -FilePath $out `
        -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' `
        -Wait -PassThru
} catch {
    throw "安装程序未能启动：$($_.Exception.Message)"
}

if ($p.ExitCode -ne 0) {
    throw "安装程序退出码 $($p.ExitCode)。可重新运行本命令，或使用下载页的 setup.exe 手动安装。"
}

Remove-Item $out -Force -ErrorAction SilentlyContinue

# 静默安装会跳过安装器里的托盘步骤（[Run] 的托盘带 skipifsilent），这里由「当前、非提升的」
# PowerShell 会话拉起托盘，与交互安装后的效果一致；tray.pid 单实例守卫会避免重复启动。
# 必须走 tray-autostart 而不是直接 `tray`：后者是控制台子系统程序，Start-Process 会给它分配一个
# 控制台窗口，用户关掉那个窗口就等于杀掉托盘。tray-autostart 用 CREATE_NO_WINDOW 重启一次后立即退出，
# 托盘进程不挂在任何控制台上，与登录自启动（HKCU Run）完全一致。
$pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$exe = Join-Path $pf 'Vialync\vialync.exe'
if (Test-Path $exe) {
    try { Start-Process -FilePath $exe -ArgumentList 'tray-autostart' -WindowStyle Hidden | Out-Null } catch { }
}

Write-Host ''
Write-Host "vialync $verNum 安装完成。" -ForegroundColor Green
Write-Host '下一步（若提示找不到 vialync，请重新打开一个终端窗口）：'
Write-Host '  vialync login     # 登录账号'
Write-Host '  vialync devices   # 查看设备与在线状态'
