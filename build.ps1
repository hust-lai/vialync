# build.ps1 - 一键构建 vialync 所有目标平台二进制。
#
# 用法:
#   .\build.ps1            # 构建 Windows + Linux + macOS 全部二进制（agent 含 macOS）
#   .\build.ps1 -Platform windows   # 仅 Windows
#   .\build.ps1 -Platform linux     # 仅 Linux
#   .\build.ps1 -Platform darwin    # 仅 macOS（客户端 agent）
#   .\build.ps1 -Platform windows -Version 0.1.0   # 同时把版本号编译进 agent 二进制
#
# -Version 为空时二进制保留源码里的默认版本 0.0.1-dev（`vialync update` 会把它当开发构建，
# 拒绝自动替换成发布版）；打正式安装包时必须传入与安装器一致的版本号。
#
# 输出到 bin/ 目录:
#   bin/vialync.exe         Windows CLI/Agent
#   bin/relay.exe           Windows Relay(纯中继)
#   bin/vialync-cp.exe      Windows Control Plane(私有)
#   bin/vialync-linux-amd64 Linux Agent
#   bin/relay-linux-amd64   Linux Relay(纯中继)
#   bin/vialync-cp-linux-amd64 Linux Control Plane(私有)
#   bin/vialync-darwin-amd64  macOS Agent(Intel)
#   bin/vialync-darwin-arm64  macOS Agent(Apple Silicon / arm64)

param(
    [ValidateSet("all", "windows", "linux", "darwin")]
    [string]$Platform = "all",
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$binDir = Join-Path $root "bin"
# 服务端仓库与公开仓库同级: vialync-relay(纯中继) + vialync-server(CP/Web/网关)
$relayDir = Join-Path (Split-Path -Parent $root) "vialync-relay"
$serverDir = Join-Path (Split-Path -Parent $root) "vialync-server"
if (-not (Test-Path $relayDir)) {
    Write-Warning "未找到私有 relay 仓库: $relayDir — 将跳过 relay 目标"
}
if (-not (Test-Path $serverDir)) {
    Write-Warning "未找到私有 server 仓库: $serverDir — 将跳过 CP/gateway 目标"
}

# agent 二进制的链接参数。main.Version 只有 agent 的 cmd/vialync 有，因此只注入该模块；
# relay/cp/gateway 保持原样，避免对不存在的符号传 -X。
$agentLdflags = "-s -w"
if ($Version) {
    $agentLdflags += " -X main.Version=$Version"
}

if (-not (Test-Path $binDir)) {
    New-Item -ItemType Directory -Path $binDir | Out-Null
}

# 交叉编译到 Linux 时需要的环境变量(在 PowerShell 会话内生效,不污染全局)
# $goarch: amd64 / arm64 等
function Set-LinuxEnv($goarch) {
    $env:GOOS = "linux"
    $env:GOARCH = $goarch
    $env:CGO_ENABLED = "0"
}

# macOS 交叉编译(默认无 CGO),产物为客户端 Agent
function Set-DarwinEnv($goarch) {
    $env:GOOS = "darwin"
    $env:GOARCH = $goarch
    $env:CGO_ENABLED = "0"
}

function Set-WindowsEnv {
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    $env:CGO_ENABLED = "0"
}

function Build-Module($moduleDir, $cmdPath, $outFile, $ldflags = "-s -w") {
    Push-Location $moduleDir
    try {
        Write-Host "==> go build  $outFile" -ForegroundColor Cyan
        go build "-ldflags=$ldflags" -o $outFile $cmdPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "build failed: $outFile"
        }
        Write-Host "    OK: $outFile" -ForegroundColor Green
    }
    finally {
        Pop-Location
    }
}

# 各模块的命令入口目录不同(agent 和 relay 各为独立 go module)
# agent 模块:  cmd/vialync -> bin/vialync* (Linux 同时出 amd64/arm64)
function Build-Agent($goos, $goarch) {
    if ($goos -eq "linux") {
        Set-LinuxEnv $goarch
        $outName = "vialync-linux-$goarch"
    } elseif ($goos -eq "darwin") {
        Set-DarwinEnv $goarch
        $outName = "vialync-darwin-$goarch"
    } else {
        Set-WindowsEnv
        $outName = "vialync.exe"
        # 资源（图标/版本）是生成物，不提交；每次构建前按当前版本重新生成，避免沿用旧 .syso。
        $resVer = if ($Version) { $Version } else { "0.0.1-dev" }
        & (Join-Path $root "scripts/gen-winres.ps1") -Version $resVer | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "gen-winres.ps1 failed" }
    }
    Build-Module (Join-Path $root "agent") "./cmd/vialync" (Join-Path $binDir $outName) $agentLdflags
}

# Build-Relay 纯中继进程(cmd/relay)-> bin/relay* (Linux 同时出 amd64/arm64)
function Build-Relay($goos, $goarch) {
    if (-not (Test-Path $relayDir)) { return }
    if ($goos -eq "linux") {
        Set-LinuxEnv $goarch
        $outName = "relay-linux-$goarch"
    } else {
        Set-WindowsEnv
        $outName = "relay.exe"
    }
    Build-Module $relayDir "./cmd/relay" (Join-Path $binDir $outName)
}

# Build-Cp 独立控制面进程(cmd/vialync-cp)-> bin/vialync-cp* (控制面 + Web,私有;Linux 同时出 amd64/arm64)
function Build-Cp($goos, $goarch) {
    if (-not (Test-Path $serverDir)) { return }
    if ($goos -eq "linux") {
        Set-LinuxEnv $goarch
        $outName = "vialync-cp-linux-$goarch"
    } else {
        Set-WindowsEnv
        $outName = "vialync-cp.exe"
    }
    Build-Module $serverDir "./cmd/vialync-cp" (Join-Path $binDir $outName)
}

# Build-Gateway 独立控制面网关进程(cmd/gateway)-> bin/vialync-gateway* (纯 UDP/TCP 透传转发至海外 CP;部署在国内 Linux 机)
function Build-Gateway($goos, $goarch) {
    if (-not (Test-Path $serverDir)) { return }
    if ($goos -eq "linux") {
        Set-LinuxEnv $goarch
        $outName = "vialync-gateway-linux-$goarch"
    } else {
        Set-WindowsEnv
        $outName = "vialync-gateway.exe"
    }
    Build-Module $serverDir "./cmd/gateway" (Join-Path $binDir $outName)
}

Write-Host "vialync build script" -ForegroundColor Yellow
Write-Host "root: $root" -ForegroundColor Yellow
Write-Host ""

switch ($Platform) {
    "all" {
        Write-Host "[1/13] building Windows agent..." -ForegroundColor Yellow
        Build-Agent "windows"
        Write-Host "[2/13] building Linux agent (amd64)..." -ForegroundColor Yellow
        Build-Agent "linux" "amd64"
        Write-Host "[3/13] building Linux agent (arm64)..." -ForegroundColor Yellow
        Build-Agent "linux" "arm64"
        Write-Host "[4/13] building Windows relay..." -ForegroundColor Yellow
        Build-Relay "windows"
        Write-Host "[5/13] building Linux relay (amd64)..." -ForegroundColor Yellow
        Build-Relay "linux" "amd64"
        Write-Host "[6/13] building Linux relay (arm64)..." -ForegroundColor Yellow
        Build-Relay "linux" "arm64"
        Write-Host "[7/13] building Windows cp..." -ForegroundColor Yellow
        Build-Cp "windows"
        Write-Host "[8/13] building Linux cp (amd64)..." -ForegroundColor Yellow
        Build-Cp "linux" "amd64"
        Write-Host "[9/13] building Linux cp (arm64)..." -ForegroundColor Yellow
        Build-Cp "linux" "arm64"
        Write-Host "[10/13] building Windows gateway..." -ForegroundColor Yellow
        Build-Gateway "windows"
        Write-Host "[11/13] building Linux gateway (amd64)..." -ForegroundColor Yellow
        Build-Gateway "linux" "amd64"
        Write-Host "[12/13] building Linux gateway (arm64)..." -ForegroundColor Yellow
        Build-Gateway "linux" "arm64"
        Write-Host "[13/13] building macOS agent (amd64)..." -ForegroundColor Yellow
        Build-Agent "darwin" "amd64"
        Write-Host "[13/13] building macOS agent (arm64)..." -ForegroundColor Yellow
        Build-Agent "darwin" "arm64"
    }
    "windows" {
        Write-Host "[1/4] building Windows agent..." -ForegroundColor Yellow
        Build-Agent "windows"
        Write-Host "[2/4] building Windows relay..." -ForegroundColor Yellow
        Build-Relay "windows"
        Write-Host "[3/4] building Windows cp..." -ForegroundColor Yellow
        Build-Cp "windows"
        Write-Host "[4/4] building Windows gateway..." -ForegroundColor Yellow
        Build-Gateway "windows"
    }
    "linux" {
        Write-Host "[1/8] building Linux agent (amd64)..." -ForegroundColor Yellow
        Build-Agent "linux" "amd64"
        Write-Host "[2/8] building Linux agent (arm64)..." -ForegroundColor Yellow
        Build-Agent "linux" "arm64"
        Write-Host "[3/8] building Linux relay (amd64)..." -ForegroundColor Yellow
        Build-Relay "linux" "amd64"
        Write-Host "[4/8] building Linux relay (arm64)..." -ForegroundColor Yellow
        Build-Relay "linux" "arm64"
        Write-Host "[5/8] building Linux cp (amd64)..." -ForegroundColor Yellow
        Build-Cp "linux" "amd64"
        Write-Host "[6/8] building Linux cp (arm64)..." -ForegroundColor Yellow
        Build-Cp "linux" "arm64"
        Write-Host "[7/8] building Linux gateway (amd64)..." -ForegroundColor Yellow
        Build-Gateway "linux" "amd64"
        Write-Host "[8/8] building Linux gateway (arm64)..." -ForegroundColor Yellow
        Build-Gateway "linux" "arm64"
    }
    "darwin" {
        Write-Host "[1/2] building macOS agent (amd64)..." -ForegroundColor Yellow
        Build-Agent "darwin" "amd64"
        Write-Host "[2/2] building macOS agent (arm64)..." -ForegroundColor Yellow
        Build-Agent "darwin" "arm64"
    }
}

Write-Host ""
Write-Host "Done. Outputs:" -ForegroundColor Green
Get-ChildItem $binDir | Where-Object { $_.Name -match "vialync|relay|cp" } | ForEach-Object {
    Write-Host "  $($_.FullName)"
}
