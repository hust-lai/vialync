# build-windows.ps1 - Windows 一键打包：先编译 Windows agent 二进制，再用 Inno Setup 打成安装包。
#
# 等价于手动依次执行：
#   .\build.ps1 -Platform windows -Version <ver>
#   .\scripts\build-installer.ps1 -Version <ver> [-InnoSetupPath <path>]
#
# 为什么需要两步：build-installer.ps1 只打包 bin\vialync.exe，并不编译 Go；必须先用
# build.ps1 编译出最新二进制，本脚本把这两步串起来，避免打成旧的 exe。
#
# 用法（在仓库根目录下执行）：
#   .\scripts\build-windows.ps1 -Version 0.1.0
#   .\scripts\build-windows.ps1 -Version 0.1.0 -InnoSetupPath C:\tools\InnoSetup\ISCC.exe
#
# 参数：
#   -Version        发布版本号(可带 -pre/-test);为空时交给 build-installer 处理(env 或 0.0.0)
#   -Platform       目标平台,默认 windows
#   -InnoSetupPath  ISCC.exe 完整路径,优先级最高;缺省走 build-installer 的自动探测/VIALYNC_ISCC_PATH
#
# 产物：bin\vialync-setup-<Version>-amd64.exe 及同名 .sha256

param(
    [string]$Version = "",
    [string]$Platform = "windows",
    [string]$InnoSetupPath = ""
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot | Split-Path -Parent   # scripts/.. = 仓库根

Push-Location $root
try {
    Write-Host "==> 1/2 build.ps1 -Platform $Platform" -ForegroundColor Cyan
    $buildArgs = @("-Platform", $Platform)
    if ($Version) { $buildArgs += @("-Version", $Version) }
    & "$root\build.ps1" @buildArgs
    if ($LASTEXITCODE -ne 0) {
        throw "build.ps1 failed (exit $LASTEXITCODE)"
    }

    Write-Host ""
    Write-Host "==> 2/2 build-installer.ps1" -ForegroundColor Cyan
    $installerArgs = @()
    if ($Version)         { $installerArgs += @("-Version", $Version) }
    if ($InnoSetupPath)   { $installerArgs += @("-InnoSetupPath", $InnoSetupPath) }
    & "$root\scripts\build-installer.ps1" @installerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "build-installer.ps1 failed (exit $LASTEXITCODE)"
    }
}
finally {
    Pop-Location
}