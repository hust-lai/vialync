# release-winget.ps1 - 按版本号自动生成/更新 winget manifest。
#
# 背景:.github/workflows/build.yml 已在推送 v* 标签时自动构建全平台并创建 GitHub Release,
# 但 winget manifest(3 个 YAML)每发一版都要手动改版本号 + SHA256。本脚本一键完成:
#   - 用版本号拼出固定的下载 URL(GitHub Release 的 vialync-windows-amd64.exe)
#   - 读取本地已构建的 vialync.exe 计算 SHA256
#   - 生成(覆盖)bin/winget-manifest/ 下三个 manifest 文件
#
# 用法:
#   .\release-winget.ps1 -Version 0.1.0 -Exe .\bin\vialync.exe
#   .\release-winget.ps1 -Version 0.1.0 -Exe .\bin\vialync.exe -Repo your-name/vialync
#
# 参数:
#   -Version  必填,发布版本号(不带 v,如 0.1.0);用于拼 URL 时会自动加 v 前缀
#   -Exe      本地已构建的 Windows amd64 exe 路径;缺省则 InstallerSha256 写占位符
#   -Repo     GitHub 仓库 owner/repo,默认 hust-lai/vialync
#   -Asset    下载资产文件名,默认 vialync-windows-amd64.exe(与 build.yml 一致)
#   -OutDir   输出目录,默认 bin/winget-manifest
#
# 生成后,把三个 YAML 拷到 winget-pkgs 仓库:
#   manifests/v/vi/vialync/<Version>/  再提 PR 到 microsoft/winget-pkgs。

param(
    [Parameter(Mandatory=$true)]
    [string]$Version,
    [string]$Exe = "",
    [string]$Repo = "hust-lai/vialync",
    [string]$Asset = "vialync-windows-amd64.exe",
    [string]$OutDir = "bin/winget-manifest"
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$manifestVersion = "1.6.0"

# 版本号规范:v{major.minor.patch}(不含 v;首字符要求是数字)
if ($Version -notmatch '^\d') {
    throw "版本号格式错误: $Version (应形如 0.1.0,不带 v)"
}
$outDir = Join-Path $root $OutDir
if (-not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir | Out-Null
}

# 固定下载 URL:winget 需要具体版本,不能用 latest
$installerUrl = "https://github.com/$Repo/releases/download/v${Version}/$Asset"

# 计算 SHA256
$sha = "<发布时填入 exe 的 SHA256，小写十六进制>"
$shaSource = "占位符(未提供 -Exe)"
if ($Exe -ne "") {
    if (-not (Test-Path $Exe)) {
        throw "未找到 exe: $Exe (请先构建,或用 -SkipSha 保留占位符)"
    }
    $fileHash = Get-FileHash -Algorithm SHA256 -Path $Exe
    $sha = $fileHash.Hash.ToLower()
    $shaSource = $Exe
}

Write-Host "==> 版本: v$Version" -ForegroundColor Cyan
Write-Host "==> 下载 URL: $installerUrl" -ForegroundColor Cyan
Write-Host "==> SHA256(来自 $shaSource): $sha" -ForegroundColor Cyan

$installerYaml = @"
# Winget 安装器 manifest(由 release-winget.ps1 生成,请勿手编)
PackageIdentifier: Vialync.vialync
PackageVersion: $Version
InstallerType: portable
Installers:
  - Architecture: x64
    InstallerUrl: $installerUrl
    InstallerSha256: $sha
    Commands:
      - vialync
ManifestType: installer
ManifestVersion: $manifestVersion
"@

$localeYaml = @"
# Winget 本地化(en-US) manifest(由 release-winget.ps1 生成)
PackageIdentifier: Vialync.vialync
PackageVersion: $Version
PackageLocale: en-US
Publisher: Vialync
PackageName: vialync
PackageUrl: https://vialync.cn
ShortDescription: Peer-to-peer remote SSH access client and background agent service.
Moniker: vialync
Tags:
  - ssh
  - remote
  - p2p
  - tunnel
  - relay
ManifestType: locale
ManifestVersion: $manifestVersion
"@

$versionYaml = @"
# Winget 版本 manifest(由 release-winget.ps1 生成)
PackageIdentifier: Vialync.vialync
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: $manifestVersion
"@

$outInstaller = Join-Path $outDir "Vialync.vialync.Installer.yaml"
$outLocale    = Join-Path $outDir "Vialync.vialync.Locale.en-US.yaml"
$outVersion   = Join-Path $outDir "Vialync.vialync.Version.yaml"

Set-Content -Path $outInstaller -Value $installerYaml -Encoding UTF8
Set-Content -Path $outLocale    -Value $localeYaml    -Encoding UTF8
Set-Content -Path $outVersion   -Value $versionYaml   -Encoding UTF8

Write-Host ""
Write-Host "已生成到 $outDir :" -ForegroundColor Green
Write-Host "  $outInstaller"
Write-Host "  $outLocale"
Write-Host "  $outVersion"
Write-Host ""
Write-Host "下一步: 拷贝到 winget-pkgs 仓库 manifests/v/vi/vialync/$Version/ 并提 PR。" -ForegroundColor Yellow