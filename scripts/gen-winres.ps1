# 生成 Windows 资源（winres_windows_<arch>.syso）：图标、文件/产品版本、清单。
#
# 为什么必须有这一步：*.syso 被 .gitignore 忽略（它是生成物），干净 checkout 里不存在。
# 若构建前不生成，产物会缺少图标/版本信息；若沿用开发者机器上的旧 .syso，产物会带错误的
# 版本号（v0.0.63 就曾把 0.0.1-dev 打进发布物）。因此所有 Windows/amd64 构建（本地、CI、
# 发布）都必须先调用本脚本，并按本次版本号重新生成。
#
# go-winres 固定为 v0.3.3，保证同一输入产出同一 .syso（可复现构建）。
#
# 用法：
#   .\scripts\gen-winres.ps1 -Version 0.0.64
#   .\scripts\gen-winres.ps1 -Version 0.0.1-dev -Arch amd64

param(
    [Parameter(Mandatory)][string]$Version,
    [ValidateSet("amd64", "arm64", "386")]
    [string]$Arch = "amd64"
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot | Split-Path -Parent

# go-winres 需要纯数字的 4 段版本：去掉 v 前缀和 -rc/-dev 等后缀，不足补 .0
$num = ($Version.TrimStart('v') -split '-')[0]
$parts = @($num.Split('.'))
while ($parts.Count -lt 4) { $parts += '0' }
$quad = ($parts[0..3] -join '.')

Push-Location (Join-Path $root "agent/cmd/vialync")
try {
    Write-Host "==> go-winres $quad ($Arch)" -ForegroundColor Cyan
    & go run github.com/tc-hib/go-winres@v0.3.3 simply --arch $Arch --out winres --manifest cli `
        --product-name "vialync" --product-version $quad --file-version $quad `
        --file-description "vialync remote SSH agent" --original-filename vialync.exe `
        --icon ../../internal/agent/icon.ico
    if ($LASTEXITCODE -ne 0) {
        throw "go-winres 生成 Windows 资源失败（网络不可用时先 go install github.com/tc-hib/go-winres@v0.3.3）"
    }
}
finally {
    Pop-Location
}
