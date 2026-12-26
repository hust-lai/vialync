# publish-release.ps1 - 一条命令完成 vialync 自建源发布：
#   构建 agent 全平台二进制 → 逐文件 .sha256 → checksums.txt(+签名) → latest.json → 上传到自建源 → 校验可达。
#
# 产物目录与 `vialync update` / install.sh 的约定完全一致（见 scripts/publish-release.sh、build.yml）：
#   <源根>/latest.json
#   <源根>/v<版本>/vialync-<os>-<arch>[.exe]
#                  … .sha256 / checksums.txt / checksums.txt.sig / install.sh / install.ps1
#   <源根>/install.sh(.gz) / install.ps1(.gz)   # 一行安装脚本，始终与本版本一致
#
# 用法（在仓库根目录执行）：
#   .\scripts\publish-release.ps1 v0.3.1                     # 全流程（全部 6 个平台 + install.sh）
#   .\scripts\publish-release.ps1 0.3.1 -SkipBuild           # 复用已构建的 dist/（只做清单+上传）
#   .\scripts\publish-release.ps1 v0.3.1 -NoUpload           # 只在本地产出 dist/，不推送
#   .\scripts\publish-release.ps1 v0.3.1 -DryRun             # 打印将要上传的内容，不做任何传输
#   .\scripts\publish-release.ps1 v0.3.1 -Platforms linux-amd64,windows-amd64
#   .\scripts\publish-release.ps1 v0.3.1 -PubKeyFile .\keys\update-public.b64   # 从文件读公钥注入二进制
#   .\scripts\publish-release.ps1 v0.3.1 -UpdatePubKey "<base64 公钥>"          # 直接给出公钥
#   .\scripts\publish-release.ps1 v0.3.1 -SignKeyFile .\keys\update-private.b64 # 签名私钥（也可用环境变量）
#   .\scripts\publish-release.ps1 v0.3.1                        # 默认已包含 Windows 安装器 setup.exe
#   .\scripts\publish-release.ps1 v0.3.1 -IncludeInstaller:$false   # 跳过安装器打包（未装 Inno Setup 时的逃生口）
#
# 默认发布目标（只需配置一次）：
#   下载源域名已有内置默认值 https://download.vialync.cn；发布目标（SSH 主机+目录）请写进本地文件
#   scripts/publish-release.local.ps1（已在 .gitignore 中，不会提交）：
#       $PublishTarget = "root@你的服务器:<Nginx web root 目录>"
#       $PublishUrl    = "https://download.vialync.cn"     # 可选，覆盖内置默认
#   更新公钥/签名私钥也可以写在这个文件里（一次性配置，之后发布不必再传参数）：
#       $PublishPubKeyFile  = "$PSScriptRoot\..\keys\update-public.b64"    # 公钥（base64，内嵌进二进制）
#       $PublishSignKeyFile = "$PSScriptRoot\..\keys\update-private.b64"   # 私钥（base64，签名 checksums.txt）
#   注意：路径必须是"域名对应的那个目录"（Nginx 的 root/alias），不是域名的名字。
#   不确定是哪个目录？在服务器上找已有的安装脚本即可，它就在 web root 里：
#       find /var/www /usr/share/nginx /srv /var/lib -maxdepth 4 -name install.sh 2>/dev/null
#   配置后直接 `.\scripts\publish-release.ps1 v0.3.1` 即可发布；换服务器时只改这一行。
#   临时覆盖（不改文件）：命令行 -Target/-Url，或环境变量 VIALYNC_PUBLISH_TARGET / VIALYNC_DOWNLOAD_URL。
#   优先级：命令行参数 > 环境变量 > 本地文件 > 内置默认值。
#
# 说明：
#   - 只有 agent（vialync）产物进入公开自建源；relay / CP / gateway 走私有渠道，不在此发布。
#   - 每个产物额外生成一份 <name>.gz 传输层压缩旁车（原文件保留；.gz 不进 checksums.txt / latest.json）。
#     要让省流量真正生效，需在下载源的 nginx 配置里加 `gzip_static on;`。
#     未配置也无害：客户端拿不到压缩版而已，功能与校验完全不受影响。
#     设计与扩展路径见项目设计文档《分发与传输压缩设计》。
#   - 若注入了公钥却没有签名私钥，脚本会报错退出（与 CI 的 N8 门禁一致）：否则客户端签名校验形同虚设。
#
# 更新公钥与签名私钥（Ed25519，base64 文本；首次用 `go run ./cmd/vialync-sign -gen` 生成，输出即为两行 base64）：
#   公钥（注入二进制，vialync update 用它验 checksums.txt.sig）——优先级从高到低：
#       -UpdatePubKey <base64>  >  -PubKeyFile <文件>  >  环境变量 VIALYNC_UPDATE_PUB_B64（作为 -UpdatePubKey 的默认值）
#       本地文件 $PublishPubKey / $PublishPubKeyFile 只在前面都没给时生效。
#   私钥（签名 checksums.txt）：
#       -SignKeyFile <文件>  >  本地文件 $PublishSignKeyFile  >  环境变量 VIALYNC_UPDATE_SIGN_KEY（可直接给 base64）。
#   公钥会在构建前校验格式（base64 解码后必须正好 32 字节）：错公钥会让所有客户端验签失败、更新永久 fail-closed。

param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Version,

    [string]$Target = "",
    [string]$Url = "",
    [string]$Dist = "dist",
    [string]$UpdatePubKey = $env:VIALYNC_UPDATE_PUB_B64,
    [string]$PubKeyFile = "",
    [string]$SignKeyFile = "",
    [string[]]$Platforms = @(),
    # 默认开启：只要本次构建包含 windows-amd64，就一并打包 Windows 安装器 setup.exe。想跳过传 -IncludeInstaller:$false。
    [switch]$IncludeInstaller = $true,
    [switch]$SkipBuild,
    [switch]$NoUpload,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot | Split-Path -Parent   # scripts/.. = 仓库根

# ===== 发布目标默认值 =====
# 下载源域名一般不变（换服务器时才改）。发布目标（SSH 主机+目录）不适合提交进仓库，放在下面这个
# 一次性本地文件里；该文件已在 .gitignore 中忽略。
# 优先级：命令行参数 > 环境变量 > 本地文件 > 内置默认值。
$DefaultDownloadUrl = "https://download.vialync.cn"
$PublishTarget = ""   # 本地文件可覆盖：$PublishTarget = "root@你的阿里云:/var/www/download"
$PublishUrl = ""      # 本地文件可覆盖：$PublishUrl    = "https://download.vialync.cn"
$PublishPubKey = ""   # 本地文件可覆盖：直接给 base64 公钥
$PublishPubKeyFile = ""    # 本地文件可覆盖：公钥文件路径（内容为 base64 公钥）
$PublishSignKeyFile = ""   # 本地文件可覆盖：签名私钥文件路径（内容为 base64 私钥）
$localCfg = Join-Path $PSScriptRoot "publish-release.local.ps1"
if (Test-Path $localCfg) { . $localCfg }

if (-not $Target) {
    if ($env:VIALYNC_PUBLISH_TARGET) { $Target = $env:VIALYNC_PUBLISH_TARGET }
    elseif ($PublishTarget) { $Target = $PublishTarget }
}
if (-not $Url) {
    if ($env:VIALYNC_DOWNLOAD_URL) { $Url = $env:VIALYNC_DOWNLOAD_URL }
    elseif ($PublishUrl) { $Url = $PublishUrl }
    else { $Url = $DefaultDownloadUrl }
}

# ===== 更新公钥 / 签名私钥 =====
# 公钥会被注入二进制，供 `vialync update` 验证 checksums.txt.sig；统一解析成 $UpdatePubKey（base64）。
# 优先级：-UpdatePubKey（环境变量 VIALYNC_UPDATE_PUB_B64 是其默认值）> -PubKeyFile > 本地文件。
if (-not $UpdatePubKey) {
    if ($PublishPubKey) { $UpdatePubKey = $PublishPubKey }
    elseif (-not $PubKeyFile) { $PubKeyFile = $PublishPubKeyFile }
}
if (-not $UpdatePubKey -and $PubKeyFile) {
    if (-not (Test-Path $PubKeyFile)) { throw "公钥文件不存在：$PubKeyFile" }
    $UpdatePubKey = ([System.IO.File]::ReadAllText((Resolve-Path $PubKeyFile))).Trim()
    if (-not $UpdatePubKey) { throw "公钥文件是空的：$PubKeyFile（内容应是 base64 Ed25519 公钥）" }
}
if (-not $SignKeyFile -and $PublishSignKeyFile) { $SignKeyFile = $PublishSignKeyFile }

if ($UpdatePubKey) {
    # 兼容 `vialync-sign -gen` 的输出行（public_key = <base64>）：只取等号右边的值。
    $UpdatePubKey = ($UpdatePubKey.Trim() -replace '^(?i)(public_key|VIALYNC_UPDATE_PUB_B64|PUB)\s*=\s*', '')
    try { $pkLen = [Convert]::FromBase64String($UpdatePubKey).Length }
    catch { throw "更新公钥不是合法的 base64：$UpdatePubKey`n  用 `go run ./cmd/vialync-sign -gen` 生成，取 public_key 那一行。" }
    if ($pkLen -ne 32) {
        throw "更新公钥解码后是 $pkLen 字节，Ed25519 公钥应为 32 字节。`n  请确认取的是 public_key 那一行（private_key 输出的是私钥种子，长度相同但用途相反）。"
    }
}

# ---- 版本规范化：0.3.1 与 v0.3.1 等价；tag 保留 v，目录名/资产路径用 v<semver> ----
$semver = $Version.Trim()
$semver = $semver -replace '^[vV]', ''
if ($semver -notmatch '^\d+\.\d+\.\d+') {
    throw "版本号格式应为 v<major>.<minor>.<patch>（可带 -rc/-beta 后缀），收到：$Version"
}
$tag = "v$semver"          # 注入二进制的版本，也是 latest.json 的 version
$verdir = "v$semver"       # 源目录子目录名
$distRoot = Join-Path $root $Dist
$outDir = Join-Path $distRoot $verdir

# 发布目标平台（与 .github/workflows/build.yml 的 agent 矩阵一致）。token 即资产名中的 arch 段
# （GOARCH=arm 为 32 位 ARM，发布名统一用 armv7，需 GOARM=7）。
$targets = @(
    @{ os = "linux"; arch = "amd64"; goarm = ""; token = "amd64"; ext = "" },
    @{ os = "linux"; arch = "arm64"; goarm = ""; token = "arm64"; ext = "" },
    @{ os = "linux"; arch = "arm"; goarm = "7"; token = "armv7"; ext = "" },
    @{ os = "darwin"; arch = "amd64"; goarm = ""; token = "amd64"; ext = "" },
    @{ os = "darwin"; arch = "arm64"; goarm = ""; token = "arm64"; ext = "" },
    @{ os = "windows"; arch = "amd64"; goarm = ""; token = "amd64"; ext = ".exe" }
)

# -Platforms：只发布指定平台，token 形如 <os>-<arch>（与产物名中段一致），如 linux-amd64,windows-amd64。
$targetName = { param($t) "$($t.os)-$($t.token)" }
if ($Platforms.Count -gt 0) {
    $valid = @($targets | ForEach-Object { & $targetName $_ })
    $want = @{}
    foreach ($p in $Platforms) {
        foreach ($piece in ($p -split ",")) {
            $n = $piece.Trim().ToLower()
            if ($n) { $want[$n] = $true }
        }
    }
    $unknown = @($want.Keys | Where-Object { $_ -notin $valid })
    if ($unknown.Count -gt 0) {
        throw "未知平台：$($unknown -join ', ')；可选：$($valid -join ', ')"
    }
    $filtered = @($targets | Where-Object { $want[(& $targetName $_)] })
    if ($filtered.Count -eq 0) { throw "-Platforms 过滤后没有可构建的目标" }
    $targets = $filtered
}

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg) { Write-Host "    OK: $msg" -ForegroundColor Green }

function Get-Sha256($path) {
    return (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLower()
}

# 用 .NET 的 GZipStream 生成 <path>.gz 旁车（仍保留原文件），避免依赖系统 gzip 命令（Windows 默认没有）。
# 服务端配 nginx `gzip_static on;` 后，只有"客户端声明接受 gzip"的请求才会拿到 .gz 并附带
# Content-Encoding: gzip；客户端（Go 的 update / curl --compressed）透明解压，因此校验和与签名
# 语义完全不变——它们始终针对未压缩的原始产物。
function Write-GzipFile($path) {
    $gz = "$path.gz"
    $in = [System.IO.File]::OpenRead($path)
    try {
        $out = [System.IO.File]::Create($gz)
        try {
            $gzs = New-Object System.IO.Compression.GZipStream($out, [System.IO.Compression.CompressionLevel]::Optimal)
            try { $in.CopyTo($gzs) } finally { $gzs.Dispose() }
        } finally { $out.Dispose() }
    } finally { $in.Dispose() }
    return $gz
}

# sha256sum 的文本格式：<hash>  <文件名>（update.go/install.sh 都取第一个字段）
function Write-Sha256File($path, $name) {
    $line = "$(Get-Sha256 $path)  $name`n"
    [System.IO.File]::WriteAllText("$path.sha256", $line)
}

Write-Host "vialync publish-release" -ForegroundColor Yellow
Write-Host "root   : $root"
Write-Host "version: $tag   (目录 $verdir)"
Write-Host ""

# ---- 1. 构建 ----
if (-not $SkipBuild) {
    Write-Step "构建 agent 二进制 -> $outDir"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null

    $ldflags = "-s -w -X main.Version=$tag"
    if ($UpdatePubKey) {
        Write-Host "    内嵌更新公钥：$UpdatePubKey" -ForegroundColor DarkGray
        $ldflags += " -X main.updatePubKeyB64=$UpdatePubKey"
    } else {
        Write-Host "    警告：未指定更新公钥，产物不内嵌更新公钥。版本化构建将 fail-closed（拒绝未签名更新）；仅开发构建允许未签名回落。" -ForegroundColor Yellow
        Write-Host "          指定方式：-PubKeyFile <文件> / -UpdatePubKey <base64> / VIALYNC_UPDATE_PUB_B64。" -ForegroundColor Yellow
    }

    Push-Location (Join-Path $root "agent")
    try {
        $env:CGO_ENABLED = "0"
        foreach ($t in $targets) {
            $env:GOOS = $t.os
            $env:GOARCH = $t.arch
            if ($t.goarm) { $env:GOARM = $t.goarm } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }
            if ($t.os -eq "windows") {
                # Windows 资源（图标/版本）是生成物，不提交；必须按本次版本号重新生成，
                # 否则会沿用旧 .syso（曾把 0.0.1-dev 打进发布物）或缺少资源。
                & (Join-Path $root "scripts/gen-winres.ps1") -Version $tag -Arch $t.arch
                if ($LASTEXITCODE -ne 0) { throw "gen-winres.ps1 失败：windows-$($t.arch)" }
            }
            $name = "vialync-$($t.os)-$($t.token)$($t.ext)"
            $outFile = Join-Path $outDir $name
            Write-Host "  - $name" -ForegroundColor DarkGray
            & go build -ldflags="$ldflags" -o $outFile ./cmd/vialync
            if ($LASTEXITCODE -ne 0) { throw "go build 失败：$name" }
        }
    }
    finally {
        Remove-Item Env:GOOS, Env:GOARCH, Env:GOARM -ErrorAction SilentlyContinue
        Pop-Location
    }

    # 安装器默认打包（见 -IncludeInstaller 默认值）：用现有 scripts/build-installer.ps1 打 Windows 安装器（需要 Inno Setup 6）。
    # 产物 vialync-setup-<版本>-amd64.exe 会被下面的扫描一并纳入 checksums.txt 与 latest.json（与 CI 行为一致）。
    # 本次没构建 windows-amd64 时（例如只发 -Platforms linux-amd64）自动跳过而非报错——"默认开启"不能把非 Windows 发布卡死。
    $builtInstaller = $false
    if ($IncludeInstaller) {
        $winExe = Join-Path $outDir "vialync-windows-amd64.exe"
        if (-not ($targets | Where-Object { $_.os -eq "windows" })) {
            Write-Host "    提示：本次未包含 windows-amd64，跳过安装器打包（-IncludeInstaller 默认开启；可用 -IncludeInstaller:`$false 静默跳过）。" -ForegroundColor Yellow
        } elseif (-not (Test-Path $winExe)) {
            Write-Host "    提示：未找到 windows-amd64 产物，跳过安装器打包。" -ForegroundColor Yellow
        } else {
            Write-Host "  - vialync-setup-$semver-amd64.exe（Inno Setup）" -ForegroundColor DarkGray
            & (Join-Path $root "scripts/build-installer.ps1") -Version $semver -Exe $winExe -OutDir $outDir
            if ($LASTEXITCODE -ne 0) {
                throw "build-installer.ps1 失败（需要 Inno Setup 6；winget install JRSoftware.InnoSetup）。`n  若本次不想打包安装器，传 -IncludeInstaller:`$false 重试。"
            }
            $builtInstaller = $true
        }
    }
    $okMsg = "已构建 $($targets.Count) 个二进制 + install.sh/install.ps1"
    if ($builtInstaller) { $okMsg += " + 安装器" }
    Write-Ok $okMsg
} else {
    Write-Step "跳过构建（-SkipBuild），复用 $outDir"
    if (-not (Test-Path $outDir)) { throw "目录不存在：$outDir（去掉 -SkipBuild 先构建）" }
    if ($IncludeInstaller) {
        Write-Host "    -SkipBuild 下不重新打包安装器；目录中已有的 vialync-setup-*.exe 仍会被发布。" -ForegroundColor Yellow
    }
    if ($UpdatePubKey) {
        Write-Host "    注意：-SkipBuild 复用已有二进制，本次指定的公钥不会注入；公钥只对本次重新构建的产物生效。" -ForegroundColor Yellow
    }
}

# install.sh / install.ps1 随源发布（与 CI 一致）：<base>/v<ver>/ 一份，源根再放一份供一行安装命令直接取用。
# 放在构建分支之外，-SkipBuild 复用 dist 时也会刷新为本仓库的最新脚本。
Copy-Item (Join-Path $root "scripts/install.sh") (Join-Path $outDir "install.sh") -Force
Copy-Item (Join-Path $root "scripts/install.ps1") (Join-Path $outDir "install.ps1") -Force
# AGENT-P1-08: pin the release public key into the shipped install scripts (pre-trusted, not fetched from the
# download channel). If no pubkey is configured the placeholder stays and the scripts refuse non-local installs.
if ($UpdatePubKey) {
    # 只替换赋值行：全局替换会一并改写 install.sh 里"仍是占位符吗"的判断（以及报错文案），
    # 使该判断变成"真实公钥 == 真实公钥"恒成立，从而拒绝所有联网安装。
    $p = Join-Path $outDir "install.sh"
    $text = [System.IO.File]::ReadAllText($p)
    $text = $text.Replace("RELEASE_PUB_KEY='@VIALYNC_RELEASE_PUBKEY@'", "RELEASE_PUB_KEY='$UpdatePubKey'")
    [System.IO.File]::WriteAllText($p, $text)
    Write-Host "    已向 install.sh 注入固定发布公钥" -ForegroundColor DarkGray
}
Write-Host ""

# ---- 2. 逐文件 .sha256 + checksums.txt ----
Write-Step "生成校验和"
# 排除 *.sha256 与 *.gz：前者是校验和文件本身；后者是下面生成的传输层压缩旁车。
# 排除 .gz 是必须的——用 -SkipBuild 复跑时，上一轮留下的 .gz 会被当成"产物"写进 checksums.txt/latest.json，
# 那样客户端校验的是压缩包、却拿去比对解压后的文件，必然失败。
$assets = Get-ChildItem -Path $outDir -File |
    Where-Object { ($_.Name -like "vialync-*" -or $_.Name -eq "install.sh" -or $_.Name -eq "install.ps1") -and $_.Name -notlike "*.sha256" -and $_.Name -notlike "*.gz" } |
    Sort-Object Name

if ($assets.Count -eq 0) { throw "$outDir 下没有可发布产物（vialync-* / install.sh / install.ps1）" }

# Per-file .sha256 sidecars (unsigned dev-build fallback + external consumers). The signed checksums.txt
# manifest (v1: header binding release + key_id, entries bind sha256 + name + size) is generated and signed
# by vialync-sign in the next step — the single source of truth for the manifest format.
foreach ($a in $assets) {
    Write-Sha256File $a.FullName $a.Name
}
Write-Ok "各自 .sha256（$($assets.Count) 项）"

# ---- 2.5 传输层压缩旁车（.gz）----
# 为每个产物多生成一份 <name>.gz（原文件保留）：服务端 nginx `gzip_static on;` 会把 .gz 发给声明接受
# gzip 的客户端，省掉约一半以上的出口流量（阿里云 EGRESS 按 GB 计费）。
# 关键：.gz 不进 checksums.txt / latest.json（那两者只描述原始产物），但必须随同上传，否则服务端无 .gz 可发。
Write-Step "生成传输层压缩旁车 (.gz)"
$gzFiles = @()
foreach ($a in $assets) { $gzFiles += Write-GzipFile $a.FullName }
$rawTotal = ($assets | Measure-Object -Property Length -Sum).Sum
$gzTotal = ($gzFiles | ForEach-Object { (Get-Item $_).Length } | Measure-Object -Sum).Sum
Write-Ok "$($gzFiles.Count) 个 .gz（$([math]::Round($rawTotal/1MB,1)) MiB → $([math]::Round($gzTotal/1MB,1)) MiB），校验和仍针对原始文件"

# ---- 3. 生成并签名 v1 校验清单 (P0-1① / AGENT-P1-08) ----
Write-Step "生成并签名 v1 校验清单"
$checksumsPath = Join-Path $outDir "checksums.txt"
$sigPath = Join-Path $outDir "checksums.txt.sig"
$altSigPath = Join-Path $outDir "checksums.txt.sig.alt"

$signKey = $env:VIALYNC_UPDATE_SIGN_KEY
$keyFile = $SignKeyFile
$tmpKey = $null
if (-not $keyFile -and $signKey) {
    $tmpKey = [System.IO.Path]::GetTempFileName()
    [System.IO.File]::WriteAllText($tmpKey, $signKey.Trim())
    $keyFile = $tmpKey
}
$prevKeyFile = $null
$tmpPrevKey = $null
if ($env:VIALYNC_UPDATE_SIGN_KEY_PREV) {
    $tmpPrevKey = [System.IO.Path]::GetTempFileName()
    [System.IO.File]::WriteAllText($tmpPrevKey, $env:VIALYNC_UPDATE_SIGN_KEY_PREV.Trim())
    $prevKeyFile = $tmpPrevKey
}

try {
    if ($keyFile) {
        Push-Location (Join-Path $root "agent")
        try {
            # -manifest builds checksums.txt (v1 header + sha256 + name + size) and signs it to <out>.sig;
            # -prev-key additionally writes <out>.sig.alt for key-rotation transitions.
            $signArgs = @("-manifest", "-release", $tag, "-key", $keyFile, "-dir", $outDir, "-out", $checksumsPath)
            if ($prevKeyFile) { $signArgs += @("-prev-key", $prevKeyFile) }
            & go run ./cmd/vialync-sign @signArgs
            if ($LASTEXITCODE -ne 0) { throw "vialync-sign -manifest 失败" }
        }
        finally { Pop-Location }
        if (-not (Test-Path $checksumsPath) -or -not (Test-Path $sigPath)) {
            throw "vialync-sign 未生成 checksums.txt / checksums.txt.sig"
        }
        Write-Ok "checksums.txt（v1：release/key_id 绑定 + 大小列）+ checksums.txt.sig"
        if ($prevKeyFile) {
            if (-not (Test-Path $altSigPath)) {
                throw "配置了 VIALYNC_UPDATE_SIGN_KEY_PREV，但未生成 checksums.txt.sig.alt；轮换签名必须双签"
            }
            Write-Ok "checksums.txt.sig.alt（过渡双签）"
        }
    } elseif ($UpdatePubKey) {
        # N8: 注入了公钥却没有签名 → 客户端签名防线休眠，直接失败（与 CI 门禁一致）。
        throw "已指定更新公钥（-UpdatePubKey / -PubKeyFile / VIALYNC_UPDATE_PUB_B64）但未提供签名私钥。`n" +
              "  请用 -SignKeyFile / VIALYNC_UPDATE_SIGN_KEY 提供私钥重新发布。"
    } else {
        # 签名体系未预置的停止gap：生成旧格式未签名 checksums.txt（无 header）。内嵌公钥的客户端会 fail-closed。
        $checksumLines = @()
        foreach ($a in $assets) { $checksumLines += "$(Get-Sha256 $a.FullName)  $($a.Name)" }
        [System.IO.File]::WriteAllText($checksumsPath, ($checksumLines -join "`n") + "`n")
        Write-Host "    未提供签名私钥，发布未签名清单（客户端回退到 .sha256 校验）。" -ForegroundColor Yellow
    }
}
finally {
    if ($tmpKey) { Remove-Item $tmpKey -ErrorAction SilentlyContinue }
    if ($tmpPrevKey) { Remove-Item $tmpPrevKey -ErrorAction SilentlyContinue }
}
Write-Host ""

# ---- 4. latest.json ----
Write-Step "生成 latest.json"
$manifest = [ordered]@{}
$manifest["version"] = $tag
$assetMap = [ordered]@{}
foreach ($a in $assets) {
    if ($a.Name -like "vialync-*") { $assetMap[$a.Name] = Get-Sha256 $a.FullName }
}
$manifest["assets"] = $assetMap
$manifest["checksums"] = "$verdir/checksums.txt"
if (Test-Path $sigPath) { $manifest["checksums_sig"] = "$verdir/checksums.txt.sig" }
if (Test-Path $altSigPath) { $manifest["checksums_sig_alt"] = "$verdir/checksums.txt.sig.alt" }
# AGENT-P1-08: expose the v1 manifest header's release + key_id so installers can cross-check the bound
# release and signing key id against their pre-trusted set before trusting any download.
if (Test-Path $checksumsPath) {
    $first = (Get-Content $checksumsPath -TotalCount 1)
    if ($first -match 'key_id=([0-9a-f]+)') { $manifest["checksums_key_id"] = $matches[1] }
    if ($first -match 'release=(\S+)') { $manifest["checksums_release"] = $matches[1] }
}

$latestPath = Join-Path $distRoot "latest.json"
$json = $manifest | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($latestPath, $json + "`n")
# Nginx gzip_static may serve an existing latest.json.gz to Go/PowerShell clients that accept gzip.
# It must be regenerated and uploaded together with latest.json, otherwise updates keep seeing the old version.
$latestGzPath = Write-GzipFile $latestPath
Write-Ok "latest.json + latest.json.gz（$($assetMap.Count) 个资产）"

# ---- 5. 上传 ----
Write-Host ""
Write-Step "发布到自建源"
$uploadedRemote = $false   # 仅"真的推到远端托管目录"时才做可达性校验
$uploadedNames = @()       # 本次上传的文件（相对源根的路径），供第 6 步逐个 HEAD 核对
if ($NoUpload) {
    Write-Host "    跳过上传（-NoUpload）。本地产物：$outDir 与 $latestPath" -ForegroundColor Yellow
} elseif (-not $Target) {
    Write-Host "    未配置发布目标，跳过上传。本地产物：$outDir 与 $latestPath" -ForegroundColor Yellow
    Write-Host "    一次性配置（之后直接跑本脚本即可上传；换服务器时只改这一行）：" -ForegroundColor Yellow
    Write-Host ("      " + '$PublishTarget = "root@你的服务器:<Nginx web root 目录>"') -ForegroundColor DarkGray
    Write-Host "    保存到（该文件已在 .gitignore 中）：$localCfg" -ForegroundColor DarkGray
} else {
    # 远端形如 user@host:/目录（或 host:/目录）；否则按本地目录处理
    $remoteMatch = [regex]::Match($Target, '^(?<host>[^:/\\]+):(?<path>.+)$')
    if ($remoteMatch.Success -and -not $Target.StartsWith("/") -and $Target -notmatch '^[A-Za-z]:[\\/]') {
        $rh = $remoteMatch.Groups["host"].Value
        $rp = $remoteMatch.Groups["path"].Value.TrimEnd("/")
        $remoteVerDir = "$rp/$verdir"
        # 逐文件 .sha256 旁车必须显式补进上传列表：$assets 在上面已排除 *.sha256，而 install.sh 的
        # 校验走的就是同源 <name>.sha256。此前漏传导致 install.sh 在「Verifying SHA256」阶段 404
        # （vialync update 因为优先用 checksums.txt，所以没暴露这个问题）。
        $shaFiles = @($assets | ForEach-Object { "$($_.FullName).sha256" }) |
            Where-Object { Test-Path $_ }
        $files = @($assets | ForEach-Object { $_.FullName }) + $gzFiles + $shaFiles + `
            @($checksumsPath, $sigPath) + @($altSigPath) |
            Where-Object { Test-Path $_ }
        # install.sh / install.ps1 同时放到源根：文档里的一行安装命令是
        # `curl -fsSL --compressed <url>/install.sh | sudo bash` 与 `irm <url>/install.ps1 | iex`，
        # 这要求根目录永远有与本版本一致的安装脚本（否则只能手工拷到 web root，容易忘、容易过期）。
        $rootFiles = @((Join-Path $outDir "install.sh"),
                       (Join-Path $outDir "install.sh.gz"),
                       (Join-Path $outDir "install.ps1"),
                       (Join-Path $outDir "install.ps1.gz")) |
            Where-Object { Test-Path $_ }

        if ($DryRun) {
            Write-Host "    [dry-run] ssh ${rh} mkdir -p $remoteVerDir"
            foreach ($f in $files) { Write-Host "    [dry-run] scp $f ${rh}:${remoteVerDir}/" }
            Write-Host "    [dry-run] scp $latestPath $latestGzPath ${rh}:${rp}/"
            foreach ($f in $rootFiles) { Write-Host "    [dry-run] scp $f ${rh}:${rp}/" }
        } else {
            & ssh $rh "mkdir -p '$remoteVerDir'" 2>&1
            if ($LASTEXITCODE -ne 0) { throw "ssh 创建目录失败：${rh}:$remoteVerDir" }
            & scp -q @files "${rh}:${remoteVerDir}/" 2>&1
            if ($LASTEXITCODE -ne 0) { throw "scp 上传产物失败：${rh}:${remoteVerDir}/" }
            & scp -q $latestPath $latestGzPath "${rh}:${rp}/" 2>&1
            if ($LASTEXITCODE -ne 0) { throw "scp 上传 latest.json/latest.json.gz 失败：${rh}:${rp}" }
            & scp -q @rootFiles "${rh}:${rp}/" 2>&1
            if ($LASTEXITCODE -ne 0) { throw "scp 上传 install.sh/install.ps1 失败：${rh}:${rp}/" }
            Write-Ok "已上传到 ${rh}:${rp}（$verdir 目录 + latest.json + install.sh + install.ps1）"
            $uploadedRemote = $true
            # 记录"本次上传到线上的相对路径"，第 6 步据此逐个 HEAD 核对。$files 落在 <vdir>/ 下，
            # $rootFiles 与 latest.json 落在源根。用实际上传文件名（而非硬编码清单）推导，才能保证
            # 以后上传列表增删文件时，校验自动跟着覆盖。
            $uploadedNames = @($files | ForEach-Object { "$verdir/$(Split-Path $_ -Leaf)" }) +
                @($rootFiles | ForEach-Object { Split-Path $_ -Leaf }) + @("latest.json", "latest.json.gz")
        }
    } else {
        $localRoot = $Target.TrimEnd("\", "/")
        $localVerDir = Join-Path $localRoot $verdir
        if ($DryRun) {
            Write-Host "    [dry-run] 复制 $outDir/* -> $localVerDir/"
            Write-Host "    [dry-run] 复制 $latestPath $latestGzPath -> $localRoot/"
            Write-Host "    [dry-run] 复制 install.sh[.gz] -> $localRoot/"
            Write-Host "    [dry-run] 复制 install.ps1[.gz] -> $localRoot/"
        } else {
            New-Item -ItemType Directory -Force -Path $localVerDir | Out-Null
            Copy-Item (Join-Path $outDir "*") $localVerDir -Recurse -Force
            Copy-Item $latestPath (Join-Path $localRoot "latest.json") -Force
            Copy-Item $latestGzPath (Join-Path $localRoot "latest.json.gz") -Force
            foreach ($n in @("install.sh", "install.sh.gz", "install.ps1", "install.ps1.gz")) {
                $p = Join-Path $outDir $n
                if (Test-Path $p) { Copy-Item $p $localRoot -Force }
            }
            Write-Ok "已复制到 $localRoot（$verdir 目录 + latest.json + install.sh + install.ps1）"
        }
    }
}

# ---- 6. 校验可达性 ----
Write-Host ""
if ($uploadedRemote -and $Url -and -not $DryRun) {
    $base = $Url.TrimEnd('/')
    Write-Step "校验 $base/latest.json"
    try {
        $live = Invoke-RestMethod -Uri "$base/latest.json" -TimeoutSec 30
        Write-Ok "线上版本：$($live.version)   资产：$(($live.assets.PSObject.Properties.Name) -join ', ')"
        if ($live.version -ne $tag) {
            Write-Host "    注意：线上 version=$($live.version) 与本次 $tag 不一致（可能是 CDN 缓存）。" -ForegroundColor Yellow
        }
    } catch {
        Write-Host "    校验失败（$($_.Exception.Message)）；请确认 HTTPS 与静态目录可访问。" -ForegroundColor Yellow
    }

    # 逐个 HEAD 核对本次上传的每个文件真的能取到。必须逐个查而不是抽查：上传链路上漏掉某个文件时
    # scp 依然返回 0（它只负责"传了什么"，不管"该传什么"），症状只会推迟到用户安装时以 404 暴露——
    # 逐文件 .sha256 缺失正是这样漏掉的（vialync update 优先用 checksums.txt，只有 install.sh 撞上）。
    Write-Step "逐个核对 $($uploadedNames.Count) 个文件可达"
    $missing = @()
    foreach ($rel in $uploadedNames) {
        $uri = "$base/$rel"
        $code = 0
        try {
            $code = [int](Invoke-WebRequest -Uri $uri -Method Head -TimeoutSec 30 -UseBasicParsing).StatusCode
        } catch {
            if ($_.Exception.Response) {
                try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
            }
        }
        if ($code -ne 200) {
            $shown = if ($code -gt 0) { $code } else { "unreachable" }
            $missing += "$uri  (HTTP $shown)"
        }
    }
    if ($missing.Count -gt 0) {
        Write-Host "    发布不完整：以下文件线上取不到，install.sh / vialync update 会失败——" -ForegroundColor Red
        foreach ($m in $missing) { Write-Host "      $m" -ForegroundColor Red }
        exit 1
    }
    Write-Ok "全部 $($uploadedNames.Count) 个文件可达"
}

Write-Host ""
Write-Host "完成。" -ForegroundColor Green
Write-Host "客户端使用该源："
if ($Url) {
    Write-Host "  内置默认源就是 $Url —— 客户端 vialync update 无需任何参数即可使用。" -ForegroundColor Green
    Write-Host "  一行安装（Linux/macOS）：curl -fsSL --compressed $($Url.TrimEnd('/'))/install.sh | sudo bash"
    Write-Host "  一行安装（Windows）   ：irm $($Url.TrimEnd('/'))/install.ps1 | iex"
    Write-Host "  覆盖方式：vialync update --base-url <url>，或在 config.yaml 写 update_base_url: <url>"
} else {
    Write-Host "  在设备 config.yaml 写 update_base_url: <你的域名>，或安装时 sudo bash install.sh --base-url <域名>"
}
