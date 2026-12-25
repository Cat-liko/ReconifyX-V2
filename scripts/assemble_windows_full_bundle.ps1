#!/usr/bin/env pwsh
<#
.SYNOPSIS
    组装 Windows x64 全量便携包：ReconifyX.exe + 18 个外部工具 + 运行库。

.DESCRIPTION
    ToolsRoot 是已经准备好的 `tools` 目录（含 bin、py310、py314、ruby、nmap、
    nuclei-templates、spiderfoot、whatweb）。本脚本只负责组装、实跑预检验证、
    写说明与压缩；工具本身的安装不在这里做。CI 使用固定版本、带 SHA-256 校验的
    toolchain 资产来得到 ToolsRoot，保证每次发布使用同一套已验证工具。

.PARAMETER ExePath
    PyInstaller 构建出的 dist\\ReconifyX.exe。

.PARAMETER ToolsRoot
    已验证的 tools 目录（放在解压包的 `ReconifyX-<version>-windows-x64-full/tools`）。

.PARAMETER OutputDir
    输出目录；会生成 `ReconifyX-<version>-windows-x64-full/` 目录和同名 .zip。

.PARAMETER SkipPreflight
    跳过在成品目录里真实执行 `ReconifyX.exe preflight --strict`（只应本地调试用）。

.PARAMETER SkipArchive
    只生成目录，不打 zip。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ExePath,
    [Parameter(Mandatory = $true)][string]$ToolsRoot,
    [Parameter(Mandatory = $true)][string]$OutputDir,
    [string]$Version = "",
    [string]$Commit = "",
    [string]$ToolchainTag = "",
    [string]$ToolchainSha256 = "",
    [switch]$SkipPreflight,
    [switch]$SkipArchive
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot

function Write-Step([string]$Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }
function Assert-File([string]$Path, [string]$What) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$What not found: $Path"
    }
}

$ExePath = (Resolve-Path -LiteralPath $ExePath).Path
$ToolsRoot = (Resolve-Path -LiteralPath $ToolsRoot).Path
Assert-File $ExePath "ReconifyX.exe"
if (-not (Test-Path -LiteralPath $ToolsRoot -PathType Container)) {
    throw "ToolsRoot is not a directory: $ToolsRoot"
}

if (-not $Version) {
    $versionMatch = Select-String -LiteralPath (Join-Path $repo "pyproject.toml") -Pattern '^version = "([^"]+)"$'
    if (-not $versionMatch) { throw "Could not read version from pyproject.toml; pass -Version." }
    $Version = $versionMatch.Matches[0].Groups[1].Value
}
if (-not $Commit) {
    try { $Commit = (& git -C $repo rev-parse --short HEAD 2>$null).Trim() } catch { $Commit = "unknown" }
    if (-not $Commit) { $Commit = "unknown" }
}

$required = @(
    "BUNDLED-TOOLS.json", "BUNDLED-TOOLS.md", "LICENSES", "go-build-info.txt",
    "bin", "py310", "py314", "ruby", "nmap", "nuclei-templates", "spiderfoot", "whatweb"
)
foreach ($item in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $ToolsRoot $item))) {
        throw "ToolsRoot is missing required item: $item"
    }
}

$OutputDir = [IO.Path]::GetFullPath($OutputDir)
$bundleName = "ReconifyX-$Version-windows-x64-full"
$stage = Join-Path $OutputDir $bundleName
$zipPath = Join-Path $OutputDir "$bundleName.zip"
$shaPath = "$zipPath.sha256"

Write-Step "Stage $bundleName"
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item -LiteralPath $ExePath -Destination (Join-Path $stage "ReconifyX.exe")

# robocopy 的 0–7 都是成功（1 表示复制了文件）。8+ 才是失败。
& robocopy $ToolsRoot (Join-Path $stage "tools") /E /NFL /NDL /NJH /NJS /NP /R:2 /W:1 | Out-Host
if ($LASTEXITCODE -ge 8) { throw "robocopy failed with exit code $LASTEXITCODE" }
$global:LASTEXITCODE = 0

foreach ($doc in @("README.md", "README.en.md", "CHANGELOG.md", "LICENSE", ".env.example")) {
    $src = Join-Path $repo $doc
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $stage $doc)
    }
}
Copy-Item -LiteralPath (Join-Path $repo "docs\THIRD-PARTY-NOTICES.md") -Destination (Join-Path $stage "THIRD-PARTY-NOTICES.md")

$exeHash = (Get-FileHash -LiteralPath (Join-Path $stage "ReconifyX.exe") -Algorithm SHA256).Hash
$exeSize = (Get-Item -LiteralPath (Join-Path $stage "ReconifyX.exe")).Length

$firstLines = @"
ReconifyX $Version — Windows x64 全量便携包
====================================================

这个包已经内置 18 个默认外部工具、Python 运行环境、Ruby 运行时、Nmap 数据
和 Nuclei 模板；不需要另外安装 Python / Go / Ruby，也不需要分别下载工具。

使用方法
--------
1. 将压缩包完整解压到一个可写目录（不要在压缩包里直接运行）。
2. 双击 ReconifyX.exe，或在该目录打开终端执行：
     ReconifyX.exe serve
     ReconifyX.exe preflight --strict
     ReconifyX.exe tools
3. 启动预检应显示 18/18 就绪。文件、报告与历史数据库会写到 exe 旁边的
   tools / res / data 目录。

说明
----
- 只支持 Windows x64。Linux 请用源码或 Docker；本 ZIP 不能直接在 Linux 运行。
- 本包默认包含 18 个工具；gowitness（默认关闭，需另下浏览器）和 sn1per
  （仅 Linux + root）不在默认清单，也没有打入本包。
- 所有工具仍是独立的第三方项目，版本/许可证/来源见 tools\BUNDLED-TOOLS.json、
  tools\LICENSES 与 THIRD-PARTY-NOTICES.md。
- 把整个文件夹换到别的目录/盘符仍然可以用；不要只拷贝 exe。
- 它仍只监听本机回环地址；对外提供 Web 服务或扫描前，请自行评估授权与暴露面。

校验
----
exe SHA-256: $exeHash
详细构建信息见 BUILD-INFO.txt；压缩包 SHA-256 在下载的 .sha256 文件或
Release 页面/发布说明里。
"@
[IO.File]::WriteAllText((Join-Path $stage "README-FIRST.txt"), $firstLines + "`r`n", (New-Object System.Text.UTF8Encoding($true)))

if (-not $SkipPreflight) {
    Write-Step "Verify the assembled directory (preflight --strict)"
    $env:PYTHONUTF8 = "1"
    Push-Location $stage
    try {
        & (Join-Path $stage "ReconifyX.exe") version
        if ($LASTEXITCODE -ne 0) { throw "ReconifyX.exe version failed ($LASTEXITCODE)" }
        & (Join-Path $stage "ReconifyX.exe") preflight --strict
        if ($LASTEXITCODE -ne 0) { throw "preflight --strict failed ($LASTEXITCODE): the full bundle is NOT ready" }
    } finally {
        Pop-Location
    }
    $verified = "ReconifyX.exe preflight --strict: exit 0 (18/18 ready)"
} else {
    $verified = "SKIPPED (-SkipPreflight); do not publish without running preflight"
}

# Never ship a preflight cache/history pointing at this build machine's path.
foreach ($runtimeDir in @("data", "res")) {
    $p = Join-Path $stage $runtimeDir
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
}

$info = @"
ReconifyX $Version — Windows x64 full bundle
built_utc: $([DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"))
source_commit: $Commit
exe: ReconifyX.exe
exe_bytes: $exeSize
exe_sha256: $exeHash
tool_count: 18
toolchain_tag: $ToolchainTag
toolchain_sha256: $ToolchainSha256
verification: $verified
contents: ReconifyX.exe + 18 external tools + embedded CPython 3.10 / 3.14 + Ruby + Nmap data + Nuclei templates
not_included: gowitness (off by default; large browser download), sn1per (Linux-only, root-only)
license: ReconifyX is AGPL-3.0; third-party tools keep their own licenses (THIRD-PARTY-NOTICES.md, tools/LICENSES)
"@
[IO.File]::WriteAllText((Join-Path $stage "BUILD-INFO.txt"), $info + "`r`n", (New-Object System.Text.UTF8Encoding($true)))

if ($SkipArchive) {
    Write-Host "`nStage ready: $stage"
    return
}

Write-Step "Create $bundleName.zip"
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
if (Test-Path -LiteralPath $shaPath) { Remove-Item -LiteralPath $shaPath -Force }

$sevenZipCandidates = @(
    (Get-Command 7z.exe, 7za.exe, 7z, 7za -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    (Join-Path $env:ProgramFiles "7-Zip\7z.exe")
)
$sevenZip = $sevenZipCandidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
if ($sevenZip) {
    Push-Location $OutputDir
    try {
        & $sevenZip a -tzip -mx=5 -mmt=on "$bundleName.zip" "$bundleName" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "7z failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "7z.exe not found; falling back to Compress-Archive (slower)."
    Compress-Archive -LiteralPath $stage -DestinationPath $zipPath -CompressionLevel Optimal
}

if (-not (Test-Path -LiteralPath $zipPath)) { throw "Zip was not created: $zipPath" }
$zipSize = (Get-Item -LiteralPath $zipPath).Length
if ($zipSize -ge 2147483648) { throw "Zip is >= 2 GiB; GitHub release assets cannot hold it: $zipSize bytes" }
$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText($shaPath, "$zipHash  $bundleName.zip`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "`nFull bundle: $zipPath"
Write-Host ("Size: {0:N1} MB ({1} bytes)" -f ($zipSize / 1MB), $zipSize)
Write-Host "SHA-256: $zipHash"
Write-Host "SHA file: $shaPath"
