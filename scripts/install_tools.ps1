#!/usr/bin/env pwsh
<#
.SYNOPSIS
    为 ReconifyX 安装外部工具适配层依赖的 ASM 工具（Windows）。

.DESCRIPTION
    默认只装"被动路线"的工具 —— 它们不打目标，装完就能用，风险最低。
    主动路线（httpx / naabu / nmap / nuclei …）用 -Active 显式请求。

    Go 工具用 `go install` 装到 $env:USERPROFILE\go\bin，然后把那个目录写进
    ADAPTER_BIN_DIR 的提示里（不改系统 PATH，避免污染）。

.PARAMETER Active
    同时安装主动路线的工具。

.PARAMETER Only
    只装指定的工具（逗号分隔），例如 -Only subfinder,dnsx。

.PARAMETER DryRun
    只打印将要执行的命令，不真的装。

.EXAMPLE
    pwsh -File scripts\install_tools.ps1
    pwsh -File scripts\install_tools.ps1 -Active
    pwsh -File scripts\install_tools.ps1 -Only subfinder,amass -DryRun

.NOTES
    - 需要安装权限（部分工具走 winget）。
    - naabu / nmap 在 Windows 上需要 Npcap 才能做 raw socket 扫描；用 CONNECT 扫描则不需要。
    - Sn1per 只有 Linux 版，本脚本跳过。
#>
[CmdletBinding()]
param(
    [switch]$Active,
    [string]$Only = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Continue"

# 工具清单：名字 → 安装方式
#   go     go install <pkg>
#   pip    python -m pip install <pkg>
#   winget winget install <id>
#   zip    从 GitHub releases 下载（需要指定 repo）
$PassiveTools = [ordered]@{
    subfinder  = @{ kind = "go"; pkg = "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" }
    amass      = @{ kind = "go"; pkg = "github.com/owasp-amass/amass/v5/...@latest" }
    assetfinder= @{ kind = "go"; pkg = "github.com/tomnomnom/assetfinder@latest" }
    dnsx       = @{ kind = "go"; pkg = "github.com/projectdiscovery/dnsx/cmd/dnsx@latest" }
    tlsx       = @{ kind = "go"; pkg = "github.com/projectdiscovery/tlsx/cmd/tlsx@latest" }
    gau        = @{ kind = "go"; pkg = "github.com/lc/gau/v2/cmd/gau@latest" }
    theharvester = @{ kind = "pip"; pkg = "theHarvester" }
    findomain  = @{ kind = "zip"; repo = "findomain/findomain"; note = "Rust 预编译包，需手动解压到 PATH" }
    spiderfoot = @{ kind = "git"; repo = "https://github.com/smicallef/spiderfoot"; note = "克隆后 pip install -r requirements.txt" }
}

$ActiveTools = [ordered]@{
    httpx   = @{ kind = "go"; pkg = "github.com/projectdiscovery/httpx/cmd/httpx@latest" }
    naabu   = @{ kind = "go"; pkg = "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" }
    katana  = @{ kind = "go"; pkg = "github.com/projectdiscovery/katana/cmd/katana@latest" }
    nuclei  = @{ kind = "go"; pkg = "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" }
    subjack = @{ kind = "go"; pkg = "github.com/haccer/subjack@latest" }
    nmap    = @{ kind = "winget"; id = "Insecure.Nmap" }
    whatweb = @{ kind = "manual"; note = "Ruby 程序：https://github.com/urbanadventurer/WhatWeb" }
    wafw00f = @{ kind = "pip"; pkg = "wafw00f" }
    gowitness = @{ kind = "go"; pkg = "github.com/sensepost/gowitness@latest" }
}

function Write-Step([string]$text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Write-Dim([string]$text) { Write-Host "   $text" -ForegroundColor DarkGray }

function Invoke-Tool([string]$name, [hashtable]$spec) {
    switch ($spec.kind) {
        "go" {
            $cmd = "go install -v $($spec.pkg)"
            if ($DryRun) { Write-Dim "DRY: $cmd"; return }
            Write-Dim $cmd
            & go install -v $spec.pkg 2>&1 | ForEach-Object { Write-Dim $_ }
            if ($LASTEXITCODE -ne 0) { Write-Host "   ! $name 安装失败（go install 返回 $LASTEXITCODE）" -ForegroundColor Yellow }
        }
        "pip" {
            $cmd = "python -m pip install --upgrade $($spec.pkg)"
            if ($DryRun) { Write-Dim "DRY: $cmd"; return }
            Write-Dim $cmd
            & python -m pip install --upgrade --disable-pip-version-check $spec.pkg 2>&1 | ForEach-Object { Write-Dim $_ }
            if ($LASTEXITCODE -ne 0) { Write-Host "   ! $name 安装失败（pip 返回 $LASTEXITCODE；theHarvester 需要 Python >= 3.12）" -ForegroundColor Yellow }
        }
        "winget" {
            $cmd = "winget install --id $($spec.id) -e --accept-source-agreements --accept-package-agreements"
            if ($DryRun) { Write-Dim "DRY: $cmd"; return }
            Write-Dim $cmd
            & winget install --id $spec.id -e --accept-source-agreements --accept-package-agreements 2>&1 | ForEach-Object { Write-Dim $_ }
        }
        default {
            Write-Dim "$name 需要手动安装：$($spec.note)"
        }
    }
}

Write-Host "ReconifyX · 外部工具安装助手" -ForegroundColor Green
Write-Host "被动路线 = 不向目标发任何包；主动路线 = 直连目标主机（需要授权）。"

$wanted = $null
if ($Only) {
    $wanted = $Only.Split(",") | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ }
}

$list = [ordered]@{}
foreach ($k in $PassiveTools.Keys) { $list[$k] = $PassiveTools[$k] }
if ($Active) { foreach ($k in $ActiveTools.Keys) { $list[$k] = $ActiveTools[$k] } }

if ($wanted) {
    $filtered = [ordered]@{}
    foreach ($k in $list.Keys) { if ($wanted -contains $k) { $filtered[$k] = $list[$k] } }
    foreach ($k in $wanted) { if (-not $list.Contains($k)) { Write-Host "unknown tool: $k" -ForegroundColor Yellow } }
    $list = $filtered
}

Write-Step "环境检查"
$hasGo = [bool](Get-Command go -ErrorAction SilentlyContinue)
$goBin = Join-Path $env:USERPROFILE "go\bin"
Write-Dim "go        : $(if ($hasGo) { (go version) } else { '未安装（Go 工具会被跳过）' })"
Write-Dim "python    : $(if (Get-Command python -ErrorAction SilentlyContinue) { (python --version) } else { '未安装（pip 工具会被跳过）' })"
Write-Dim "go bin    : $goBin"

$goTools = @($list.Keys | Where-Object { $list[$_].kind -eq "go" })
if ($goTools.Count -gt 0 -and -not $hasGo) {
    Write-Host "`n  需要 Go 才能安装这些工具：$($goTools -join ', ')" -ForegroundColor Yellow
    Write-Host "  安装 Go：winget install GoLang.Go   或 https://go.dev/dl/" -ForegroundColor Yellow
}

Write-Step "开始安装"
foreach ($name in $list.Keys) {
    if ($list[$name].kind -eq "go" -and -not $hasGo) { Write-Dim "skip $name（缺 Go）"; continue }
    Invoke-Tool $name $list[$name]
}

Write-Step "下一步"
if (Test-Path $goBin) {
    Write-Dim "把 Go 的 bin 目录告诉 ReconifyX（二选一）："
    Write-Dim "  1) setx ADAPTER_BIN_DIR `"$goBin`"   然后重开终端"
    Write-Dim "  2) 在 .env 里写 ADAPTER_BIN_DIR=$goBin"
} else {
    Write-Dim "Go 工具会装到 $goBin（装完才会出现）"
}
Write-Dim ""
Write-Dim "验证："
Write-Dim "  reconifyx tools"
Write-Dim ""
Write-Dim "然后跑一次被动扫描（不打目标）："
Write-Dim "  reconifyx scan example.com"
Write-Host ""
