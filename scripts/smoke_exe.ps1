#!/usr/bin/env pwsh
<#
.SYNOPSIS
    ReconifyX 打包产物冒烟 —— 只验证“源码里对、exe 里错”的那一类问题。

.DESCRIPTION
    单元测试跑在源码树上，看不见 PyInstaller 的裁剪结果：某个模块到底进没进 PYZ、
    datas 里声明的静态文件还在不在、hiddenimports 有没有覆盖“运行时按字符串选”的
    模块。1.1.0 → 1.1.1 之间踩过的真 bug 就属于这一类：app/services/sources/ 下的
    冗余源模块当时靠 pkgutil 自动发现，源码里跑得好好的，打进 PYZ 之后一个都没被
    包含 —— 单元测试全绿，而 exe 里 tools 显示“被动冗余源 0/12 在用”。

    所以这个脚本只问四个“只有成品才答得上来”的问题：

      1. `version` 打出来的版本号 == 源码里的 VERSION
         守的是：entrypoint、配置、冻结后的模块导入链真的连上了。
      2. `tools` 里“被动冗余源 N/13 在用”的 N == 5（且分母 == 13）
         守的是：13 个源模块确实被打进了 PYZ，且出厂启用的 5 个免 key 源
         （hackertarget / urlscan / wayback / rapiddns / subdomaincenter）按预期被选中。
         N=0 是“模块没被包含”的签名；分母变小则说明整个包都没进来。
      3. `--help` 退出码 0
         守的是：冻结后的 argparse 在打印帮助时不会因为编码/导入问题崩掉
         （见 app/core/console.py 里 `--help | more` 那段历史事故）。

    断言失败时会把**真实输出**整段贴出来，而不是只说一句“失败了” —— 下次排查的人
    应该能直接从 CI 日志里看到是哪一行不对，不必再本地重跑一次打包。

.PARAMETER ExePath
    要冒烟的 exe。相对路径按仓库根目录解析，默认 dist\ReconifyX.exe。
    脚本不负责打包：它只读已经生成好的那个文件。

.PARAMETER ConfigPath
    读 VERSION 的文件，默认 app\core\config.py。
    版本号只在这一处定义、脚本运行时现读 —— 不在这里硬编码第二次，否则改了版本
    却忘了改断言，冒烟会变成“永远通过”的装饰。

.PARAMETER ExpectedPassiveSources
    出厂默认启用的被动冗余源数量，默认 5。
    这个数字是产品事实（见交付说明：“被动冗余源 5/13 在用”）；只有当你真的增加/
    减少“免 key 且默认开”的源时才改它，并且要在同一次提交里说明原因。

.PARAMETER ExpectedPassiveTotal
    注册的被动源总数，默认 13。
    为什么要连分母一起断言：PyInstaller 漏打模块时分子会变 0，但“整个包都没进来”
    时分子和分母会一起变小（0/0）。只盯分子的断言会把后者放过去。

.EXAMPLE
    # 本地：先打包，再冒烟
    pwsh -File scripts\smoke_exe.ps1 -ExePath "dist\ReconifyX.exe"

.EXAMPLE
    # CI 里给绝对路径
    pwsh -NoProfile -File scripts\smoke_exe.ps1 -ExePath "D:\a\ReconifyX\dist\ReconifyX.exe"

.NOTES
    退出码：0 = 四条全过；1 = 有断言失败或脚本自身出错（哪一条见输出）。
    单条命令有 120 秒超时（Invoke-ReconifyX 的 -TimeoutSeconds）：一个"永远不返回"的
    失效模式必须有明确的结局，而不是占着流水线直到被外层 timeout-minutes 掐掉。
    本文件必须以 UTF-8（无 BOM）保存，仓库里按 .gitattributes 走 LF；因此请用
    PowerShell 7（pwsh）执行 —— Windows PowerShell 5.1 会按 ANSI 读中文，正则里的
    中文会变成乱码，断言必然失败。Makefile 与 CI 用的都是 pwsh。
#>
[CmdletBinding()]
param(
    [string]$ExePath = "dist\ReconifyX.exe",
    [string]$ConfigPath = "app\core\config.py",
    [int]$ExpectedPassiveSources = 5,
    [int]$ExpectedPassiveTotal = 13
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$LASTEXITCODE = 0

# ---------------------------------------------------------------------------
# 编码：中文在 CI 日志里要是人话，而不是乱码或 UnicodeEncodeError
#
# 两个方向都得管：
#   1) 子进程 → 本脚本：app/core/console.py 在“非终端”（管道 / 重定向 / CI 捕获）
#      时把 stdout 强制成 UTF-8。所以这里必须按 UTF-8 解码；用系统默认代码页解
#      会得到一串问号，正则也就永远匹配不到“被动冗余源”。
#   2) 本脚本 → Python 子进程：PYTHONUTF8 / PYTHONIOENCODING 让任何 locale 设置
#      都失效（CI 里还会再设一次，两处都保留：本地直接跑时也成立）。
# ---------------------------------------------------------------------------
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try { [Console]::OutputEncoding = $utf8NoBom } catch { <# 无控制台句柄（如被托管）时忽略 #> }
try { $OutputEncoding = $utf8NoBom } catch { }
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------

function Format-ExitCode($Result) {
    <# 把"超时"和"退出码 N"分开说：两者的排查方向完全不同。 #>
    if ($Result.TimedOut) { return "超时（已强制结束）" }
    return "退出码 $($Result.ExitCode)"
}

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Write-Ok([string]$Text) {
    Write-Host "  [PASS] $Text" -ForegroundColor Green
}

function Write-Bad([string]$Text) {
    Write-Host "  [FAIL] $Text" -ForegroundColor Red
}

function Show-ActualOutput {
    param([string]$Title, [string[]]$Lines)

    Write-Host "  ---- 实际输出：$Title（共 $($Lines.Count) 行）----"
    if ($Lines.Count -eq 0) {
        Write-Host "  | <空输出>"
    }
    else {
        foreach ($line in $Lines) { Write-Host "  | $line" }
    }
    Write-Host "  ---- 输出结束 ----"
}

function Invoke-ReconifyX {
    <#
        跑一次 exe，返回 { ExitCode, Lines, TimedOut }。

        为什么要自己管超时：本脚本的第一版是 `& $Exe @Arguments 2>&1`，没有超时。
        1.1.3 加 diff 子命令时忘了同步 launcher 的子命令表，于是
        `ReconifyX.exe diff --help` 被当成"双击" → **起了一个本地服务**，那条调用
        永远不返回，整个冒烟在 CI 上挂了 10 分钟才被杀掉。一个"永远不返回"的失效
        模式必须有明确的结局：超时 → 杀进程 → 报一条失败，而不是占着流水线。

        输出走临时文件而不是管道：管道在子进程还活着时会一直等 EOF；
        文件读不到就继续等，而我们可以在这之前就把进程杀掉。
    #>
    param([string]$Exe, [string[]]$Arguments, [int]$TimeoutSeconds = 120)

    $outFile = [System.IO.Path]::GetTempFileName()
    $errFile = [System.IO.Path]::GetTempFileName()
    $exitCode = -1
    $timedOut = $false

    try {
        $process = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -PassThru `
            -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        try {
            Wait-Process -Id $process.Id -Timeout $TimeoutSeconds -ErrorAction Stop
            $process.Refresh()
            $exitCode = [int]$process.ExitCode
        }
        catch {
            $timedOut = $true
            try { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue } catch { }
            try { $process.WaitForExit(5000) | Out-Null } catch { }
            $exitCode = -2
        }

        $lines = @()
        foreach ($file in @($outFile, $errFile)) {
            if (-not (Test-Path -LiteralPath $file)) { continue }
            $content = Get-Content -LiteralPath $file -Raw -Encoding UTF8
            if ([string]::IsNullOrEmpty($content)) { continue }
            $lines += @($content -split "`r?`n" | Where-Object { $_ -ne "" })
        }
        return [pscustomobject]@{ ExitCode = $exitCode; Lines = $lines; TimedOut = $timedOut }
    }
    finally {
        Remove-Item -LiteralPath $outFile, $errFile -ErrorAction SilentlyContinue
    }
}

$script:RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path

function Resolve-FromRepo([string]$Path) {
    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $script:RepoRoot $Path)
}

# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
$failures = New-Object System.Collections.Generic.List[string]

try {
    $exeFull = Resolve-FromRepo -Path $ExePath
    if (-not (Test-Path -LiteralPath $exeFull -PathType Leaf)) {
        throw "找不到要冒烟的 exe：$exeFull`n  先打包：python -m PyInstaller --noconfirm --clean ReconifyX.spec（或 pwsh -File scripts\build_exe.ps1）"
    }
    $exeFull = (Resolve-Path -LiteralPath $exeFull).Path
    $exeBytes = (Get-Item -LiteralPath $exeFull).Length

    $configFull = Resolve-FromRepo -Path $ConfigPath
    if (-not (Test-Path -LiteralPath $configFull -PathType Leaf)) {
        throw "找不到配置文件：$configFull（用 -ConfigPath 指定）"
    }
    $configText = Get-Content -LiteralPath $configFull -Raw -Encoding UTF8
    # 只认 `VERSION: ... = "x.y.z"` 这一行。多行模式 + 行首锚定，避免把别的地方
    # 出现的版本号（依赖版本注释等）误当成本项目版本。
    $versionMatch = [regex]::Match($configText, '(?m)^\s*VERSION\s*:[^=\r\n]*=\s*"([^"]+)"')
    if (-not $versionMatch.Success) {
        throw "无法从 $ConfigPath 解析出 VERSION：期望有一行形如 VERSION: str = 1.1.1 的带引号赋值。"
    }
    $expectedVersion = $versionMatch.Groups[1].Value.Trim()

    Write-Host ""
    Write-Host "ReconifyX 打包冒烟" -ForegroundColor Cyan
    Write-Host "  exe         : $exeFull"
    Write-Host "  大小        : $exeBytes 字节"
    Write-Host "  期望版本    : $expectedVersion（现读自 $ConfigPath，不硬编码）"
    Write-Host "  期望被动源  : $ExpectedPassiveSources/$ExpectedPassiveTotal 在用"

    # -----------------------------------------------------------------------
    # 1/3 version
    # -----------------------------------------------------------------------
    Write-Step "1/4 version —— 入口点真的连到了配置"

    $result = Invoke-ReconifyX -Exe $exeFull -Arguments @("version")
    $versionOk = $true
    if ($result.ExitCode -ne 0) {
        Write-Bad "$(Format-ExitCode $result)，期望 0"
        $versionOk = $false
    }
    # 按“完整的一段数字”匹配：否则 1.1.1 会被 1.1.10 这种版本号骗过去。
    $versionPattern = '(?<![\d.])' + [regex]::Escape($expectedVersion) + '(?![\d.])'
    $versionText = $result.Lines -join "`n"
    if ($versionText -notmatch $versionPattern) {
        Write-Bad "输出里没有出现版本号 $expectedVersion"
        $versionOk = $false
    }
    if (-not $versionOk) {
        Show-ActualOutput -Title "& $(Split-Path -Leaf $exeFull) version" -Lines $result.Lines
        $failures.Add("version 未通过：exe 的版本号与 $ConfigPath 里的 VERSION（$expectedVersion）对不上")
    }
    else {
        Write-Ok "version 输出包含 $expectedVersion"
        Write-Host "  | $($result.Lines[0])"
    }

    # -----------------------------------------------------------------------
    # 2/3 tools —— 打包完整性的守门人
    # -----------------------------------------------------------------------
    Write-Step "2/4 tools —— 被动冗余源模块真的被打进 PYZ 了"

    # --no-color：本脚本捕获输出时 isatty 本来就是 false，但显式传上，本地在真终端里
    # 直接跑（不经捕获）也不会往日志里混 ANSI 转义序列。
    $result = Invoke-ReconifyX -Exe $exeFull -Arguments @("tools", "--no-color")
    $toolsOk = $true
    if ($result.ExitCode -ne 0) {
        Write-Bad "退出码 $($result.ExitCode)，期望 0（非 0 时下面那行可能只是崩溃前的半截输出）"
        $toolsOk = $false
    }

    $toolsText = $result.Lines -join "`n"
    $passiveMatch = [regex]::Match($toolsText, '被动冗余源\s*(\d+)\s*/\s*(\d+)\s*在用')
    if (-not $passiveMatch.Success) {
        Write-Bad "输出里找不到『被动冗余源 N/M 在用』这一行"
        Write-Host "  提示：这一行由 reconifyx/cli.py 的 tools 输出。它整个不见了，通常意味着"
        Write-Host "        app.services.sources 在 exe 里没注册成功（或 tools 早期就崩了）。"
        $toolsOk = $false
    }
    else {
        Write-Host "  | $($passiveMatch.Value)"
        $ready = [int]$passiveMatch.Groups[1].Value
        $total = [int]$passiveMatch.Groups[2].Value

        if ($total -ne $ExpectedPassiveTotal) {
            Write-Bad "被动源总数是 $total，期望 $ExpectedPassiveTotal"
            Write-Host "  提示：分母变小说明源模块整批没进 PYZ（不是“某个源配错了”）。"
            $toolsOk = $false
        }
        if ($ready -ne $ExpectedPassiveSources) {
            Write-Bad "在用的被动源是 $ready，期望 $ExpectedPassiveSources"
            if ($ready -eq 0) {
                Write-Host "  提示：0 就是“模块没被包含进 PYZ”的签名 —— 检查 app/services/sources/"
                Write-Host "        是否仍是显式 import（pkgutil 自动发现在冻结包里扫不到），以及"
                Write-Host "        ReconifyX.spec 的 hiddenimports 是否需要补。"
            }
            $toolsOk = $false
        }
    }

    if (-not $toolsOk) {
        Show-ActualOutput -Title "& $(Split-Path -Leaf $exeFull) tools --no-color" -Lines $result.Lines
        $failures.Add("tools 未通过：期望『被动冗余源 $ExpectedPassiveSources/$ExpectedPassiveTotal 在用』，实际见上面输出")
    }
    else {
        Write-Ok "被动冗余源 $($passiveMatch.Groups[1].Value)/$($passiveMatch.Groups[2].Value) 在用，与出厂默认一致"
    }

    # -----------------------------------------------------------------------
    # 3/3 --help
    # -----------------------------------------------------------------------
    Write-Step "3/4 --help —— 冻结后的 argparse 打印帮助不会崩"

    $result = Invoke-ReconifyX -Exe $exeFull -Arguments @("--help")
    $helpOk = $true
    if ($result.ExitCode -ne 0) {
        Write-Bad "$(Format-ExitCode $result)，期望 0"
        $helpOk = $false
    }
    if ($result.Lines.Count -eq 0) {
        Write-Bad "退出码 0 但没有任何输出 —— argparse 的帮助没有打印出来"
        $helpOk = $false
    }
    if (-not $helpOk) {
        Show-ActualOutput -Title "& $(Split-Path -Leaf $exeFull) --help" -Lines $result.Lines
        $failures.Add("--help 未通过：期望退出码 0 且有输出")
    }
    else {
        Write-Ok "--help 退出码 0，输出 $($result.Lines.Count) 行"
    }

    # -----------------------------------------------------------------------
    # 4/4 diff --help —— 1.1.3 的监控子命令真的在成品里
    # -----------------------------------------------------------------------
    Write-Step "4/4 diff --help —— 监控子命令进了成品"

    $result = Invoke-ReconifyX -Exe $exeFull -Arguments @("diff", "--help")
    $diffOk = $true
    if ($result.ExitCode -ne 0) {
        Write-Bad "$(Format-ExitCode $result)，期望 0"
        $diffOk = $false
    }
    $diffText = $result.Lines -join "`n"
    if ($diffText -notmatch '--fail-on-new') {
        Write-Bad "diff 的帮助里没有 --fail-on-new"
        Write-Host "  提示：子命令丢了不会让单元测试变红（测试跑的是源码树），"
        Write-Host "        但成品里就没有『定时任务看变化』这条路了。"
        $diffOk = $false
    }
    if (-not $diffOk) {
        Show-ActualOutput -Title "& $(Split-Path -Leaf $exeFull) diff --help" -Lines $result.Lines
        $failures.Add("diff --help 未通过：期望退出码 0 且帮助里有 --fail-on-new")
    }
    else {
        Write-Ok "diff 子命令可用（含 --fail-on-new）"
    }

    # -----------------------------------------------------------------------
    # 汇总
    # -----------------------------------------------------------------------
    Write-Host ""
    if ($failures.Count -eq 0) {
        Write-Host "全部通过：这份 exe 可以进入分发流程。" -ForegroundColor Green
        exit 0
    }

    Write-Host "冒烟失败（$($failures.Count) 项）：" -ForegroundColor Red
    foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
    Write-Host ""
    Write-Host "每条失败的真实输出都已原样贴在上面 —— 排查时不用重跑一次打包。"
    exit 1
}
catch {
    Write-Host ""
    Write-Bad "冒烟脚本自身出错：$($_.Exception.Message)"
    exit 1
}
