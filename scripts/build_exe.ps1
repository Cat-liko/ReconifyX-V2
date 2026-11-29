#!/usr/bin/env pwsh
<#
.SYNOPSIS
    可复现打包：按 requirements.lock 装依赖 → PyInstaller 打包 → 写 dist\BUILD-INFO.txt。

.DESCRIPTION
    和 build_exe.bat 的分工（两个都保留，不要删旧的那个）：
      build_exe.bat —— “双击就完事”的最小步骤版：装最新 PyInstaller、直接打包，
                       适合本地快速迭代。它不保证可复现，也不留元数据。
      build_exe.ps1 —— 交付 / 回归用：严格按 requirements.lock 装版本，打完把
                       “这份 exe 是用什么配置打出来的”写进 dist\BUILD-INFO.txt，
                       并打印 SHA256 与字节数。

    为什么需要 BUILD-INFO.txt：
      单文件 exe 里没有任何可读的元数据（GitHub Release 的附件尤其如此）。三个月后
      拿到一个 exe，想问“它是哪个 commit、用哪套依赖打的、和手里另一个同名文件是不是
      同一个东西”—— 只有 SHA256 能回答“是不是同一个”，只有这份记录能回答“从什么
      打出来的”。lock 文件本身的 SHA256 也一起记：依赖清单改过而 exe 没重打，两个值
      对不上就能当场发现。

    为什么要 --clean：
      build/ 里残留的中间产物会让同一份源码打出不同的字节（Analysis 结果被复用）。
      这与“可复现”直接冲突，所以默认每次干净构建；确实要省时间时才用 -NoClean。

.PARAMETER Python
    用来打包的解释器，默认 python（PATH 上的那个）。指定绝对路径更可靠，例如
    -Python "D:\python\python.exe" —— 这台机器上仓库可能不在 PATH 解释器的环境里。

.PARAMETER SkipInstall
    跳过 `pip install -r requirements.lock`，只做“已安装版本 vs lock”的比对。
    用于离线环境或“我确定环境是对的，只想打包”。不一致仍然会警告并打印差异。

.PARAMETER Strict
    版本与 lock 不一致时直接失败，而不是只警告。CI / 交付流水线建议带上：
    只警告的话，日志里那几行很容易被下一个滚动条埋掉。

.PARAMETER NoClean
    不给 PyInstaller 传 --clean。仅在你明确知道自己在复用旧中间产物时用。

.EXAMPLE
    # 交付构建（严格模式）
    pwsh -File scripts\build_exe.ps1 -Python "D:\python\python.exe" -Strict

.EXAMPLE
    # 离线：已装好依赖，只打包并出元数据
    pwsh -File scripts\build_exe.ps1 -SkipInstall

.NOTES
    退出码：0 = 成功；1 = 装依赖 / 打包 / 校验任一步失败。
    产物：dist\ReconifyX.exe + dist\BUILD-INFO.txt。
    打完记得跑冒烟：pwsh -File scripts\smoke_exe.ps1
    需要 PowerShell 7（pwsh）：本文件是 UTF-8 无 BOM，Windows PowerShell 5.1 会按 ANSI
    读中文，输出与 BUILD-INFO 里的中文会乱码。
#>
[CmdletBinding()]
param(
    [string]$Python = "python",
    [switch]$SkipInstall,
    [switch]$Strict,
    [switch]$NoClean
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$LASTEXITCODE = 0
# 原生命令返回非 0 时不要抛异常：本脚本自己检查 $LASTEXITCODE 并给出更具体的错误。
$PSNativeCommandUseErrorActionPreference = $false

# ---------------------------------------------------------------------------
# 编码：构建日志和 BUILD-INFO.txt 里的中文必须是 UTF-8
# 子进程（pip / PyInstaller / python）的输出同理，见 app/core/console.py 的说明。
# ---------------------------------------------------------------------------
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try { [Console]::OutputEncoding = $utf8NoBom } catch { <# 无控制台句柄时忽略 #> }
try { $OutputEncoding = $utf8NoBom } catch { }
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Write-Ok([string]$Text) {
    Write-Host "  [OK] $Text" -ForegroundColor Green
}

function Write-Warn([string]$Text) {
    Write-Host "  [WARN] $Text" -ForegroundColor Yellow
}

function Write-Bad([string]$Text) {
    Write-Host "  [FAIL] $Text" -ForegroundColor Red
}

# 一次性把所有 lock 里的包名和“当前已装版本”都问出来。
# 为什么不用 `pip freeze` 逐行比：pip freeze 默认不打印 setuptools 这类引导包，
# 而我们的 lock 里恰好钉了 setuptools；用 importlib.metadata 问才拿得到真实版本。
$script:ProbeScript = @'
import json
import sys
from importlib.metadata import PackageNotFoundError, version

lock_path = sys.argv[1]

wanted = {}
with open(lock_path, encoding="utf-8") as fh:
    for raw in fh:
        # 行内 # 之后是注释（本 lock 用注释解释“为什么锁这个包”），先剥掉
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name, sep, ver = line.partition("==")
        if not sep:
            continue
        wanted[name.strip()] = ver.strip()

installed = {}
for name in wanted:
    try:
        installed[name] = version(name)
    except PackageNotFoundError:
        installed[name] = None

print(json.dumps({"wanted": wanted, "installed": installed}, ensure_ascii=False))
'@

function Get-LockMismatch {
    <#
        返回“已装版本 ≠ lock 版本”的清单（每条一句中文）。空清单 = 完全一致。
    #>
    param([string]$PythonExe, [string]$LockFile)

    $raw = & $PythonExe -c $script:ProbeScript $LockFile 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "读取已安装版本失败（python -c 退出码 $LASTEXITCODE）：`n$((($raw | ForEach-Object { $_.ToString() }) -join "`n"))"
    }
    $status = ((($raw | ForEach-Object { $_.ToString() }) -join "`n")) | ConvertFrom-Json

    $mismatch = New-Object System.Collections.Generic.List[string]
    foreach ($prop in $status.wanted.PSObject.Properties) {
        $name = $prop.Name
        $wantVersion = [string]$prop.Value
        # 用索引器取，而不是 `$status.installed.$name`：包名里带 '-' 时点号访问
        # 在 StrictMode 下会直接抛 PropertyNotFoundException。
        $haveProp = $status.installed.PSObject.Properties[$name]
        $haveVersion = if ($null -ne $haveProp) { [string]$haveProp.Value } else { "" }

        if ([string]::IsNullOrEmpty($haveVersion)) {
            $mismatch.Add("$name：未安装（lock 要求 $wantVersion）")
        }
        elseif ($haveVersion -ne $wantVersion) {
            $mismatch.Add("$name：已装 $haveVersion，lock 要求 $wantVersion")
        }
    }
    return $mismatch
}

function Show-LockStatus {
    param([string]$PythonExe, [string]$LockFile, [switch]$FailOnMismatch)

    # 必须用 @() 包住：PowerShell 会“展开”函数返回的集合，空 List 返回时变成 $null，
    # 而 StrictMode 下 $null.Count 会直接抛异常 —— 也就是说“环境完全正确”时反而炸。
    $mismatch = @(Get-LockMismatch -PythonExe $PythonExe -LockFile $LockFile)
    if ($mismatch.Count -eq 0) {
        Write-Ok "已安装版本与 requirements.lock 完全一致"
        return
    }

    $message = "已安装版本与 requirements.lock 不一致（$($mismatch.Count) 项）"
    if ($FailOnMismatch) {
        Write-Bad $message
    }
    else {
        Write-Warn $message
    }
    foreach ($line in $mismatch) { Write-Host "    - $line" }

    if ($FailOnMismatch) {
        throw "依赖版本与 lock 不一致，已按 -Strict 中止。先跑一次不带 -SkipInstall 的构建，或手动 pip install -r requirements.lock。"
    }
}

$script:RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$script:LockPath = Join-Path $script:RepoRoot "requirements.lock"
$script:SpecPath = Join-Path $script:RepoRoot "ReconifyX.spec"
$script:ConfigPath = Join-Path $script:RepoRoot "app\core\config.py"
$script:DistDir = Join-Path $script:RepoRoot "dist"
$script:ExePath = Join-Path $script:DistDir "ReconifyX.exe"
$script:InfoPath = Join-Path $script:DistDir "BUILD-INFO.txt"

try {
    Write-Host ""
    Write-Host "ReconifyX 可复现打包" -ForegroundColor Cyan
    Write-Host "  仓库      : $script:RepoRoot"
    Write-Host "  解释器    : $Python"
    $installNote = if ($SkipInstall) { "（-SkipInstall：只核对，不重装）" } else { "" }
    Write-Host "  依赖清单  : requirements.lock$installNote"

    # -----------------------------------------------------------------------
    Write-Step "检查输入"

    foreach ($required in @($script:LockPath, $script:SpecPath, $script:ConfigPath)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
            throw "缺少必需文件：$required"
        }
    }
    $pythonCommand = Get-Command $Python -ErrorAction SilentlyContinue
    if ($null -eq $pythonCommand) {
        throw "找不到 Python 解释器：$Python。用 -Python 指定绝对路径（这台机器上是 D:\python\python.exe）。"
    }
    Write-Ok "输入齐全（requirements.lock / ReconifyX.spec / app\core\config.py）"

    # lock 内容哈希：写进 BUILD-INFO，用来证明“这份 exe 对应的是这一版依赖清单”
    $lockHash = (Get-FileHash -LiteralPath $script:LockPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "  requirements.lock SHA256: $lockHash"

    # -----------------------------------------------------------------------
    # 为什么先核对再安装：安装会改环境，先把“装之前差在哪”留在日志里，
    # 出问题时能分清是“环境本来就不对”还是“这次装坏了”。
    Write-Step "核对已安装版本（安装之前）"
    # -SkipInstall 时这是**唯一**一次核对：此时 -Strict 必须立刻生效，
    # 否则“离线 + 严格”会变成只警告，与参数语义不符。
    Show-LockStatus -PythonExe $Python -LockFile $script:LockPath -FailOnMismatch:($SkipInstall -and $Strict)

    if (-not $SkipInstall) {
        Write-Step "按 requirements.lock 安装依赖"
        # 用绝对路径传 -r，避免依赖当前工作目录；pip 自己会解析传递依赖，
        # 但 lock 里每个包都已钉死，所以这次解析的结果是确定的。
        & $Python -m pip install -r $script:LockPath
        if ($LASTEXITCODE -ne 0) {
            throw "pip install -r requirements.lock 失败（退出码 $LASTEXITCODE）"
        }
        Write-Step "核对已安装版本（安装之后）"
        Show-LockStatus -PythonExe $Python -LockFile $script:LockPath -FailOnMismatch:$Strict
    }

    # -----------------------------------------------------------------------
    Write-Step "PyInstaller 打包"

    $pythonVersion = ((& $Python -c "import platform; print(platform.python_version())") -join "").Trim()
    if ($LASTEXITCODE -ne 0) { throw "读取 Python 版本失败（退出码 $LASTEXITCODE）" }

    $pyInstallerVersion = ((& $Python -m PyInstaller --version) -join "").Trim()
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller 不可用（退出码 $LASTEXITCODE）：先装依赖，或去掉 -SkipInstall" }
    Write-Host "  Python $pythonVersion / PyInstaller $pyInstallerVersion"

    $pyInstallerArgs = @("-m", "PyInstaller", "--noconfirm")
    if (-not $NoClean) { $pyInstallerArgs += "--clean" }
    $pyInstallerArgs += $script:SpecPath

    # 必须在仓库根目录执行：ReconifyX.spec 里的 datas 用相对路径（app/static），
    # 而 PyInstaller 的 build/ 与 dist/ 也默认相对当前工作目录。换目录就打到别处去了。
    Push-Location -LiteralPath $script:RepoRoot
    try {
        & $Python @pyInstallerArgs
        $buildExit = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    if ($buildExit -ne 0) {
        throw "PyInstaller 打包失败（退出码 $buildExit）"
    }

    # -----------------------------------------------------------------------
    Write-Step "校验产物并写元数据"

    if (-not (Test-Path -LiteralPath $script:ExePath -PathType Leaf)) {
        throw "打包命令成功了，但没有找到 $script:ExePath —— 检查 ReconifyX.spec 里的 name 是否被改过"
    }
    $exeItem = Get-Item -LiteralPath $script:ExePath
    $exeHash = (Get-FileHash -LiteralPath $script:ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $exeBytes = $exeItem.Length

    # VERSION 只从 app/core/config.py 现读，不在脚本里写死第二份。
    $configText = Get-Content -LiteralPath $script:ConfigPath -Raw -Encoding UTF8
    $versionMatch = [regex]::Match($configText, '(?m)^\s*VERSION\s*:[^=\r\n]*=\s*"([^"]+)"')
    if (-not $versionMatch.Success) {
        throw "无法从 app\core\config.py 解析出 VERSION（期望形如 VERSION: str = 1.1.1 的赋值）"
    }
    $version = $versionMatch.Groups[1].Value.Trim()

    # ISO 8601 带时区偏移（zzz → +13:00）。不用本地化的日期格式：那个值要跨机器读。
    $buildTime = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")

    # git 信息是“尽力而为”：没装 git 或不是 git 仓库时留 unavailable，不要因此失败。
    $gitHead = "unavailable"
    $gitDirty = "unknown"
    if ($null -ne (Get-Command git -ErrorAction SilentlyContinue)) {
        $head = & git -C $script:RepoRoot rev-parse --short HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $head) { $gitHead = (($head | ForEach-Object { $_.ToString() }) -join "").Trim() }
        $porcelain = & git -C $script:RepoRoot status --porcelain 2>$null
        if ($LASTEXITCODE -eq 0) { $gitDirty = if ($porcelain) { "true" } else { "false" } }
    }

    $info = @(
        "ReconifyX BUILD-INFO",
        "由 scripts/build_exe.ps1 自动生成，不要手改；分发前用 EXE_SHA256 核对文件。",
        "",
        "BUILD_TIME_ISO8601 = $buildTime",
        "VERSION = $version",
        "PYTHON_VERSION = $pythonVersion",
        "PYINSTALLER_VERSION = $pyInstallerVersion",
        "LOCK_FILE = requirements.lock",
        "LOCK_SHA256 = $lockHash",
        "SPEC_FILE = ReconifyX.spec",
        "EXE_FILE = dist\ReconifyX.exe",
        "EXE_BYTES = $exeBytes",
        "EXE_SHA256 = $exeHash",
        "GIT_HEAD = $gitHead",
        "GIT_DIRTY = $gitDirty"
    ) -join "`r`n"

    if (-not (Test-Path -LiteralPath $script:DistDir -PathType Container)) {
        New-Item -ItemType Directory -Path $script:DistDir | Out-Null
    }
    # 明确写 UTF-8 无 BOM：带 BOM 的文件让 grep / cut / 简单脚本的第一行匹配失败。
    [System.IO.File]::WriteAllText($script:InfoPath, $info + "`r`n", $utf8NoBom)

    Write-Ok "BUILD-INFO.txt 已写入：$script:InfoPath"

    # -----------------------------------------------------------------------
    Write-Host ""
    Write-Host "打包完成" -ForegroundColor Green
    Write-Host "  exe        : dist\ReconifyX.exe"
    Write-Host "  版本       : $version"
    Write-Host "  字节数     : $exeBytes"
    Write-Host "  SHA256     : $exeHash"
    Write-Host "  lock SHA256: $lockHash"
    Write-Host "  build info : dist\BUILD-INFO.txt"
    Write-Host ""
    Write-Host "  核对哈希：Get-FileHash -Algorithm SHA256 dist\ReconifyX.exe"
    Write-Host "  打包冒烟：pwsh -File scripts\smoke_exe.ps1"
    exit 0
}
catch {
    Write-Host ""
    Write-Bad $_.Exception.Message
    exit 1
}
