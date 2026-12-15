param(
    [string]$PluginDir = "",
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$CliPath = Join-Path (Join-Path $RepoRoot "bin") "remote-assist.mjs"

function Find-NodeExecutable {
    $candidates = New-Object System.Collections.Generic.List[string]
    $cmd = Get-Command node -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        $null = $candidates.Add($cmd.Source)
    }

    $commonPaths = @(
        (Join-Path $env:ProgramFiles "nodejs\node.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "nodejs\node.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\nodejs\node.exe")
    )
    foreach ($p in $commonPaths) {
        if ($p -and (Test-Path -LiteralPath $p) -and -not $candidates.Contains($p)) {
            $null = $candidates.Add($p)
        }
    }

    foreach ($exe in $candidates) {
        try {
            $ver = (& $exe -v 2>$null | Out-String).Trim()
            if ($ver -match '^v?(\d+)\.') {
                $major = [int]$Matches[1]
                return [PSCustomObject]@{
                    Found   = $true
                    Ok      = ($major -ge 20)
                    Path    = $exe
                    Version = $ver
                    Major   = $major
                }
            }
        } catch {
        }
    }

    return [PSCustomObject]@{
        Found   = $false
        Ok      = $false
        Path    = ""
        Version = ""
        Major   = 0
    }
}

function Find-PythonRuntime {
    $probes = @()
    if ($env:REMOTE_ASSIST_PYTHON) {
        $probes += ,@($env:REMOTE_ASSIST_PYTHON)
    }
    $probes += ,@("python")
    $probes += ,@("python3")
    $probes += ,@("py", "-3")

    $pyCheck = 'import sys; v=sys.version_info; print(v[0],v[1],v[2]) if v>=(3,10) else sys.exit(1)'

    foreach ($spec in $probes) {
        $cmdName = $spec[0]
        $resolved = Get-Command $cmdName -ErrorAction SilentlyContinue
        if (-not $resolved) {
            continue
        }
        $extra = @()
        if ($spec.Count -gt 1) {
            $extra = $spec[1..($spec.Count - 1)]
        }
        try {
            $out = (& $resolved.Source @extra -c $pyCheck 2>$null | Out-String).Trim()
            if ($LASTEXITCODE -eq 0 -and $out -match '^(\d+)\s+(\d+)\s+(\d+)$') {
                $verStr = "$($Matches[1]).$($Matches[2]).$($Matches[3])"
                $displayCmd = if ($extra.Count -gt 0) { "$($resolved.Source) $($extra -join ' ')" } else { $resolved.Source }
                return [PSCustomObject]@{
                    Ok      = $true
                    Command = $displayCmd
                    Version = $verStr
                }
            }
        } catch {
        }
    }

    return [PSCustomObject]@{
        Ok      = $false
        Command = ""
        Version = ""
    }
}

Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "  Remote MCP Assist v3.0 安装检测 (Windows)" -ForegroundColor Cyan
Write-Host "  Antigravity 专属 · 按需启动 · 绝不开机自启" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""

$nodeInfo = Find-NodeExecutable
if (-not $nodeInfo.Ok) {
    $curVer = if ($nodeInfo.Found) { $nodeInfo.Version } else { "未安装" }
    Write-Host "[ERR] 未检测到 Node.js >= 20（当前: $curVer）" -ForegroundColor Red
    Write-Host "  一键安装命令: winget install OpenJS.NodeJS.LTS" -ForegroundColor Yellow
    Write-Host "  安装完成后请重新打开 PowerShell 再运行本脚本。"
    exit 1
}
Write-Host "[OK] Node.js: $($nodeInfo.Version) ($($nodeInfo.Path))" -ForegroundColor Green

$pyInfo = Find-PythonRuntime
if ($pyInfo.Ok) {
    Write-Host "[OK] Python:  $($pyInfo.Version) ($($pyInfo.Command))" -ForegroundColor Green
} else {
    Write-Host "[WARN] 未检测到 Python >= 3.10（本地局域网直连需要 Python；仅连接自备服务器可继续）" -ForegroundColor Yellow
    Write-Host "  一键安装命令: winget install Python.Python.3.12" -ForegroundColor Yellow
}

Write-Host ""

if ($CheckOnly) {
    Write-Host "环境检测完成（-CheckOnly 模式，未启动交互向导）。"
    exit 0
}

if (-not (Test-Path -LiteralPath $CliPath)) {
    Write-Host "[ERR] 找不到 CLI 入口文件: $CliPath" -ForegroundColor Red
    exit 1
}

$cliArgs = @($CliPath, "setup")
if ($PluginDir) {
    $cliArgs += "--plugin-dir"
    $cliArgs += $PluginDir
}

& $nodeInfo.Path @cliArgs
exit $LASTEXITCODE
