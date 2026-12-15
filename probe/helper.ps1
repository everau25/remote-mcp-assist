# Native zero-dependency Windows PowerShell remote-assistance probe v3.0 (pro single console).
# Uses built-in .NET ClientWebSocket + async job engine (zero WinForms, zero external deps).
# Supports both `powershell -File helper.ps1` and `irm http(s)://.../go/<token> | iex`.

$ErrorActionPreference = 'Stop'

try {
    [Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
} catch {}
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try { [Console]::Title = '远程协助' } catch {}

# Enable TLS 1.2 (3072) and TLS 1.3 (12288) on Windows PowerShell 5.1 / .NET 4.x.
try {
    $proto = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
    try { $proto = $proto -bor 12288 } catch {}
    [System.Net.ServicePointManager]::SecurityProtocol = $proto
} catch {}

# Single-occurrence template placeholders substituted by relay GET /go/{token}.
$EMBEDDED_RELAY_WS_URL = '__RELAY_WS_URL__'
$EMBEDDED_INVITE_TOKEN = '__INVITE_TOKEN__'

$DEFAULT_WS_URL = ''
$DEFAULT_PING_INTERVAL = 25.0
$MAX_JOB_BUFFER_BYTES = 524288   # 512 KiB rolling tail buffer per stream
$DEFAULT_TAIL_BYTES = 65536      # 64 KiB default tail returned to relay
$MAX_TAIL_BYTES = 262144         # 256 KiB max tail returned to relay
$DONE_OUTPUT_CAP_BYTES = 262144  # 256 KiB per stream on sync completion
$DEFAULT_READ_BYTES = 131072     # 128 KiB
$MAX_READ_BYTES = 524288         # 512 KiB
$MAX_TRANSFER_BYTES = 20971520   # 20 MiB max chunked transfer
$MAX_CHUNK_BYTES = 1048576       # 1 MiB max raw chunk (~1.33 MiB base64 < 2 MiB WS frame)
$MAX_LIST_DIR_ENTRIES = 500
$DEFAULT_WAIT_SEC = 25.0
$MIN_WAIT_SEC = 1.0
$MAX_WAIT_SEC = 55.0
$DEFAULT_MAX_DURATION_SEC = 1800.0
$MIN_MAX_DURATION_SEC = 5.0
$MAX_MAX_DURATION_SEC = 7200.0
$FINISHED_JOB_TTL_SEC = 600.0    # 10 minutes retention
$MAX_WS_MESSAGE_BYTES = 4194304  # 4 MiB

$UTF8_NO_BOM = [System.Text.UTF8Encoding]::new($false, $false)

function Resolve-Placeholder {
    param([string]$Val)
    if ($null -eq $Val) { return '' }
    $s = $Val.Trim()
    if ($s.Length -ge 4 -and $s.StartsWith('__') -and $s.EndsWith('__')) {
        return ''
    }
    return $s
}

$embeddedUrl = Resolve-Placeholder $EMBEDDED_RELAY_WS_URL
$embeddedInvite = Resolve-Placeholder $EMBEDDED_INVITE_TOKEN

$wsBaseUrl = if ($env:RELAY_WS_URL -and $env:RELAY_WS_URL.Trim()) {
    $env:RELAY_WS_URL.Trim()
} elseif ($embeddedUrl) {
    $embeddedUrl
} else {
    $DEFAULT_WS_URL
}

$inviteToken = if ($env:RELAY_INVITE_TOKEN -and $env:RELAY_INVITE_TOKEN.Trim()) {
    $env:RELAY_INVITE_TOKEN.Trim()
} else {
    $embeddedInvite
}

$pingInterval = $DEFAULT_PING_INTERVAL
if ($env:RELAY_PING_INTERVAL -and $env:RELAY_PING_INTERVAL.Trim()) {
    $parsedEnvPing = 0.0
    if ([double]::TryParse($env:RELAY_PING_INTERVAL.Trim(), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedEnvPing) -and $parsedEnvPing -ge 1.0) {
        $pingInterval = $parsedEnvPing
    }
}

$noPause = $false
if (($env:REMOTE_ASSIST_NO_PAUSE -and $env:REMOTE_ASSIST_NO_PAUSE.Trim() -in @('1', 'true', 'yes')) -or
    ($env:REMOTE_ASSIST_NO_GUI -and $env:REMOTE_ASSIST_NO_GUI.Trim() -in @('1', 'true', 'yes'))) {
    $noPause = $true
}

$i = 0
while ($i -lt $args.Count) {
    $a = [string]$args[$i]
    if ($a -in @('-h', '-Help', '--help', '/?')) {
        [Console]::Out.WriteLine("Usage: powershell -NoProfile -ExecutionPolicy Bypass -File helper.ps1 [-Url URL] [-Invite TOKEN] [-NoPause] [-PingInterval SEC]")
        [Console]::Out.WriteLine("  -Url / --url                Relay WebSocket URL (required via -Url, `$env:RELAY_WS_URL, or relay template)")
        [Console]::Out.WriteLine("  -Invite / --invite          One-time invite token for initial WebSocket handshake")
        [Console]::Out.WriteLine("  -NoPause / --no-pause       Exit immediately on disconnect without waiting for keypress")
        [Console]::Out.WriteLine("  -PingInterval               Heartbeat JSON ping interval in seconds (default: $DEFAULT_PING_INTERVAL)")
        [Console]::Out.Flush()
        return
    } elseif ($a -in @('--url', '-Url', '-url')) {
        if ($i + 1 -ge $args.Count) { [Console]::Error.WriteLine("Missing value for $a"); exit 2 }
        $i++
        $wsBaseUrl = ([string]$args[$i]).Trim()
    } elseif ($a -like '--url=*') {
        $wsBaseUrl = $a.Substring(6).Trim()
    } elseif ($a -in @('--invite', '-Invite', '-invite')) {
        if ($i + 1 -ge $args.Count) { [Console]::Error.WriteLine("Missing value for $a"); exit 2 }
        $i++
        $inviteToken = ([string]$args[$i]).Trim()
    } elseif ($a -like '--invite=*') {
        $inviteToken = $a.Substring(9).Trim()
    } elseif ($a -in @('-NoPause', '--no-pause', '-nopause', '-NoGui', '--no-gui', '-nogui')) {
        $noPause = $true
    } elseif ($a -in @('--ping-interval', '-PingInterval', '-ping-interval')) {
        if ($i + 1 -ge $args.Count) { [Console]::Error.WriteLine("Missing value for $a"); exit 2 }
        $i++
        $val = 0.0
        if ([double]::TryParse([string]$args[$i], [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$val) -and $val -ge 1.0) {
            $pingInterval = $val
        }
    } elseif ($a -like '--ping-interval=*') {
        $val = 0.0
        if ([double]::TryParse($a.Substring(16), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$val) -and $val -ge 1.0) {
            $pingInterval = $val
        }
    }
    $i++
}

function Get-NowHms {
    return (Get-Date).ToString('HH:mm:ss')
}

function Test-InteractiveConsole {
    try {
        return (-not [Console]::IsOutputRedirected)
    } catch {
        return $false
    }
}

function Format-ShortPreview {
    param(
        [string]$Text,
        [int]$MaxLen = 68
    )
    if ($null -eq $Text) { return '' }
    $oneLine = (($Text -replace '[\r\n\t]+', ' ') -replace '\s{2,}', ' ').Trim()
    if ($oneLine.Length -le $MaxLen) { return $oneLine }
    return ($oneLine.Substring(0, $MaxLen - 3) + '...')
}

function Set-CompactConsoleWindow {
    param(
        [int]$Width = 78,
        [int]$Height = 24
    )
    try {
        if (-not (Test-InteractiveConsole)) { return }
        $raw = $Host.UI.RawUI
        $maxW = [Math]::Min($Width, $raw.MaxPhysicalWindowSize.Width)
        $maxH = [Math]::Min($Height, $raw.MaxPhysicalWindowSize.Height)
        if ($maxW -lt 52 -or $maxH -lt 16) { return }
        $curBuf = $raw.BufferSize
        $targetBufH = [Math]::Max($curBuf.Height, 300)
        if ($curBuf.Width -lt $maxW -or $curBuf.Height -lt $targetBufH) {
            $raw.BufferSize = New-Object System.Management.Automation.Host.Size(
                [Math]::Max($curBuf.Width, $maxW),
                $targetBufH
            )
        }
        $raw.WindowSize = New-Object System.Management.Automation.Host.Size($maxW, $maxH)
        $raw.BufferSize = New-Object System.Management.Automation.Host.Size($maxW, $targetBufH)
    } catch {}
}

function Write-PlainOrColorLine {
    param(
        [string]$Text,
        [string]$Color = 'Gray'
    )
    if (Test-InteractiveConsole) {
        try {
            Write-Host $Text -ForegroundColor $Color
            return
        } catch {}
    }
    try {
        [Console]::Out.WriteLine($Text)
        [Console]::Out.Flush()
    } catch {}
}

function Write-ProLog {
    param(
        [string]$Tag,
        [string]$TagColor,
        [string]$Message,
        [string]$MsgColor = 'Gray'
    )
    $ts = Get-NowHms
    if (Test-InteractiveConsole) {
        try {
            Write-Host -NoNewline "[$ts] " -ForegroundColor DarkGray
            Write-Host -NoNewline "[$Tag] " -ForegroundColor $TagColor
            Write-Host $Message -ForegroundColor $MsgColor
            return
        } catch {}
    }
    try {
        [Console]::Out.WriteLine("[$ts] [$Tag] $Message")
        [Console]::Out.Flush()
    } catch {}
}

function Show-ConnectedBanner {
    param(
        [string]$HostName,
        [bool]$IsAdmin,
        [bool]$SkipResizeAndClear
    )
    if (-not $SkipResizeAndClear -and (Test-InteractiveConsole)) {
        Set-CompactConsoleWindow -Width 78 -Height 24
        try { [Console]::Clear() } catch {}
    }
    $roleText = if ($IsAdmin) { '管理员' } else { '标准用户' }
    $rule = '=' * 70
    Write-PlainOrColorLine -Text $rule -Color 'DarkCyan'
    Write-PlainOrColorLine -Text '  远程协助 · 已连接' -Color 'Green'
    Write-PlainOrColorLine -Text '  保持窗口打开即可，结束点右上角 × 关闭' -Color 'Gray'
    Write-PlainOrColorLine -Text "  主机: $HostName  |  权限: $roleText  |  通道: TLS 加密已就绪" -Color 'DarkGray'
    Write-PlainOrColorLine -Text $rule -Color 'DarkCyan'
    Write-PlainOrColorLine -Text '' -Color 'Gray'
}

function Wait-KeyBeforeExit {
    param([bool]$SkipPause)
    if ($SkipPause) { return }
    try {
        if ([Console]::IsInputRedirected) { return }
    } catch { return }
    try {
        $null = [Console]::ReadKey($true)
    } catch {
        try { $null = Read-Host '按回车键关闭窗口' } catch {}
    }
}

function Add-QueryParam {
    param(
        [string]$BaseUrl,
        [string]$Key,
        [string]$Value
    )
    $sep = if ($BaseUrl.Contains('?')) { '&' } else { '?' }
    return "$BaseUrl$sep$([Uri]::EscapeDataString($Key))=$([Uri]::EscapeDataString($Value))"
}

function Test-IsPrivateHost {
    param([string]$HostOrUrl)
    if (-not $HostOrUrl) { return $false }
    $h = $HostOrUrl.Trim()
    if ($h -match '^[a-zA-Z][a-zA-Z0-9+\-.]*://') {
        try {
            $u = [Uri]$h
            $h = $u.Host
        } catch {
            return $false
        }
    }
    $h = $h.Trim().Trim('[', ']').ToLowerInvariant()
    if (-not $h) { return $false }
    if ($h -eq 'localhost' -or $h.EndsWith('.local') -or $h.EndsWith('.lan')) {
        return $true
    }
    [System.Net.IPAddress]$ip = $null
    if ([System.Net.IPAddress]::TryParse($h, [ref]$ip)) {
        if ($ip.IsIPv4MappedToIPv6) {
            $ip = $ip.MapToIPv4()
        }
        if ([System.Net.IPAddress]::IsLoopback($ip)) { return $true }
        $bytes = $ip.GetAddressBytes()
        if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $bytes.Length -eq 4) {
            $b0 = [int]$bytes[0]
            $b1 = [int]$bytes[1]
            if ($b0 -eq 127) { return $true }
            if ($b0 -eq 10) { return $true }
            if ($b0 -eq 192 -and $b1 -eq 168) { return $true }
            if ($b0 -eq 172 -and $b1 -ge 16 -and $b1 -le 31) { return $true }
            if ($b0 -eq 100 -and $b1 -ge 64 -and $b1 -le 127) { return $true }
            if ($b0 -eq 169 -and $b1 -eq 254) { return $true }
            return $false
        }
        if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and $bytes.Length -eq 16) {
            if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal) { return $true }
            if (($bytes[0] -band 0xFE) -eq 0xFC) { return $true }
            return $false
        }
    }
    return $false
}

function Get-ConnectivityProbeTargets {
    param([string]$RelayUrl)
    $targets = New-Object System.Collections.ArrayList
    if ($RelayUrl) {
        try {
            $u = [Uri]$RelayUrl
            $h = [string]$u.Host
            $p = [int]$u.Port
            if ($p -le 0) {
                $p = if ($u.Scheme -in @('wss', 'https')) { 443 } else { 80 }
            }
            if ($h) {
                $null = $targets.Add([PSCustomObject]@{ Host = $h; Port = $p })
            }
        } catch {}
    }
    $null = $targets.Add([PSCustomObject]@{ Host = '223.5.5.5'; Port = 53 })
    $null = $targets.Add([PSCustomObject]@{ Host = '1.1.1.1'; Port = 53 })
    return @($targets)
}

function Get-AuthRejectStatus {
    param([Exception]$Ex)
    $cur = $Ex
    while ($null -ne $cur) {
        if ($cur -is [System.Net.WebException] -and $null -ne $cur.Response) {
            try {
                $httpResp = $cur.Response -as [System.Net.HttpWebResponse]
                if ($null -ne $httpResp) {
                    $code = [int]$httpResp.StatusCode
                    if ($code -in @(401, 403, 410)) { return $code }
                }
            } catch {}
        }
        $msg = [string]$cur.Message
        if ($msg -match '\(403\)|status code ''403''|HTTP/1\.[01] 403') { return 403 }
        if ($msg -match '\(401\)|status code ''401''|HTTP/1\.[01] 401') { return 401 }
        if ($msg -match '\(410\)|status code ''410''|HTTP/1\.[01] 410') { return 410 }
        $cur = $cur.InnerException
    }
    return 0
}

function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object System.Security.Principal.WindowsPrincipal($id)
        return [bool]$pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-FileSha256Hex {
    param([string]$FilePath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $hash = $sha.ComputeHash($fs)
            return ([BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant())
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Get-SystemInfoData {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if (-not $arch) {
        $arch = if ([System.Environment]::Is64BitOperatingSystem) { 'AMD64' } else { 'x86' }
    }
    $hostname = try { [System.Net.Dns]::GetHostName() } catch { $env:COMPUTERNAME }
    $user = try { [System.Environment]::UserName } catch { $env:USERNAME }
    $cwd = (Get-Location).Path
    return [ordered]@{
        hostname = [string]$hostname
        os       = 'windows'
        arch     = [string]$arch
        user     = [string]$user
        cwd      = [string]$cwd
        shell    = 'powershell'
        is_admin = (Test-IsAdmin)
    }
}

function Resolve-UserPath {
    param([string]$RawPath)
    $p = $RawPath.Trim()
    if ($p -eq '~') {
        $p = [System.Environment]::GetFolderPath('UserProfile')
    } elseif ($p.StartsWith('~\') -or $p.StartsWith('~/')) {
        $homeDir = [System.Environment]::GetFolderPath('UserProfile')
        $p = [System.IO.Path]::Combine($homeDir, $p.Substring(2))
    }
    if (-not [System.IO.Path]::IsPathRooted($p)) {
        $p = [System.IO.Path]::Combine((Get-Location).Path, $p)
    }
    return [System.IO.Path]::GetFullPath($p)
}

function Get-OptionalProp {
    param(
        [object]$Obj,
        [string]$Name
    )
    if ($null -eq $Obj) { return $null }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function New-RollingTailBuffer {
    param([int]$MaxBytes = $MAX_JOB_BUFFER_BYTES)
    return [PSCustomObject]@{
        MaxBytes   = $MaxBytes
        Chunks     = (New-Object 'System.Collections.Generic.Queue[byte[]]')
        TotalBytes = 0
    }
}

function Add-RollingTailBytes {
    param(
        [object]$Buf,
        [byte[]]$Src,
        [int]$Count
    )
    if ($Count -le 0) { return }
    $slice = New-Object byte[] $Count
    [System.Buffer]::BlockCopy($Src, 0, $slice, 0, $Count)
    $Buf.Chunks.Enqueue($slice)
    $Buf.TotalBytes += $Count
    while ($Buf.Chunks.Count -gt 1 -and ($Buf.TotalBytes - $Buf.Chunks.Peek().Length) -ge $Buf.MaxBytes) {
        $dropped = $Buf.Chunks.Dequeue()
        $Buf.TotalBytes -= $dropped.Length
    }
}

function Get-RollingTailText {
    param(
        [object]$Buf,
        [int]$TailBytes
    )
    if ($TailBytes -le 0 -or $Buf.TotalBytes -le 0) { return '' }
    $take = [Math]::Min($TailBytes, [Math]::Min($Buf.MaxBytes, $Buf.TotalBytes))
    $all = New-Object byte[] $Buf.TotalBytes
    $pos = 0
    foreach ($c in $Buf.Chunks) {
        [System.Buffer]::BlockCopy($c, 0, $all, $pos, $c.Length)
        $pos += $c.Length
    }
    $offset = [Math]::Max(0, $all.Length - $take)
    return $UTF8_NO_BOM.GetString($all, $offset, $all.Length - $offset)
}

function Stop-ProcessTree {
    param([System.Diagnostics.Process]$Proc)
    if ($null -eq $Proc) { return }
    try {
        if ($Proc.HasExited) { return }
    } catch { return }
    try {
        $tk = New-Object System.Diagnostics.ProcessStartInfo
        $tk.FileName = 'taskkill.exe'
        $tk.Arguments = "/F /T /PID $($Proc.Id)"
        $tk.UseShellExecute = $false
        $tk.CreateNoWindow = $true
        $tk.RedirectStandardOutput = $true
        $tk.RedirectStandardError = $true
        $p = [System.Diagnostics.Process]::Start($tk)
        if ($null -ne $p) {
            $null = $p.WaitForExit(5000)
            $p.Dispose()
        }
    } catch {}
    try {
        if (-not $Proc.HasExited) {
            $Proc.Kill()
        }
    } catch {}
}

function Send-WsJsonNow {
    param(
        [System.Net.WebSockets.ClientWebSocket]$Ws,
        [object]$Payload,
        [int]$TimeoutMs = 30000
    )
    if ($null -eq $Ws -or $Ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) {
        throw "WebSocket is not open"
    }
    $json = $Payload | ConvertTo-Json -Depth 10 -Compress
    $bytes = $UTF8_NO_BOM.GetBytes($json)
    $seg = [System.ArraySegment[byte]]::new($bytes)
    $sendCts = New-Object System.Threading.CancellationTokenSource($TimeoutMs)
    try {
        # Discard VoidTaskResult explicitly so PS 5.1 NEVER leaks it onto stdout!
        $null = $Ws.SendAsync($seg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $sendCts.Token).GetAwaiter().GetResult()
    } finally {
        $sendCts.Dispose()
    }
}

function Start-AsyncCommandJob {
    param(
        [object]$State,
        [object]$TaskArgs
    )
    $cmd = Get-OptionalProp $TaskArgs 'command'
    if (-not ($cmd -is [string]) -or -not $cmd.Trim()) {
        throw "Missing or empty 'command'"
    }

    $cwdVal = Get-OptionalProp $TaskArgs 'cwd'
    $resolvedCwd = (Get-Location).Path
    if ($null -ne $cwdVal) {
        if (-not ($cwdVal -is [string])) {
            throw "'cwd' must be a string"
        }
        if ($cwdVal.Trim()) {
            $resolvedCwd = Resolve-UserPath $cwdVal
            if (-not [System.IO.Directory]::Exists($resolvedCwd)) {
                throw "Working directory does not exist: $resolvedCwd"
            }
        }
    }

    $rawWait = Get-OptionalProp $TaskArgs 'wait_sec'
    $rawMaxDur = Get-OptionalProp $TaskArgs 'max_duration_sec'
    $rawLegacy = Get-OptionalProp $TaskArgs 'timeout_sec'

    $waitSec = $DEFAULT_WAIT_SEC
    if ($null -ne $rawWait) {
        $p = 0.0
        if (-not [double]::TryParse([string]$rawWait, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$p)) {
            throw "Invalid 'wait_sec': $rawWait"
        }
        $waitSec = $p
    } elseif ($null -ne $rawLegacy) {
        $p = 0.0
        if (-not [double]::TryParse([string]$rawLegacy, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$p)) {
            throw "Invalid 'timeout_sec': $rawLegacy"
        }
        $waitSec = $p
    }
    $waitSec = [Math]::Max($MIN_WAIT_SEC, [Math]::Min($waitSec, $MAX_WAIT_SEC))

    $maxDurSec = $DEFAULT_MAX_DURATION_SEC
    if ($null -ne $rawMaxDur) {
        $p = 0.0
        if (-not [double]::TryParse([string]$rawMaxDur, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$p)) {
            throw "Invalid 'max_duration_sec': $rawMaxDur"
        }
        $maxDurSec = $p
    } elseif ($null -ne $rawLegacy -and $null -eq $rawWait) {
        $p = 0.0
        if ([double]::TryParse([string]$rawLegacy, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$p)) {
            $maxDurSec = $p
        }
    }
    $maxDurSec = [Math]::Max($MIN_MAX_DURATION_SEC, [Math]::Min($maxDurSec, $MAX_MAX_DURATION_SEC))

    $preview = Format-ShortPreview -Text $cmd -MaxLen 68
    Write-ProLog -Tag 'EXEC' -TagColor 'Cyan' -Message $preview -MsgColor 'White'

    $psPrelude = "`$ProgressPreference = 'SilentlyContinue'; try { [Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(`$false) } catch {}; `$OutputEncoding = [System.Text.UTF8Encoding]::new(`$false)`n"
    $fullScript = $psPrelude + $cmd
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($fullScript))

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell.exe'
    $psi.Arguments = "-NoProfile -NonInteractive -OutputFormat Text -EncodedCommand $encoded"
    $psi.WorkingDirectory = $resolvedCwd
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PYTHONUTF8'] = '1'
    $psi.EnvironmentVariables['PYTHONIOENCODING'] = 'utf-8'

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $null = $proc.Start()
    try { $proc.StandardInput.Close() } catch {}

    $outChunk = New-Object byte[] 8192
    $errChunk = New-Object byte[] 8192
    $jobId = [guid]::NewGuid().ToString()

    $job = [PSCustomObject]@{
        JobId          = $jobId
        Proc           = $proc
        Status         = 'running'  # 'running' | 'done' | 'cancelled'
        ExitCode       = $null
        TimedOut       = $false
        StartedAtUtc   = [DateTime]::UtcNow
        FinishedAtUtc  = $null
        KilledAtUtc    = $null
        MaxDurationSec = $maxDurSec
        OutChunk       = $outChunk
        ErrChunk       = $errChunk
        OutTail        = (New-RollingTailBuffer -MaxBytes $MAX_JOB_BUFFER_BYTES)
        ErrTail        = (New-RollingTailBuffer -MaxBytes $MAX_JOB_BUFFER_BYTES)
        OutTask        = $proc.StandardOutput.BaseStream.ReadAsync($outChunk, 0, $outChunk.Length)
        ErrTask        = $proc.StandardError.BaseStream.ReadAsync($errChunk, 0, $errChunk.Length)
        OutDone        = $false
        ErrDone        = $false
        ProcDisposed   = $false
    }

    $State.Jobs[$jobId] = $job
    return [PSCustomObject]@{
        Job     = $job
        WaitSec = $waitSec
    }
}

function Pump-JobStream {
    param(
        [object]$Job,
        [bool]$IsError
    )
    if ($Job.ProcDisposed) { return }
    $reads = 0
    while ($reads -lt 64) {
        $done = if ($IsError) { $Job.ErrDone } else { $Job.OutDone }
        $task = if ($IsError) { $Job.ErrTask } else { $Job.OutTask }
        if ($done -or $null -eq $task -or -not $task.IsCompleted) { break }
        $n = 0
        try {
            $n = [int]$task.GetAwaiter().GetResult()
        } catch {
            $n = 0
        }
        if ($n -le 0) {
            if ($IsError) { $Job.ErrDone = $true } else { $Job.OutDone = $true }
            break
        }
        if ($IsError) {
            [byte[]]$chunk = $Job.ErrChunk
            $tail = $Job.ErrTail
            $stream = $Job.Proc.StandardError.BaseStream
        } else {
            [byte[]]$chunk = $Job.OutChunk
            $tail = $Job.OutTail
            $stream = $Job.Proc.StandardOutput.BaseStream
        }
        Add-RollingTailBytes -Buf $tail -Src $chunk -Count $n
        try {
            $nextTask = $stream.ReadAsync($chunk, 0, $chunk.Length)
            if ($IsError) { $Job.ErrTask = $nextTask } else { $Job.OutTask = $nextTask }
        } catch {
            if ($IsError) { $Job.ErrDone = $true } else { $Job.OutDone = $true }
            break
        }
        $reads++
    }
}

function Get-JobElapsedSec {
    param([object]$Job)
    $end = if ($null -ne $Job.FinishedAtUtc) { $Job.FinishedAtUtc } else { [DateTime]::UtcNow }
    return [Math]::Round([Math]::Max(0.0, ($end - $Job.StartedAtUtc).TotalSeconds), 2)
}

function Pump-AllJobs {
    param([object]$State)
    $nowUtc = [DateTime]::UtcNow
    $expiredIds = New-Object System.Collections.ArrayList

    foreach ($entry in @($State.Jobs.GetEnumerator())) {
        $job = $entry.Value
        if ($job.Status -eq 'running') {
            Pump-JobStream -Job $job -IsError $false
            Pump-JobStream -Job $job -IsError $true

            $elapsed = ($nowUtc - $job.StartedAtUtc).TotalSeconds
            $hasExited = $false
            try { $hasExited = $job.Proc.HasExited } catch { $hasExited = $true }

            if (-not $job.TimedOut -and -not $hasExited -and $elapsed -ge $job.MaxDurationSec) {
                $job.TimedOut = $true
                $job.KilledAtUtc = $nowUtc
                Stop-ProcessTree $job.Proc
                try { $hasExited = $job.Proc.HasExited } catch { $hasExited = $true }
            }

            $readyToFinalize = $false
            if ($hasExited) {
                Pump-JobStream -Job $job -IsError $false
                Pump-JobStream -Job $job -IsError $true
                if ($job.OutDone -and $job.ErrDone) {
                    $readyToFinalize = $true
                } elseif ($job.TimedOut -and $null -ne $job.KilledAtUtc -and ($nowUtc - $job.KilledAtUtc).TotalSeconds -ge 2.0) {
                    $readyToFinalize = $true
                } else {
                    try {
                        if (($nowUtc - $job.Proc.ExitTime.ToUniversalTime()).TotalSeconds -ge 2.0) {
                            $readyToFinalize = $true
                        }
                    } catch {
                        $readyToFinalize = $true
                    }
                }
            } elseif ($job.TimedOut -and $null -ne $job.KilledAtUtc -and ($nowUtc - $job.KilledAtUtc).TotalSeconds -ge 3.0) {
                $readyToFinalize = $true
            }

            if ($readyToFinalize) {
                $State.DidWork = $true
                $job.Status = 'done'
                $job.ExitCode = if ($job.TimedOut) { -1 } else { try { [int]$job.Proc.ExitCode } catch { -1 } }
                $job.FinishedAtUtc = $nowUtc
                if (-not $job.ProcDisposed) {
                    try { $job.Proc.Dispose() } catch {}
                    $job.ProcDisposed = $true
                }
                $elapsedStr = ('{0:F2}s' -f (Get-JobElapsedSec $job))
                if ($job.TimedOut) {
                    Write-ProLog -Tag 'EXIT -1' -TagColor 'Yellow' -Message "($elapsedStr, 超时已终止)" -MsgColor 'DarkGray'
                } elseif ($job.ExitCode -eq 0) {
                    Write-ProLog -Tag 'DONE' -TagColor 'Green' -Message "($elapsedStr)" -MsgColor 'DarkGray'
                } else {
                    Write-ProLog -Tag "EXIT $($job.ExitCode)" -TagColor 'Yellow' -Message "($elapsedStr)" -MsgColor 'DarkGray'
                }
            }
        } elseif ($null -ne $job.FinishedAtUtc -and ($nowUtc - $job.FinishedAtUtc).TotalSeconds -gt $FINISHED_JOB_TTL_SEC) {
            $null = $expiredIds.Add($job.JobId)
        }
    }

    foreach ($eid in $expiredIds) {
        $State.Jobs.Remove($eid)
    }
}

function Cancel-AllJobs {
    param([object]$State)
    foreach ($entry in @($State.Jobs.GetEnumerator())) {
        $job = $entry.Value
        if ($job.Status -eq 'running') {
            $job.Status = 'cancelled'
            $job.ExitCode = -1
            $job.FinishedAtUtc = [DateTime]::UtcNow
            Stop-ProcessTree $job.Proc
        }
        if (-not $job.ProcDisposed) {
            try { $job.Proc.Dispose() } catch {}
            $job.ProcDisposed = $true
        }
    }
}

function Invoke-JobStatus {
    param(
        [object]$State,
        [object]$TaskArgs
    )
    $jobId = Get-OptionalProp $TaskArgs 'job_id'
    if (-not ($jobId -is [string]) -or -not $jobId.Trim()) {
        throw "Missing or empty 'job_id'"
    }
    $key = $jobId.Trim()
    if (-not $State.Jobs.ContainsKey($key)) {
        throw "Job not found: $key"
    }
    $job = $State.Jobs[$key]
    if ($job.Status -eq 'running') {
        Pump-JobStream -Job $job -IsError $false
        Pump-JobStream -Job $job -IsError $true
    }

    $rawTail = Get-OptionalProp $TaskArgs 'tail_bytes'
    $tailBytes = $DEFAULT_TAIL_BYTES
    if ($null -ne $rawTail) {
        $parsedTail = 0
        if (-not [int]::TryParse([string]$rawTail, [ref]$parsedTail) -or $parsedTail -lt 0) {
            throw "Invalid 'tail_bytes': $rawTail"
        }
        $tailBytes = [Math]::Min($parsedTail, $MAX_TAIL_BYTES)
    }

    return [ordered]@{
        status      = $job.Status
        job_id      = $job.JobId
        exit_code   = $job.ExitCode
        timed_out   = [bool]$job.TimedOut
        elapsed_sec = (Get-JobElapsedSec $job)
        stdout_tail = (Get-RollingTailText -Buf $job.OutTail -TailBytes $tailBytes)
        stderr_tail = (Get-RollingTailText -Buf $job.ErrTail -TailBytes $tailBytes)
    }
}

function Invoke-JobCancel {
    param(
        [object]$State,
        [object]$TaskArgs
    )
    $jobId = Get-OptionalProp $TaskArgs 'job_id'
    if (-not ($jobId -is [string]) -or -not $jobId.Trim()) {
        throw "Missing or empty 'job_id'"
    }
    $key = $jobId.Trim()
    if (-not $State.Jobs.ContainsKey($key)) {
        throw "Job not found: $key"
    }
    $job = $State.Jobs[$key]
    if ($job.Status -eq 'cancelled') {
        return [ordered]@{
            job_id    = $job.JobId
            cancelled = $true
            status    = 'cancelled'
        }
    }
    if ($job.Status -ne 'running') {
        return [ordered]@{
            job_id    = $job.JobId
            cancelled = $false
            status    = $job.Status
        }
    }

    $job.Status = 'cancelled'
    $job.ExitCode = -1
    $job.FinishedAtUtc = [DateTime]::UtcNow
    Stop-ProcessTree $job.Proc
    if (-not $job.ProcDisposed) {
        try { $null = $job.Proc.WaitForExit(2000) } catch {}
        try { $job.Proc.Dispose() } catch {}
        $job.ProcDisposed = $true
    }
    Write-ProLog -Tag 'STOP' -TagColor 'Yellow' -Message '已终止后台任务' -MsgColor 'Gray'

    return [ordered]@{
        job_id    = $job.JobId
        cancelled = $true
        status    = 'cancelled'
    }
}

function Invoke-ReadFile {
    param([object]$TaskArgs)
    $rawPath = Get-OptionalProp $TaskArgs 'path'
    if (-not ($rawPath -is [string]) -or -not $rawPath.Trim()) {
        throw "Missing or empty 'path'"
    }
    $resolved = Resolve-UserPath $rawPath
    Write-ProLog -Tag 'READ' -TagColor 'Cyan' -Message (Format-ShortPreview -Text $resolved -MaxLen 68) -MsgColor 'Gray'
    if ([System.IO.Directory]::Exists($resolved)) {
        throw "Path is a directory: $resolved"
    }
    if (-not [System.IO.File]::Exists($resolved)) {
        throw "File not found: $resolved"
    }

    $rawMax = Get-OptionalProp $TaskArgs 'max_bytes'
    $maxBytes = $DEFAULT_READ_BYTES
    if ($null -ne $rawMax) {
        $parsedMax = 0
        if (-not [int]::TryParse([string]$rawMax, [ref]$parsedMax) -or $parsedMax -lt 0) {
            throw "Invalid 'max_bytes': $rawMax"
        }
        $maxBytes = [Math]::Min($parsedMax, $MAX_READ_BYTES)
    }

    $fi = [System.IO.FileInfo]::new($resolved)
    $fileSize = [long]$fi.Length
    $fs = [System.IO.File]::Open($resolved, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $toRead = $maxBytes + 1
        $ms = New-Object System.IO.MemoryStream
        try {
            $buf = New-Object byte[] ([Math]::Min(65536, [Math]::Max(1, $toRead)))
            $totalRead = 0
            while ($totalRead -lt $toRead) {
                $chunkNeed = [Math]::Min($buf.Length, $toRead - $totalRead)
                $got = $fs.Read($buf, 0, $chunkNeed)
                if ($got -le 0) { break }
                $ms.Write($buf, 0, $got)
                $totalRead += $got
            }
            $rawBytes = $ms.ToArray()
        } finally {
            $ms.Dispose()
        }
    } finally {
        $fs.Dispose()
    }

    $truncated = ($rawBytes.Length -gt $maxBytes) -or ($fileSize -gt $maxBytes)
    $decodeLen = [Math]::Min($rawBytes.Length, $maxBytes)
    $content = $UTF8_NO_BOM.GetString($rawBytes, 0, $decodeLen)

    return [ordered]@{
        content   = $content
        truncated = [bool]$truncated
        size      = [long]$fileSize
    }
}

function Invoke-WriteFile {
    param([object]$TaskArgs)
    $rawPath = Get-OptionalProp $TaskArgs 'path'
    if (-not ($rawPath -is [string]) -or -not $rawPath.Trim()) {
        throw "Missing or empty 'path'"
    }
    $contentProp = $TaskArgs.PSObject.Properties['content']
    if ($null -eq $contentProp -or -not ($contentProp.Value -is [string])) {
        throw "Missing or non-string 'content'"
    }
    $content = [string]$contentProp.Value

    $resolved = Resolve-UserPath $rawPath
    Write-ProLog -Tag 'EDIT' -TagColor 'Yellow' -Message (Format-ShortPreview -Text $resolved -MaxLen 68) -MsgColor 'Gray'
    $parent = [System.IO.Path]::GetDirectoryName($resolved)
    if ($parent -and -not [System.IO.Directory]::Exists($parent)) {
        $null = [System.IO.Directory]::CreateDirectory($parent)
    }

    $bytes = $UTF8_NO_BOM.GetBytes($content)
    [System.IO.File]::WriteAllBytes($resolved, $bytes)

    return [ordered]@{
        bytes_written = [int]$bytes.Length
        path          = $resolved
    }
}

function Invoke-ListDir {
    param([object]$TaskArgs)
    $rawPath = Get-OptionalProp $TaskArgs 'path'
    if ($null -eq $rawPath -or (($rawPath -is [string]) -and -not $rawPath.Trim())) {
        $resolved = (Get-Location).Path
    } elseif ($rawPath -is [string]) {
        $resolved = Resolve-UserPath $rawPath
    } else {
        throw "'path' must be a string"
    }

    Write-ProLog -Tag 'LIST' -TagColor 'Cyan' -Message (Format-ShortPreview -Text $resolved -MaxLen 68) -MsgColor 'Gray'
    if (-not [System.IO.Directory]::Exists($resolved)) {
        if ([System.IO.File]::Exists($resolved)) {
            throw "Path is not a directory: $resolved"
        }
        throw "Directory not found: $resolved"
    }

    $dirInfo = [System.IO.DirectoryInfo]::new($resolved)
    $rawEntries = New-Object System.Collections.ArrayList
    foreach ($item in $dirInfo.EnumerateFileSystemInfos()) {
        $isDir = $false
        $size = [long]0
        try {
            $isDir = ($item.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0
            if (-not $isDir -and ($item -is [System.IO.FileInfo])) {
                $size = [long]$item.Length
            }
        } catch {}
        $null = $rawEntries.Add([PSCustomObject]@{
            name    = [string]$item.Name
            is_dir  = [bool]$isDir
            size    = [long]$size
            sortKey = ([string]$item.Name).ToLowerInvariant()
        })
    }

    $sorted = $rawEntries | Sort-Object -Property @{ Expression = { -not $_.is_dir } }, @{ Expression = { $_.sortKey } }, @{ Expression = { $_.name } } | Select-Object -First $MAX_LIST_DIR_ENTRIES
    $outList = New-Object System.Collections.ArrayList
    foreach ($e in $sorted) {
        $null = $outList.Add([ordered]@{
            name   = $e.name
            is_dir = [bool]$e.is_dir
            size   = [long]$e.size
        })
    }

    return [ordered]@{
        entries = @($outList)
    }
}

function Invoke-EditFile {
    param([object]$TaskArgs)
    $rawPath = Get-OptionalProp $TaskArgs 'path'
    if (-not ($rawPath -is [string]) -or -not $rawPath.Trim()) {
        throw "Missing or empty 'path'"
    }
    $oldProp = $TaskArgs.PSObject.Properties['old_text']
    if ($null -eq $oldProp -or -not ($oldProp.Value -is [string]) -or $oldProp.Value.Length -eq 0) {
        throw "Missing or empty 'old_text'"
    }
    $newProp = $TaskArgs.PSObject.Properties['new_text']
    if ($null -eq $newProp -or -not ($newProp.Value -is [string])) {
        throw "Missing or non-string 'new_text'"
    }
    $oldText = [string]$oldProp.Value
    $newText = [string]$newProp.Value

    $replaceAll = $false
    $raVal = Get-OptionalProp $TaskArgs 'replace_all'
    if ($null -ne $raVal) { $replaceAll = [bool]$raVal }

    $doBackup = $true
    $bkVal = Get-OptionalProp $TaskArgs 'backup'
    if ($null -ne $bkVal) { $doBackup = [bool]$bkVal }

    $resolved = Resolve-UserPath $rawPath
    Write-ProLog -Tag 'EDIT' -TagColor 'Yellow' -Message (Format-ShortPreview -Text $resolved -MaxLen 68) -MsgColor 'Gray'
    if ([System.IO.Directory]::Exists($resolved)) {
        throw "Path is a directory: $resolved"
    }
    if (-not [System.IO.File]::Exists($resolved)) {
        throw "File not found: $resolved"
    }

    $rawBytes = [System.IO.File]::ReadAllBytes($resolved)
    $hasBom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF)
    $text = if ($hasBom) {
        $UTF8_NO_BOM.GetString($rawBytes, 3, $rawBytes.Length - 3)
    } else {
        $UTF8_NO_BOM.GetString($rawBytes)
    }

    # Exact ordinal non-overlapping count (case-sensitive, zero regex).
    $matchPositions = New-Object System.Collections.ArrayList
    $searchPos = 0
    while ($searchPos -le $text.Length) {
        $found = $text.IndexOf($oldText, $searchPos, [System.StringComparison]::Ordinal)
        if ($found -lt 0) { break }
        $null = $matchPositions.Add($found)
        $searchPos = $found + $oldText.Length
    }

    if ($matchPositions.Count -eq 0) {
        throw "old_text not found in file: $resolved"
    }
    if ($matchPositions.Count -gt 1 -and -not $replaceAll) {
        throw "old_text matched $($matchPositions.Count) times in $resolved; set replace_all=true or provide more surrounding context"
    }

    $backupPath = $null
    if ($doBackup) {
        $candidate = "$resolved.bak"
        if ([System.IO.File]::Exists($candidate)) {
            $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
            $candidate = "$resolved.bak.$stamp"
            $seq = 1
            while ([System.IO.File]::Exists($candidate)) {
                $candidate = "$resolved.bak.$stamp.$seq"
                $seq++
            }
        }
        [System.IO.File]::WriteAllBytes($candidate, $rawBytes)
        $backupPath = $candidate
    }

    $sb = New-Object System.Text.StringBuilder
    $cursor = 0
    $replacements = 0
    foreach ($pos in $matchPositions) {
        $null = $sb.Append($text.Substring($cursor, $pos - $cursor))
        $null = $sb.Append($newText)
        $cursor = $pos + $oldText.Length
        $replacements++
        if (-not $replaceAll) { break }
    }
    $null = $sb.Append($text.Substring($cursor))
    $updatedText = $sb.ToString()

    $bodyBytes = $UTF8_NO_BOM.GetBytes($updatedText)
    if ($hasBom) {
        $outBytes = New-Object byte[] ($bodyBytes.Length + 3)
        $outBytes[0] = 0xEF; $outBytes[1] = 0xBB; $outBytes[2] = 0xBF
        [System.Buffer]::BlockCopy($bodyBytes, 0, $outBytes, 3, $bodyBytes.Length)
    } else {
        $outBytes = $bodyBytes
    }
    [System.IO.File]::WriteAllBytes($resolved, $outBytes)

    return [ordered]@{
        path          = $resolved
        backup_path   = $backupPath
        replacements  = [int]$replacements
        bytes_written = [int]$outBytes.Length
    }
}

function Invoke-FileWriteChunk {
    param([object]$TaskArgs)
    $rawPath = Get-OptionalProp $TaskArgs 'path'
    if (-not ($rawPath -is [string]) -or -not $rawPath.Trim()) {
        throw "Missing or empty 'path'"
    }
    $rawOffset = Get-OptionalProp $TaskArgs 'offset'
    $offset = [long]0
    if ($null -eq $rawOffset -or -not [long]::TryParse([string]$rawOffset, [ref]$offset) -or $offset -lt 0) {
        throw "Invalid or missing 'offset' (must be integer >= 0)"
    }
    $b64Prop = $TaskArgs.PSObject.Properties['data_b64']
    if ($null -eq $b64Prop -or -not ($b64Prop.Value -is [string])) {
        throw "Missing or non-string 'data_b64'"
    }
    $b64 = [string]$b64Prop.Value
    $chunkBytes = if ($b64.Length -gt 0) {
        [Convert]::FromBase64String($b64)
    } else {
        New-Object byte[] 0
    }
    if (($offset + $chunkBytes.Length) -gt $MAX_TRANSFER_BYTES) {
        throw "Transfer exceeds maximum size of 20 MiB ($MAX_TRANSFER_BYTES bytes)"
    }

    $truncate = $false
    $truncVal = Get-OptionalProp $TaskArgs 'truncate'
    if ($null -ne $truncVal) { $truncate = [bool]$truncVal }

    $isFinal = $false
    $finalVal = Get-OptionalProp $TaskArgs 'final'
    if ($null -ne $finalVal) { $isFinal = [bool]$finalVal }

    $expectedSha = ''
    $shaVal = Get-OptionalProp $TaskArgs 'expected_sha256'
    if ($shaVal -is [string] -and $shaVal.Trim()) {
        $expectedSha = $shaVal.Trim().ToLowerInvariant()
    }

    $resolved = Resolve-UserPath $rawPath
    if ($offset -eq 0) {
        Write-ProLog -Tag 'UP' -TagColor 'Yellow' -Message (Format-ShortPreview -Text $resolved -MaxLen 68) -MsgColor 'Gray'
    }
    if ([System.IO.Directory]::Exists($resolved)) {
        throw "Path is a directory: $resolved"
    }
    $parent = [System.IO.Path]::GetDirectoryName($resolved)
    if ($parent -and -not [System.IO.Directory]::Exists($parent)) {
        $null = [System.IO.Directory]::CreateDirectory($parent)
    }

    $mode = if ($offset -eq 0 -and $truncate) { [System.IO.FileMode]::Create } else { [System.IO.FileMode]::OpenOrCreate }
    $fileSize = [long]0
    $fs = [System.IO.File]::Open($resolved, $mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
    try {
        if ($offset -gt 0) {
            $null = $fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
        }
        if ($chunkBytes.Length -gt 0) {
            $fs.Write($chunkBytes, 0, $chunkBytes.Length)
        }
        $fs.Flush()
        $fileSize = [long]$fs.Length
    } finally {
        $fs.Dispose()
    }

    $result = [ordered]@{
        path          = $resolved
        offset        = [long]$offset
        bytes_written = [int]$chunkBytes.Length
        size          = [long]$fileSize
    }
    if ($isFinal) {
        $actualSha = Get-FileSha256Hex -FilePath $resolved
        if ($expectedSha -and $actualSha -ne $expectedSha) {
            throw "SHA-256 mismatch for ${resolved}: expected $expectedSha, got $actualSha"
        }
        $result['sha256'] = $actualSha
    }
    return $result
}

function Invoke-FileReadChunk {
    param([object]$TaskArgs)
    $rawPath = Get-OptionalProp $TaskArgs 'path'
    if (-not ($rawPath -is [string]) -or -not $rawPath.Trim()) {
        throw "Missing or empty 'path'"
    }
    $rawOffset = Get-OptionalProp $TaskArgs 'offset'
    $offset = [long]0
    if ($null -eq $rawOffset -or -not [long]::TryParse([string]$rawOffset, [ref]$offset) -or $offset -lt 0) {
        throw "Invalid or missing 'offset' (must be integer >= 0)"
    }
    $rawLen = Get-OptionalProp $TaskArgs 'length'
    $length = $MAX_CHUNK_BYTES
    if ($null -ne $rawLen) {
        $parsedLen = 0
        if (-not [int]::TryParse([string]$rawLen, [ref]$parsedLen) -or $parsedLen -lt 1) {
            throw "Invalid 'length': $rawLen"
        }
        $length = [Math]::Min($parsedLen, $MAX_CHUNK_BYTES)
    }

    $resolved = Resolve-UserPath $rawPath
    if ($offset -eq 0) {
        Write-ProLog -Tag 'DOWN' -TagColor 'Cyan' -Message (Format-ShortPreview -Text $resolved -MaxLen 68) -MsgColor 'Gray'
    }
    if ([System.IO.Directory]::Exists($resolved)) {
        throw "Path is a directory: $resolved"
    }
    if (-not [System.IO.File]::Exists($resolved)) {
        throw "File not found: $resolved"
    }

    $fi = [System.IO.FileInfo]::new($resolved)
    $totalSize = [long]$fi.Length
    if ($totalSize -gt $MAX_TRANSFER_BYTES) {
        throw "File exceeds maximum transfer size of 20 MiB ($totalSize bytes)"
    }

    $readBuf = New-Object byte[] 0
    $bytesRead = 0
    if ($offset -lt $totalSize) {
        $toRead = [int][Math]::Min([long]$length, $totalSize - $offset)
        $readBuf = New-Object byte[] $toRead
        $fs = [System.IO.File]::Open($resolved, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            if ($offset -gt 0) {
                $null = $fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
            }
            while ($bytesRead -lt $toRead) {
                $got = $fs.Read($readBuf, $bytesRead, $toRead - $bytesRead)
                if ($got -le 0) { break }
                $bytesRead += $got
            }
        } finally {
            $fs.Dispose()
        }
    }

    $b64 = if ($bytesRead -gt 0) {
        [Convert]::ToBase64String($readBuf, 0, $bytesRead)
    } else {
        ''
    }
    $eof = (($offset + $bytesRead) -ge $totalSize)

    $result = [ordered]@{
        path       = $resolved
        offset     = [long]$offset
        bytes_read = [int]$bytesRead
        total_size = [long]$totalSize
        data_b64   = $b64
        eof        = [bool]$eof
    }
    if ($eof) {
        $result['sha256'] = (Get-FileSha256Hex -FilePath $resolved)
    }
    return $result
}

function Invoke-QuickDiagnose {
    param(
        [object]$TaskArgs,
        [string]$RelayUrl = ''
    )
    $t0 = [DateTime]::UtcNow
    Write-ProLog -Tag 'DIAG' -TagColor 'Cyan' -Message '执行系统环境体检' -MsgColor 'Gray'

    $eventCount = 10
    $rawEvCount = Get-OptionalProp $TaskArgs 'event_count'
    if ($null -ne $rawEvCount) {
        $parsedEv = 0
        if ([int]::TryParse([string]$rawEvCount, [ref]$parsedEv)) {
            $eventCount = [Math]::Max(0, [Math]::Min($parsedEv, 30))
        }
    }

    $sys = Get-SystemInfoData
    $osVersion = [System.Environment]::OSVersion.VersionString
    $uptimeSec = [long]([Math]::Max(0, [Math]::Floor([System.Environment]::TickCount / 1000.0)))
    $memTotalMb = [long]0
    $memFreeMb = [long]0
    $memUsedPct = 0.0

    try {
        $osObj = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($null -ne $osObj) {
            $caption = ([string]$osObj.Caption).Trim()
            $ver = ([string]$osObj.Version).Trim()
            $build = ([string]$osObj.BuildNumber).Trim()
            if ($caption) { $osVersion = "$caption ($ver, Build $build)" }
            if ($osObj.LastBootUpTime) {
                $uptimeSec = [long][Math]::Max(0, [Math]::Floor(([DateTime]::Now - $osObj.LastBootUpTime).TotalSeconds))
            }
            if ($osObj.TotalVisibleMemorySize -gt 0) {
                $memTotalMb = [long][Math]::Round($osObj.TotalVisibleMemorySize / 1024.0)
                $memFreeMb = [long][Math]::Round($osObj.FreePhysicalMemory / 1024.0)
                $memUsedPct = [Math]::Round((($memTotalMb - $memFreeMb) * 100.0) / $memTotalMb, 1)
            }
        }
    } catch {}

    $cpuLoadPct = $null
    try {
        $cpus = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Where-Object { $null -ne $_.LoadPercentage })
        if ($cpus.Count -gt 0) {
            $sum = 0.0
            foreach ($c in $cpus) { $sum += [double]$c.LoadPercentage }
            $cpuLoadPct = [Math]::Round($sum / $cpus.Count, 1)
        }
    } catch {}

    $diskList = New-Object System.Collections.ArrayList
    try {
        foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
            try {
                if ($d.DriveType -eq [System.IO.DriveType]::Fixed -and $d.IsReady -and $d.TotalSize -gt 0) {
                    $totGb = [Math]::Round($d.TotalSize / 1GB, 2)
                    $freeGb = [Math]::Round($d.AvailableFreeSpace / 1GB, 2)
                    $freePct = [Math]::Round(($d.AvailableFreeSpace * 100.0) / $d.TotalSize, 1)
                    $null = $diskList.Add([ordered]@{
                        mount    = [string]$d.Name
                        total_gb = $totGb
                        free_gb  = $freeGb
                        free_pct = $freePct
                    })
                }
            } catch {}
        }
    } catch {}

    $ipSet = New-Object System.Collections.ArrayList
    $dnsSet = New-Object System.Collections.ArrayList
    try {
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            try {
                if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
                if ($ni.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
                $props = $ni.GetIPProperties()
                foreach ($ua in $props.UnicastAddresses) {
                    if ($ua.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                        $ipStr = $ua.Address.ToString()
                        if (-not $ipSet.Contains($ipStr)) { $null = $ipSet.Add($ipStr) }
                    }
                }
                foreach ($da in $props.DnsAddresses) {
                    if ($da.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                        $dnsStr = $da.ToString()
                        if (-not $dnsSet.Contains($dnsStr)) { $null = $dnsSet.Add($dnsStr) }
                    }
                }
            } catch {}
        }
    } catch {}

    $proxyEnabled = $false
    $proxyServer = ''
    $proxyOverride = ''
    try {
        $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $reg = Get-ItemProperty -Path $regPath -ErrorAction Stop
        if ($null -ne $reg.ProxyEnable) { $proxyEnabled = ([int]$reg.ProxyEnable -ne 0) }
        if ($null -ne $reg.ProxyServer) { $proxyServer = [string]$reg.ProxyServer }
        if ($null -ne $reg.ProxyOverride) { $proxyOverride = [string]$reg.ProxyOverride }
    } catch {}

    $envProxy = [ordered]@{}
    foreach ($k in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY')) {
        $v = [System.Environment]::GetEnvironmentVariable($k)
        if (-not $v) { $v = [System.Environment]::GetEnvironmentVariable($k.ToLowerInvariant()) }
        if ($v -and $v.Trim()) { $envProxy[$k] = $v.Trim() }
    }

    $internetOk = $false
    $probeTargets = Get-ConnectivityProbeTargets -RelayUrl $RelayUrl
    foreach ($probeTarget in $probeTargets) {
        $tcp = $null
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $ct = $tcp.ConnectAsync($probeTarget.Host, $probeTarget.Port)
            if ($ct.Wait(1500) -and $tcp.Connected) {
                $internetOk = $true
                break
            }
        } catch {} finally {
            if ($null -ne $tcp) { try { $tcp.Dispose() } catch {} }
        }
    }

    $errList = New-Object System.Collections.ArrayList
    if ($eventCount -gt 0) {
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = @('System', 'Application'); Level = @(1, 2) } -MaxEvents $eventCount -ErrorAction SilentlyContinue)
            foreach ($ev in $events) {
                if ($null -eq $ev) { continue }
                $msgText = if ($ev.Message) { Format-ShortPreview -Text $ev.Message -MaxLen 300 } else { '' }
                $timeStr = if ($ev.TimeCreated) { $ev.TimeCreated.ToString('s') } else { '' }
                $null = $errList.Add([ordered]@{
                    time    = $timeStr
                    source  = [string]$ev.ProviderName
                    id      = [int]$ev.Id
                    message = $msgText
                })
            }
        } catch {}
    }

    $elapsedStr = ('{0:F2}s' -f [Math]::Max(0.0, ([DateTime]::UtcNow - $t0).TotalSeconds))
    Write-ProLog -Tag 'DONE' -TagColor 'Green' -Message "($elapsedStr)" -MsgColor 'DarkGray'

    return [ordered]@{
        hostname      = $sys.hostname
        os_version    = $osVersion
        user          = $sys.user
        is_admin      = [bool]$sys.is_admin
        uptime_sec    = [long]$uptimeSec
        cpu_load_pct  = $cpuLoadPct
        memory        = [ordered]@{
            total_mb = [long]$memTotalMb
            free_mb  = [long]$memFreeMb
            used_pct = $memUsedPct
        }
        disks         = @($diskList)
        network       = [ordered]@{
            ips            = @($ipSet)
            dns            = @($dnsSet)
            proxy_enabled  = [bool]$proxyEnabled
            proxy_server   = $proxyServer
            proxy_override = $proxyOverride
            env_proxy      = $envProxy
            internet_ok    = [bool]$internetOk
        }
        recent_errors = @($errList)
    }
}

function Close-CurrentSocket {
    param([object]$State)
    if ($null -ne $State.ConnectCts) {
        try { $State.ConnectCts.Cancel() } catch {}
        try { $State.ConnectCts.Dispose() } catch {}
        $State.ConnectCts = $null
    }
    if ($null -ne $State.SessionCts) {
        try { $State.SessionCts.Cancel() } catch {}
        try { $State.SessionCts.Dispose() } catch {}
        $State.SessionCts = $null
    }
    if ($null -ne $State.MsgStream) {
        try { $State.MsgStream.Dispose() } catch {}
        $State.MsgStream = $null
    }
    if ($null -ne $State.Ws) {
        try { $State.Ws.Dispose() } catch {}
        $State.Ws = $null
    }
    $State.ConnectTask = $null
    $State.RecvTask = $null
    $State.PendingRunWaits.Clear()
}

function Start-WsConnectAttempt {
    param(
        [object]$State,
        [bool]$BypassProxy = $false
    )
    Close-CurrentSocket $State

    if ($State.LeaseToken) {
        $targetUrl = Add-QueryParam -BaseUrl $State.BaseUrl -Key 'lease' -Value $State.LeaseToken
    } elseif ($State.InviteToken) {
        $targetUrl = Add-QueryParam -BaseUrl $State.BaseUrl -Key 'invite' -Value $State.InviteToken
    } else {
        $targetUrl = $State.BaseUrl
    }

    $useDirect = $BypassProxy -or $State.DirectBypassProxy
    $ws = [System.Net.WebSockets.ClientWebSocket]::new()
    $ws.Options.KeepAliveInterval = [TimeSpan]::FromSeconds(25)
    if ($useDirect) {
        try { $ws.Options.Proxy = $null } catch {}
    }
    $connectCts = New-Object System.Threading.CancellationTokenSource(15000)

    $State.Ws = $ws
    $State.ConnectCts = $connectCts
    $State.AttemptBypassProxy = $useDirect
    $State.ConnectTask = $ws.ConnectAsync([Uri]$targetUrl, $connectCts.Token)
    $State.Phase = 'connecting'
}

function Enter-BackoffState {
    param([object]$State)
    Close-CurrentSocket $State
    $steps = @(2, 4, 8, 15, 20)
    $delay = $steps[[Math]::Min($State.BackoffIdx, $steps.Count - 1)]
    $State.BackoffIdx = [Math]::Min($State.BackoffIdx + 1, $steps.Count - 1)
    $State.NextReconnectUtc = [DateTime]::UtcNow.AddSeconds($delay)
    $State.Phase = 'backoff'
    Write-ProLog -Tag 'SYNC' -TagColor 'Yellow' -Message '网络波动，正在自动重连...' -MsgColor 'Gray'
}

function Invoke-GracefulDisconnect {
    param(
        [object]$State,
        [bool]$SendBye = $true
    )
    if ($State.CleanedUp) { return }
    $State.CleanedUp = $true
    $State.ShouldExit = $true
    $State.Phase = 'stopped'

    Cancel-AllJobs $State

    if ($SendBye -and $null -ne $State.Ws -and $State.Ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
        try {
            Send-WsJsonNow -Ws $State.Ws -Payload ([ordered]@{ type = 'bye' }) -TimeoutMs 2000
        } catch {}
        try {
            $closeCts = New-Object System.Threading.CancellationTokenSource(1500)
            try {
                $null = $State.Ws.CloseOutputAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, 'bye', $closeCts.Token).GetAwaiter().GetResult()
            } finally {
                $closeCts.Dispose()
            }
        } catch {}
    }

    Close-CurrentSocket $State
}

function Step-ProbeEngine {
    param([object]$State)
    $State.DidWork = $false
    if ($State.ShouldExit) { return }

    Pump-AllJobs $State

    if ($State.Phase -eq 'init') {
        $State.DidWork = $true
        Write-ProLog -Tag 'CONN' -TagColor 'DarkCyan' -Message '正在建立加密通道...' -MsgColor 'Gray'
        try {
            Start-WsConnectAttempt $State
        } catch {
            Enter-BackoffState -State $State
        }
        return
    }

    if ($State.Phase -eq 'backoff') {
        if ([DateTime]::UtcNow -ge $State.NextReconnectUtc) {
            $State.DidWork = $true
            try {
                Start-WsConnectAttempt $State
            } catch {
                Enter-BackoffState -State $State
            }
        }
        return
    }

    if ($State.Phase -eq 'connecting') {
        if ($null -eq $State.ConnectTask -or -not $State.ConnectTask.IsCompleted) {
            return
        }
        $State.DidWork = $true
        try {
            $null = $State.ConnectTask.GetAwaiter().GetResult()
        } catch {
            $authStatus = Get-AuthRejectStatus $_.Exception
            if ($authStatus -in @(401, 403, 410)) {
                Close-CurrentSocket $State
                $State.Phase = 'stopped_error'
                $State.ExitCode = 1
                $State.ShouldExit = $true
                $State.PauseOnExit = $true
                if ($State.LeaseToken) {
                    Write-PlainOrColorLine -Text '' -Color 'Gray'
                    Write-PlainOrColorLine -Text '远程协助已结束，按任意键关闭此窗口...' -Color 'Cyan'
                } else {
                    Write-PlainOrColorLine -Text '' -Color 'Gray'
                    Write-PlainOrColorLine -Text '连接失败：链接已失效或已被使用，请联系对方重新发送。' -Color 'Red'
                }
                return
            }
            # Dirty system proxy auto-bypass: retry once directly with Proxy = $null.
            if (-not $State.AttemptBypassProxy) {
                try {
                    Start-WsConnectAttempt -State $State -BypassProxy $true
                    return
                } catch {}
            }
            Enter-BackoffState -State $State
            return
        }

        if ($State.AttemptBypassProxy -and -not $State.DirectBypassProxy) {
            $State.DirectBypassProxy = $true
            Write-ProLog -Tag 'NET' -TagColor 'Yellow' -Message '检测到异常系统代理，已自动直连' -MsgColor 'Gray'
        }

        if ($null -ne $State.ConnectCts) {
            try { $State.ConnectCts.Dispose() } catch {}
            $State.ConnectCts = $null
        }
        $State.ConnectTask = $null

        try {
            $State.SessionCts = New-Object System.Threading.CancellationTokenSource
            $State.MsgStream = New-Object System.IO.MemoryStream
            $State.RecvBuf = New-Object byte[] 16384
            $State.RecvSeg = [System.ArraySegment[byte]]::new($State.RecvBuf, 0, $State.RecvBuf.Length)

            $sysInfo = Get-SystemInfoData
            $State.HostName = $sysInfo.hostname
            $State.IsAdmin = [bool]$sysInfo.is_admin
            Send-WsJsonNow -Ws $State.Ws -Payload ([ordered]@{
                type     = 'register'
                hostname = $sysInfo.hostname
                os       = $sysInfo.os
                arch     = $sysInfo.arch
                user     = $sysInfo.user
                cwd      = $sysInfo.cwd
                is_admin = [bool]$sysInfo.is_admin
            })

            $State.LastPingUtc = [DateTime]::UtcNow
            $State.LastRxUtc = [DateTime]::UtcNow
            $State.RecvTask = $State.Ws.ReceiveAsync($State.RecvSeg, $State.SessionCts.Token)
            $State.Phase = 'open'
        } catch {
            Enter-BackoffState -State $State
        }
        return
    }

    if ($State.Phase -eq 'open') {
        $ws = $State.Ws
        if ($null -eq $ws -or $ws.State -ne [System.Net.WebSockets.WebSocketState]::Open) {
            Enter-BackoffState -State $State
            return
        }

        # 1. Process incoming WebSocket message(s) if ready.
        if ($null -ne $State.RecvTask -and $State.RecvTask.IsCompleted) {
            $State.DidWork = $true
            $result = $null
            try {
                $result = $State.RecvTask.GetAwaiter().GetResult()
            } catch {
                Enter-BackoffState -State $State
                return
            }
            $State.LastRxUtc = [DateTime]::UtcNow

            if ($result.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
                try {
                    $c = New-Object System.Threading.CancellationTokenSource(1500)
                    try { $null = $ws.CloseOutputAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, '', $c.Token).GetAwaiter().GetResult() } finally { $c.Dispose() }
                } catch {}
                Enter-BackoffState -State $State
                return
            }

            if ($result.Count -gt 0) {
                if (($State.MsgStream.Length + $result.Count) -gt $MAX_WS_MESSAGE_BYTES) {
                    Enter-BackoffState -State $State
                    return
                }
                $State.MsgStream.Write($State.RecvBuf, 0, $result.Count)
            }

            if ($result.EndOfMessage) {
                $rawText = ''
                if ($result.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Text) {
                    $rawText = $UTF8_NO_BOM.GetString($State.MsgStream.ToArray())
                }
                $State.MsgStream.SetLength(0)

                try {
                    $State.RecvTask = $ws.ReceiveAsync($State.RecvSeg, $State.SessionCts.Token)
                } catch {
                    Enter-BackoffState -State $State
                    return
                }

                if ($rawText) {
                    $msg = $null
                    try { $msg = $rawText | ConvertFrom-Json } catch { $msg = $null }
                    if ($null -ne $msg) {
                        $msgType = [string](Get-OptionalProp $msg 'type')
                        if ($msgType -eq 'registered') {
                            $newLease = [string](Get-OptionalProp $msg 'lease_token')
                            if ($newLease.Trim()) {
                                $State.LeaseToken = $newLease.Trim()
                            }
                            $resumedFlag = [bool](Get-OptionalProp $msg 'resumed')
                            $isResume = $resumedFlag -or $State.EverRegistered
                            $State.EverRegistered = $true
                            $State.BackoffIdx = 0

                            if ($isResume) {
                                Write-ProLog -Tag 'LIVE' -TagColor 'Green' -Message '加密通道已恢复' -MsgColor 'Gray'
                            } else {
                                Show-ConnectedBanner -HostName $State.HostName -IsAdmin $State.IsAdmin -SkipResizeAndClear $State.NoPause
                            }
                        } elseif ($msgType -eq 'pong') {
                            # Keepalive acknowledged silently.
                        } elseif ($msgType -eq 'kick') {
                            $kickReason = [string](Get-OptionalProp $msg 'reason')
                            Cancel-AllJobs $State
                            Close-CurrentSocket $State
                            $State.CleanedUp = $true
                            $State.Phase = 'kicked'
                            $State.ShouldExit = $true
                            $State.PauseOnExit = $true
                            $State.ExitCode = 0
                            Write-PlainOrColorLine -Text '' -Color 'Gray'
                            if ($kickReason -eq 'replaced_by_new_session') {
                                Write-PlainOrColorLine -Text '远程协助已结束（已切换为新连接），按任意键关闭此窗口...' -Color 'Cyan'
                            } else {
                                Write-PlainOrColorLine -Text '远程协助已结束，按任意键关闭此窗口...' -Color 'Cyan'
                            }
                            return
                        } elseif ($msgType -eq 'error') {
                            Write-ProLog -Tag 'SYNC' -TagColor 'Yellow' -Message '连接提示，请稍候...' -MsgColor 'Gray'
                        } elseif ($msgType -eq 'task') {
                            $taskId = [string](Get-OptionalProp $msg 'id')
                            $tool = [string](Get-OptionalProp $msg 'tool')
                            $taskArgs = Get-OptionalProp $msg 'args'
                            if ($null -eq $taskArgs) { $taskArgs = [PSCustomObject]@{} }

                            if ($tool -eq 'run_command') {
                                try {
                                    $started = Start-AsyncCommandJob -State $State -TaskArgs $taskArgs
                                    $null = $State.PendingRunWaits.Add([PSCustomObject]@{
                                        TaskId          = $taskId
                                        JobId           = $started.Job.JobId
                                        WaitDeadlineUtc = [DateTime]::UtcNow.AddSeconds($started.WaitSec)
                                    })
                                } catch {
                                    try {
                                        Send-WsJsonNow -Ws $ws -Payload ([ordered]@{
                                            type  = 'result'
                                            id    = $taskId
                                            ok    = $false
                                            error = $_.Exception.Message
                                        })
                                    } catch {}
                                }
                            } else {
                                try {
                                    $data = switch ($tool) {
                                        'system_info' {
                                            Write-ProLog -Tag 'INFO' -TagColor 'Cyan' -Message '读取系统环境信息' -MsgColor 'Gray'
                                            Get-SystemInfoData
                                        }
                                        'quick_diagnose'   { Invoke-QuickDiagnose -TaskArgs $taskArgs -RelayUrl $State.BaseUrl }
                                        'job_status'       { Invoke-JobStatus -State $State -TaskArgs $taskArgs }
                                        'job_cancel'       { Invoke-JobCancel -State $State -TaskArgs $taskArgs }
                                        'read_file'        { Invoke-ReadFile -TaskArgs $taskArgs }
                                        'write_file'       { Invoke-WriteFile -TaskArgs $taskArgs }
                                        'edit_file'        { Invoke-EditFile -TaskArgs $taskArgs }
                                        'file_write_chunk' { Invoke-FileWriteChunk -TaskArgs $taskArgs }
                                        'file_read_chunk'  { Invoke-FileReadChunk -TaskArgs $taskArgs }
                                        'list_dir'         { Invoke-ListDir -TaskArgs $taskArgs }
                                        default            { throw "Unknown tool: '$tool'" }
                                    }
                                    Send-WsJsonNow -Ws $ws -Payload ([ordered]@{
                                        type = 'result'
                                        id   = $taskId
                                        ok   = $true
                                        data = $data
                                    })
                                } catch {
                                    try {
                                        Send-WsJsonNow -Ws $ws -Payload ([ordered]@{
                                            type  = 'result'
                                            id    = $taskId
                                            ok    = $false
                                            error = $_.Exception.Message
                                        })
                                    } catch {}
                                }
                            }
                        }
                    }
                }
            } else {
                try {
                    $State.RecvTask = $ws.ReceiveAsync($State.RecvSeg, $State.SessionCts.Token)
                } catch {
                    Enter-BackoffState -State $State
                    return
                }
            }
        }

        # 2. Resolve pending run_command sync waiters (finished within wait_sec OR promote to async running).
        if ($State.PendingRunWaits.Count -gt 0) {
            $nowUtc = [DateTime]::UtcNow
            for ($idx = $State.PendingRunWaits.Count - 1; $idx -ge 0; $idx--) {
                $w = $State.PendingRunWaits[$idx]
                $job = $State.Jobs[$w.JobId]
                if ($null -eq $job) {
                    $State.PendingRunWaits.RemoveAt($idx)
                    continue
                }

                if ($job.Status -ne 'running') {
                    $State.DidWork = $true
                    $State.PendingRunWaits.RemoveAt($idx)
                    $payload = [ordered]@{
                        type = 'result'
                        id   = $w.TaskId
                        ok   = $true
                        data = [ordered]@{
                            status      = $job.Status
                            job_id      = $job.JobId
                            exit_code   = if ($null -ne $job.ExitCode) { [int]$job.ExitCode } else { -1 }
                            stdout      = (Get-RollingTailText -Buf $job.OutTail -TailBytes $DONE_OUTPUT_CAP_BYTES)
                            stderr      = (Get-RollingTailText -Buf $job.ErrTail -TailBytes $DONE_OUTPUT_CAP_BYTES)
                            timed_out   = [bool]$job.TimedOut
                            elapsed_sec = (Get-JobElapsedSec $job)
                        }
                    }
                    try {
                        Send-WsJsonNow -Ws $ws -Payload $payload
                    } catch {
                        Enter-BackoffState -State $State
                        return
                    }
                } elseif ($nowUtc -ge $w.WaitDeadlineUtc) {
                    $State.DidWork = $true
                    $State.PendingRunWaits.RemoveAt($idx)
                    Write-ProLog -Tag 'BG' -TagColor 'Yellow' -Message '转入后台继续执行...' -MsgColor 'Gray'
                    $payload = [ordered]@{
                        type = 'result'
                        id   = $w.TaskId
                        ok   = $true
                        data = [ordered]@{
                            status      = 'running'
                            job_id      = $job.JobId
                            elapsed_sec = (Get-JobElapsedSec $job)
                            stdout_tail = (Get-RollingTailText -Buf $job.OutTail -TailBytes $DEFAULT_TAIL_BYTES)
                            stderr_tail = (Get-RollingTailText -Buf $job.ErrTail -TailBytes $DEFAULT_TAIL_BYTES)
                        }
                    }
                    try {
                        Send-WsJsonNow -Ws $ws -Payload $payload
                    } catch {
                        Enter-BackoffState -State $State
                        return
                    }
                }
            }
        }

        # 3. Send periodic JSON keepalive ping.
        $now = [DateTime]::UtcNow
        if (($now - $State.LastPingUtc).TotalSeconds -ge $State.PingInterval) {
            $State.DidWork = $true
            try {
                Send-WsJsonNow -Ws $ws -Payload ([ordered]@{ type = 'ping' })
                $State.LastPingUtc = $now
            } catch {
                Enter-BackoffState -State $State
                return
            }
        }

        # 4. Detect silent dead sockets.
        if (($now - $State.LastRxUtc).TotalSeconds -gt $State.IdleDeadlineSec) {
            Enter-BackoffState -State $State
            return
        }
    }
}

if (-not $wsBaseUrl) {
    Write-PlainOrColorLine -Text '连接失败：未指定中转服务器地址（请通过对方发送的协助链接运行，或通过 -Url / RELAY_WS_URL 指定）。' -Color 'Red'
    Wait-KeyBeforeExit -SkipPause $noPause
    exit 2
}
if ($wsBaseUrl -notmatch '^wss?://') {
    Write-PlainOrColorLine -Text '连接失败：中转服务器地址格式无效，必须以 ws:// 或 wss:// 开头。' -Color 'Red'
    Wait-KeyBeforeExit -SkipPause $noPause
    exit 2
}

$initialDirectBypass = Test-IsPrivateHost $wsBaseUrl

$state = [PSCustomObject]@{
    BaseUrl            = $wsBaseUrl
    InviteToken        = $inviteToken
    LeaseToken         = ''
    HostName           = ''
    IsAdmin            = $false
    DirectBypassProxy  = $initialDirectBypass
    AttemptBypassProxy = $false
    PingInterval       = $pingInterval
    IdleDeadlineSec  = [Math]::Max(95.0, $pingInterval * 3.5 + 15.0)
    NoPause          = $noPause
    Phase            = 'init'
    BackoffIdx       = 0
    NextReconnectUtc = [DateTime]::UtcNow
    EverRegistered   = $false
    ShouldExit       = $false
    PauseOnExit      = $false
    CleanedUp        = $false
    ExitCode         = 0
    DidWork          = $false
    Ws               = $null
    ConnectCts       = $null
    SessionCts       = $null
    ConnectTask      = $null
    RecvTask         = $null
    RecvBuf          = $null
    RecvSeg          = $null
    MsgStream        = $null
    LastPingUtc      = [DateTime]::UtcNow
    LastRxUtc        = [DateTime]::UtcNow
    Jobs             = @{}
    PendingRunWaits  = (New-Object System.Collections.ArrayList)
}

# Best-effort PowerShell engine exit hook to send bye & kill jobs on window close.
$exitSub = $null
try {
    $exitSub = Register-EngineEvent -SourceIdentifier ([System.Management.Automation.PsEngineEvent]::Exiting) -Action {
        if (-not $state.CleanedUp) {
            $sendBye = ($state.Phase -eq 'open')
            Invoke-GracefulDisconnect -State $state -SendBye $sendBye
        }
    }
} catch {}

try {
    while (-not $state.ShouldExit) {
        Step-ProbeEngine $state
        if (-not $state.DidWork -and -not $state.ShouldExit) {
            Start-Sleep -Milliseconds 50
        }
    }
} finally {
    if ($null -ne $exitSub) {
        try { $null = Unregister-Event -SubscriptionId $exitSub.Id -ErrorAction SilentlyContinue } catch {}
    }
    if (-not $state.CleanedUp) {
        $sendBye = ($state.Phase -eq 'open')
        Invoke-GracefulDisconnect -State $state -SendBye $sendBye
    }
}

if ($state.PauseOnExit) {
    Wait-KeyBeforeExit -SkipPause $state.NoPause
}

if ($state.ExitCode -ne 0) {
    exit $state.ExitCode
}
