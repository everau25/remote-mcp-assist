param(
    [ValidateSet("Allow", "Remove", "Status")]
    [string]$Action = "Allow",

    [ValidateRange(1, 65535)]
    [int]$Port = 19443
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
}

$RuleName = "Remote MCP Assist LAN"
$RuleDesc = "Allow inbound LAN or Virtual LAN connections to Remote MCP Assist local relay (Private network profile only)."

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Show-FirewallStatus {
    $rules = @(Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)
    if ($rules.Count -eq 0) {
        Write-Host "[INFO] 当前未安装防火墙规则: $RuleName" -ForegroundColor Yellow
        Write-Host "如需放行局域网入站端口，请右键以「管理员身份运行」PowerShell 后执行："
        Write-Host "  .\scripts\lan-firewall.ps1 -Action Allow -Port $Port"
        return
    }

    Write-Host "[OK] 已找到 $($rules.Count) 条防火墙规则 ($RuleName):" -ForegroundColor Green
    foreach ($r in $rules) {
        $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
        $portStr = if ($pf -and $pf.LocalPort) { ($pf.LocalPort -join ",") } else { "?" }
        $protoStr = if ($pf -and $pf.Protocol) { $pf.Protocol } else { "?" }
        Write-Host ("  - Enabled={0} | Direction={1} | Action={2} | Profile={3} | {4}/{5}" -f $r.Enabled, $r.Direction, $r.Action, $r.Profile, $protoStr, $portStr)
    }
}

if ($Action -eq "Status") {
    Show-FirewallStatus
    exit 0
}

if (-not (Test-IsAdministrator)) {
    Write-Host "[ERR] 修改 Windows Defender 防火墙规则需要管理员权限。" -ForegroundColor Red
    Write-Host ""
    Write-Host "请按以下步骤手动以管理员权限运行（本脚本绝不静默提权）：" -ForegroundColor Yellow
    Write-Host "  1. 在开始菜单搜索 PowerShell，右键点击「以管理员身份运行」"
    Write-Host "  2. 切换到项目目录后执行:"
    Write-Host "     .\scripts\lan-firewall.ps1 -Action $Action -Port $Port"
    exit 1
}

if ($Action -eq "Allow") {
    $existing = @(Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
        $null = Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction Stop
    }

    $null = New-NetFirewallRule `
        -DisplayName $RuleName `
        -Description $RuleDesc `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $Port `
        -Profile Private `
        -Enabled True

    Write-Host "[OK] 已放行 Windows 防火墙入站规则: $RuleName" -ForegroundColor Green
    Write-Host "  协议/端口: TCP $Port"
    Write-Host "  生效范围:  仅限「专用网络 (Private)」配置文件（公用网络不放行）"
    Write-Host ""
    Write-Host "提示:" -ForegroundColor Cyan
    Write-Host "  - 如果当前 Wi-Fi 在 Windows 中被标记为「公用网络」，请在「设置 -> 网络和 Internet」中切换为「专用网络」。"
    Write-Host "  - 协助结束不再需要时，可随时撤销该规则: .\scripts\lan-firewall.ps1 -Action Remove"
    exit 0
}

if ($Action -eq "Remove") {
    $existing = @(Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)
    if ($existing.Count -eq 0) {
        Write-Host "[INFO] 未找到规则 $RuleName，无需清理。" -ForegroundColor Yellow
        exit 0
    }

    $null = Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction Stop
    Write-Host "[OK] 已撤销并清理 Windows 防火墙规则: $RuleName" -ForegroundColor Green
    exit 0
}
