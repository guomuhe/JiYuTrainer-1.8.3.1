<#
.SYNOPSIS
    为 JiYuTrainer 配置 Microsoft Defender 白名单（排除项）。

.DESCRIPTION
    以管理员身份运行时，向 Defender 添加/删除/查看排除项，避免误报干扰。
    支持三种操作：
      - Add    : 添加排除（默认）
      - Remove : 删除之前添加的排除
      - List   : 列出当前排除项

    排除范围遵循最小权限原则，仅排除本项目 Release 目录及相关进程，
    不使用通配符大范围排除，避免降低系统整体防护。

.PARAMETER Action
    操作类型：Add / Remove / List，默认 Add。

.PARAMETER ReleaseDir
    发布目录路径，默认取脚本上一级的 Release 目录。

.PARAMETER IncludeProcess
    是否同时添加进程排除（按进程名）。默认开启。

.EXAMPLE
    以管理员身份打开 PowerShell，然后执行：
    .\defender-exclusions.ps1 -Action Add
    .\defender-exclusions.ps1 -Action List
    .\defender-exclusions.ps1 -Action Remove

.NOTES
    适配环境：Windows 10/11 + Microsoft Defender（Windows 安全中心）。
    必须为管理员权限运行，否则 Add/Remove 会失败。
    第三方杀软的白名单配置请参照 docs/antivirus-whitelist-guide.md。
#>

[CmdletBinding()]
param(
    [ValidateSet('Add', 'Remove', 'List')]
    [string]$Action = 'Add',

    [string]$ReleaseDir,

    [switch]$IncludeProcess
)

# 健壮计算脚本目录（兼容 PowerShell 5.1 下 PSScriptRoot 可能为空的情况）
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ReleaseDir) {
    $ReleaseDir = Join-Path (Split-Path -Parent $scriptDir) 'Release'
}

# 需要排除的进程名（仅本项目可执行文件）
$ProcessNames = @(
    'JiYuTrainer.exe',
    'JiYuTrainerHooks.dll',
    'KernelCallbackCleaner.exe'
)

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-DefenderAvailable {
    return (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) -ne $null
}

function Show-Exclusions {
    Write-Host ""
    Write-Host "=== 当前 Defender 排除项 ===" -ForegroundColor Cyan
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        Write-Host ""
        Write-Host "[排除路径]" -ForegroundColor Yellow
        $paths = @($pref.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A' })
        if ($paths.Count -gt 0) { $paths | ForEach-Object { Write-Host "  $_" } }
        else { Write-Host "  (无，或需管理员权限查看)" }

        Write-Host ""
        Write-Host "[排除进程]" -ForegroundColor Yellow
        $procs = @($pref.ExclusionProcess | Where-Object { $_ -and $_ -notmatch '^N/A' })
        if ($procs.Count -gt 0) { $procs | ForEach-Object { Write-Host "  $_" } }
        else { Write-Host "  (无，或需管理员权限查看)" }

        Write-Host ""
        Write-Host "[排除扩展名]" -ForegroundColor Yellow
        $exts = @($pref.ExclusionExtension | Where-Object { $_ -and $_ -notmatch '^N/A' })
        if ($exts.Count -gt 0) { $exts | ForEach-Object { Write-Host "  $_" } }
        else { Write-Host "  (无，或需管理员权限查看)" }
        Write-Host ""
    }
    catch {
        Write-Error "读取排除项失败：$($_.Exception.Message)"
        Write-Host "提示：查看排除项同样需要管理员权限。" -ForegroundColor Yellow
    }
}

# 主流程
if (-not (Get-DefenderAvailable)) {
    Write-Error "未检测到 Microsoft Defender cmdlet（Add-MpPreference）。本项目可能未启用 Defender。"
    exit 1
}

if ($Action -eq 'List') {
    Show-Exclusions
    exit 0
}

if (-not (Test-IsAdmin)) {
    Write-Error "需要管理员权限。请右键 PowerShell，以管理员身份运行，然后重新执行。"
    exit 1
}

$resolvedDir = (Resolve-Path -LiteralPath $ReleaseDir -ErrorAction SilentlyContinue).Path
if (-not $resolvedDir) {
    Write-Error "Release 目录不存在：$ReleaseDir"
    exit 1
}

Write-Host "目标目录：$resolvedDir" -ForegroundColor Cyan
Write-Host "操作：$Action"
Write-Host ""

try {
    switch ($Action) {
        'Add' {
            # 目录排除：覆盖该目录下所有文件（含内嵌 DLL 的主程序）
            Add-MpPreference -ExclusionPath $resolvedDir -ErrorAction Stop
            Write-Host "[OK] 已添加目录排除：$resolvedDir" -ForegroundColor Green

            if ($IncludeProcess) {
                foreach ($proc in $ProcessNames) {
                    Add-MpPreference -ExclusionProcess $proc -ErrorAction Stop
                    Write-Host "[OK] 已添加进程排除：$proc" -ForegroundColor Green
                }
            }
            Write-Host ""
            Write-Host "添加完成。建议运行： .\defender-exclusions.ps1 -Action List" -ForegroundColor Green
            Write-Host ""
        }
        'Remove' {
            Remove-MpPreference -ExclusionPath $resolvedDir -ErrorAction Stop
            Write-Host "[OK] 已移除目录排除：$resolvedDir" -ForegroundColor Green

            if ($IncludeProcess) {
                foreach ($proc in $ProcessNames) {
                    Remove-MpPreference -ExclusionProcess $proc -ErrorAction SilentlyContinue
                    Write-Host "[OK] 已移除进程排除：$proc" -ForegroundColor Green
                }
            }
            Write-Host ""
            Write-Host "移除完成。Defender 防护已恢复默认。" -ForegroundColor Green
            Write-Host ""
        }
    }
}
catch {
    Write-Error "操作失败：$($_.Exception.Message)"
    exit 1
}
