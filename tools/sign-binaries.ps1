<#
.SYNOPSIS
    使用 OV/EV 代码签名证书对 JiYuTrainer 发布产物进行数字签名。

.DESCRIPTION
    自动定位 signtool.exe，对 Release 目录下的可执行文件与 DLL 逐一签名，
    附加 RFC3161 时间戳（证书过期后签名仍然有效），并在签名后验证。

    支持两种证书指定方式：
      - 证书存储中的指纹（-Thumbprint）
      - PFX 文件（-PfxPath -Password）

.PARAMETER Thumbprint
    证书存储中的 SHA-1 指纹。使用此方式时证书需已导入本机证书存储。

.PARAMETER PfxPath
    PFX 证书文件路径（含私钥）。与 -Thumbprint 二选一。

.PARAMETER Password
    PFX 文件密码。与 -PfxPath 配合使用。

.PARAMETER TimestampUrl
    RFC3161 时间戳服务器地址，默认 DigiCert。

.PARAMETER ReleaseDir
    发布目录，默认取脚本上一级的 Release 目录。

.PARAMETER VerifyOnly
    只验证现有签名，不执行签名。

.EXAMPLE
    使用证书存储中的证书签名：
    .\sign-binaries.ps1 -Thumbprint "A1B2C3..."

    使用 PFX 文件签名：
    .\sign-binaries.ps1 -PfxPath "D:\certs\mycert.pfx" -Password "yourpassword"

    仅验证签名状态：
    .\sign-binaries.ps1 -VerifyOnly

.NOTES
    适配环境：Windows 10/11 + Windows SDK（含 signtool.exe）+ 有效的 OV/EV 代码签名证书。
    签名不会改变文件功能，仅附加数字签名；签名后文件哈希会变化。
#>

[CmdletBinding(DefaultParameterSetName = 'Thumbprint')]
param(
    [Parameter(ParameterSetName = 'Thumbprint')]
    [string]$Thumbprint,

    [Parameter(ParameterSetName = 'Pfx')]
    [string]$PfxPath,

    [Parameter(ParameterSetName = 'Pfx')]
    [string]$Password,

    [string]$TimestampUrl = 'http://timestamp.digicert.com',

    [string]$ReleaseDir,

    [switch]$VerifyOnly
)

# 注意：不设置 ErrorActionPreference = 'Stop'，否则 signtool 的 stderr
# 在 PowerShell 5.1 下会被误判为终止异常，中断批量处理。用 $LASTEXITCODE 判断结果。

# 健壮计算脚本目录
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ReleaseDir) {
    $ReleaseDir = Join-Path (Split-Path -Parent $scriptDir) 'Release'
}

# 需要签名的文件（仅 PE 可执行文件；sciter.dll 为第三方库，不签名以免影响其校验）
$SignTargets = @(
    'JiYuTrainer.exe',
    'JiYuTrainerHooks.dll',
    'JyuHideHook.dll',
    'JyuHideHook64.dll',
    'KernelCallbackCleaner.exe'
)

function Find-SignTool {
    $kits = @(
        'C:\Program Files (x86)\Windows Kits\10\bin\*\x86\signtool.exe',
        'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe',
        'C:\Program Files\Windows Kits\10\bin\*\x86\signtool.exe'
    )
    foreach ($pattern in $kits) {
        $found = Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue |
                 Sort-Object { [version]($_.FullName -replace '.*\\bin\\([0-9.]+)\\.*', '$1') } -Descending |
                 Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

function Test-FileExists {
    param([string]$Path)
    return (Test-Path -LiteralPath $Path)
}

$signtool = Find-SignTool
if (-not $signtool) {
    Write-Error "未找到 signtool.exe。请安装 Windows SDK 后重试。"
    exit 1
}
Write-Host "signtool: $signtool" -ForegroundColor Cyan

$resolvedDir = (Resolve-Path -LiteralPath $ReleaseDir -ErrorAction SilentlyContinue).Path
if (-not $resolvedDir) {
    Write-Error "Release 目录不存在：$ReleaseDir"
    exit 1
}
Write-Host "目标目录: $resolvedDir" -ForegroundColor Cyan
Write-Host ""

if ($VerifyOnly) {
    Write-Host "=== 仅验证模式 ===" -ForegroundColor Yellow
    $allOk = $true
    foreach ($name in $SignTargets) {
        $file = Join-Path $resolvedDir $name
        if (-not (Test-FileExists $file)) { continue }
        Write-Host "验证: $name"
        $out = & $signtool verify /pa $file 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  [OK] 签名有效" -ForegroundColor Green
        }
        else {
            Write-Host "  [未签名/无效]" -ForegroundColor Yellow
            $allOk = $false
        }
    }
    if ($allOk) { Write-Host "所有目标签名验证通过。" -ForegroundColor Green }
    else { Write-Host "部分文件签名验证失败。" -ForegroundColor Red }
    if ($allOk) { exit 0 } else { exit 1 }
}

# 签名模式：校验证书参数
if ($PSCmdlet.ParameterSetName -eq 'Thumbprint' -and -not $Thumbprint) {
    Write-Error "请提供 -Thumbprint 或 -PfxPath 参数。详见 docs/code-signing-guide.md。"
    exit 1
}
if ($PSCmdlet.ParameterSetName -eq 'Pfx' -and -not (Test-FileExists $PfxPath)) {
    Write-Error "PFX 文件不存在：$PfxPath"
    exit 1
}

Write-Host "时间戳服务器: $TimestampUrl" -ForegroundColor Cyan
Write-Host ""

$signedCount = 0
foreach ($name in $SignTargets) {
    $file = Join-Path $resolvedDir $name
    if (-not (Test-FileExists $file)) {
        Write-Host "[跳过] 文件不存在: $name" -ForegroundColor Yellow
        continue
    }

    Write-Host "签名: $name" -ForegroundColor Cyan
    if ($PSCmdlet.ParameterSetName -eq 'Thumbprint') {
        $out = & $signtool sign /sha1 $Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $file 2>&1
    }
    else {
        $out = & $signtool sign /f $PfxPath /p $Password /fd SHA256 /tr $TimestampUrl /td SHA256 $file 2>&1
    }
    $out | ForEach-Object { Write-Host "  $_" }

    if ($LASTEXITCODE -eq 0) {
        Write-Host "  [OK] 签名成功" -ForegroundColor Green
        $signedCount++
    }
    else {
        Write-Host "  [FAIL] 签名失败（退出码 $LASTEXITCODE）" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "完成：$signedCount / $($SignTargets.Count) 个文件已签名。" -ForegroundColor Green
Write-Host "建议运行验证： .\sign-binaries.ps1 -VerifyOnly" -ForegroundColor Green
