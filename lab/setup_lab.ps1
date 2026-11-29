<#
.SYNOPSIS
    防守验证靶场 - 环境准备脚本。

.DESCRIPTION
    1. 创建靶场目录结构（fixtures / work / reports）
    2. 从合法文件复制测试夹具到 fixtures/
    3. 生成夹具 SHA-256 基线到 work/baseline.sha256
    4. 环境自检：确认检测器与自测程序存在且可执行

    本脚本不发起网络连接，不修改系统文件，不需要管理员权限。
    所有操作限定在 lab/ 目录内。

.NOTES
    适配环境：Windows 10/11 + Windows PowerShell 5.1。
    编码：UTF-8 with BOM。
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'

# 健壮计算脚本目录
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$projectRoot = Split-Path -Parent $scriptDir
$fixturesDir = Join-Path $scriptDir 'fixtures'
$workDir = Join-Path $scriptDir 'work'
$reportsDir = Join-Path $scriptDir 'reports'

Write-Host ""
Write-Host "=== 防守验证靶场 - 环境准备 ===" -ForegroundColor Cyan
Write-Host "靶场目录: $scriptDir"
Write-Host ""

# 1. 创建目录
foreach ($dir in @($fixturesDir, $workDir, $reportsDir)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Write-Host "[OK] 创建目录: $dir" -ForegroundColor Green
    } else {
        Write-Host "[SKIP] 目录已存在: $dir" -ForegroundColor Yellow
    }
}

# 2. 复制合法测试夹具
$samples = @(
    @{ Src = (Join-Path $projectRoot 'Release\JiYuTrainer.exe'); Dst = 'pe_valid_a.exe' },
    @{ Src = (Join-Path $projectRoot 'Release\sciter.dll');        Dst = 'pe_valid_b.dll' },
    @{ Src = (Join-Path $projectRoot 'README.md');                 Dst = 'non_pe.txt' }
)

Write-Host ""
Write-Host "=== 复制测试夹具（合法文件副本）===" -ForegroundColor Cyan
foreach ($s in $samples) {
    $dst = Join-Path $fixturesDir $s.Dst
    if (-not (Test-Path -LiteralPath $s.Src)) {
        Write-Host "[FAIL] 源文件不存在: $($s.Src)" -ForegroundColor Red
        continue
    }
    Copy-Item -LiteralPath $s.Src -Destination $dst -Force
    Write-Host "[OK] $($s.Dst) <- $($s.Src)" -ForegroundColor Green
}

# 3. 生成 SHA-256 基线
Write-Host ""
Write-Host "=== 生成夹具哈希基线 ===" -ForegroundColor Cyan
$baseline = Join-Path $workDir 'baseline.sha256'
$lines = @()
foreach ($s in $samples) {
    $dst = Join-Path $fixturesDir $s.Dst
    if (Test-Path -LiteralPath $dst) {
        $hash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
        $lines += "$hash  $($s.Dst)"
        Write-Host "  $($s.Dst): $hash" -ForegroundColor Gray
    }
}
$lines | Set-Content -LiteralPath $baseline -Encoding ASCII
Write-Host "[OK] 基线已写入: $baseline" -ForegroundColor Green

# 4. 环境自检
Write-Host ""
Write-Host "=== 环境自检 ===" -ForegroundColor Cyan
$detector = Join-Path $projectRoot 'tools\herpaderp-detector\build\herpaderp-detector.exe'
$selftest = Join-Path $projectRoot 'tools\herpaderp-detector\tests\detect_self_test.exe'
$allOk = $true

foreach ($exe in @($detector, $selftest)) {
    if (Test-Path -LiteralPath $exe) {
        Write-Host "[OK] 存在: $exe" -ForegroundColor Green
    } else {
        Write-Host "[MISSING] 缺少: $exe" -ForegroundColor Red
        $allOk = $false
    }
}

Write-Host ""
if ($allOk) {
    Write-Host "环境准备完成。可执行: .\run_validation.ps1" -ForegroundColor Green
    exit 0
} else {
    Write-Host "环境不完整：请先编译检测器与自测程序（见检测器 README）。" -ForegroundColor Yellow
    exit 1
}
