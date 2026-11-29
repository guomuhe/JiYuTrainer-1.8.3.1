<#
.SYNOPSIS
    防守验证靶场 - 验证执行脚本。

.DESCRIPTION
    依次执行 4 个测试用例：
      TC-01 数据层自测（detect_self_test）
      TC-02 全进程只读扫描（herpaderp-detector）
      TC-03 指定进程扫描（当前 PowerShell PID）
      TC-04 夹具哈希完整性校验

    汇总结果写入 reports/validation-latest.txt。
    本脚本不发起网络连接，不修改进程，不需要管理员权限。

.NOTES
    适配环境：Windows 10/11 + Windows PowerShell 5.1。
    编码：UTF-8 with BOM。
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$projectRoot = Split-Path -Parent $scriptDir
$fixturesDir = Join-Path $scriptDir 'fixtures'
$workDir = Join-Path $scriptDir 'work'
$reportsDir = Join-Path $scriptDir 'reports'

$detector = Join-Path $projectRoot 'tools\herpaderp-detector\build\herpaderp-detector.exe'
$selftest = Join-Path $projectRoot 'tools\herpaderp-detector\tests\detect_self_test.exe'
$baseline = Join-Path $workDir 'baseline.sha256'
$reportPath = Join-Path $reportsDir 'validation-latest.txt'

# 结果收集
$results = @()
$passCount = 0
$failCount = 0

function Add-Result {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail)
    $script:results += "[{0}] {1}: {2}`n    {3}" -f $Id, $Name, $Status, $Detail
    if ($Status -eq 'PASS') { $script:passCount++ } else { $script:failCount++ }
}

Write-Host ""
Write-Host "=== 防守验证靶场 - 执行验证 ===" -ForegroundColor Cyan
Write-Host ""

# TC-01 数据层自测
Write-Host "[TC-01] 数据层自测..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $selftest) {
    $output = & $selftest 2>&1 | Out-String
    $code = $LASTEXITCODE
    Write-Host $output
    if ($code -eq 0) {
        Add-Result 'TC-01' '数据层自测' 'PASS' '6/6 断言通过'
    } else {
        Add-Result 'TC-01' '数据层自测' 'FAIL' "退出码 $code，输出见控制台"
    }
} else {
    Add-Result 'TC-01' '数据层自测' 'FAIL' "自测程序不存在: $selftest"
}

# TC-02 全进程扫描
Write-Host ""
Write-Host "[TC-02] 全进程只读扫描..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $detector) {
    $output = & $detector 2>&1 | Out-String
    $code = $LASTEXITCODE
    Write-Host $output
    if ($code -eq 0) {
        Add-Result 'TC-02' '全进程扫描' 'PASS' '未发现可疑进程'
    } elseif ($code -eq 2) {
        Add-Result 'TC-02' '全进程扫描' 'REVIEW' '发现可疑进程，需人工确认（退出码 2）'
    } else {
        Add-Result 'TC-02' '全进程扫描' 'FAIL' "退出码 $code"
    }
} else {
    Add-Result 'TC-02' '全进程扫描' 'FAIL' "检测器不存在: $detector"
}

# TC-03 指定进程扫描
Write-Host ""
Write-Host "[TC-03] 指定进程扫描..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $detector) {
    $currentPid = $PID
    $output = & $detector $currentPid 2>&1 | Out-String
    $code = $LASTEXITCODE
    Write-Host $output
    if ($code -eq 0) {
        Add-Result 'TC-03' '指定进程扫描' 'PASS' "PID=$currentPid 未发现异常"
    } else {
        Add-Result 'TC-03' '指定进程扫描' 'FAIL' "PID=$currentPid 退出码 $code"
    }
} else {
    Add-Result 'TC-03' '指定进程扫描' 'FAIL' "检测器不存在: $detector"
}

# TC-04 夹具完整性
Write-Host ""
Write-Host "[TC-04] 夹具哈希完整性..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $baseline) {
    $mismatch = 0
    $total = 0
    foreach ($line in Get-Content -LiteralPath $baseline) {
        if ($line -match '^([A-Fa-f0-9]{64})\s+(.+)$') {
            $expected = $Matches[1]
            $name = $Matches[2]
            $path = Join-Path $fixturesDir $name
            $total++
            if (Test-Path -LiteralPath $path) {
                $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                if ($actual -ne $expected) {
                    Write-Host "  [MISMATCH] $name" -ForegroundColor Red
                    $mismatch++
                }
            } else {
                Write-Host "  [MISSING] $name" -ForegroundColor Red
                $mismatch++
            }
        }
    }
    if ($mismatch -eq 0) {
        Add-Result 'TC-04' '夹具完整性' 'PASS' "$total/$total 哈希一致"
    } else {
        Add-Result 'TC-04' '夹具完整性' 'FAIL' "$mismatch/$total 不一致"
    }
} else {
    Add-Result 'TC-04' '夹具完整性' 'FAIL' "基线不存在: $baseline"
}

# 生成报告
$timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
$hostname = $env:COMPUTERNAME
$username = $env:USERNAME

$report = @"
========================================
 JiYuTrainer 检测器验证报告
 时间: $timestamp
 主机: $hostname
 用户: $username
========================================

$($results -join "`n`n")

========================================
 总结: $passCount PASS / $failCount FAIL/REVIEW
========================================
"@

$report | Set-Content -LiteralPath $reportPath -Encoding UTF8

Write-Host ""
Write-Host "=== 报告已生成: $reportPath ===" -ForegroundColor Cyan
Write-Host $report
Write-Host ""

if ($failCount -eq 0) { exit 0 } else { exit 1 }
