# =============================================================================
# build_driver.ps1 — JiYuTrainer 内核驱动一键编译（x86 + x64 双平台）
# =============================================================================
# 前置条件：
#   1. Visual Studio 2019 或 2022（需要 MSBuild）
#   2. WDK 10（包含 km 内核头文件 + ntoskrnl.lib x86 和 x64）
#      下载: https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk
#
# 用法:
#   powershell -ExecutionPolicy Bypass -File build_driver.ps1                # 编 Release 双平台
#   powershell -ExecutionPolicy Bypass -File build_driver.ps1 -Platform x64  # 只编 x64
#   powershell -ExecutionPolicy Bypass -File build_driver.ps1 -Platforms x86,x64  # 显式指定
#
# 输出（Release\ 目录下）:
#   JiYuTrainerDriver_x86.sys   — 32 位 WDM 驱动
#   JiYuTrainerDriver_x64.sys   — 64 位 WDM 驱动
# =============================================================================

[CmdletBinding()]
param(
    [ValidateSet("Debug", "Release")]
    [string]$Config = "Release",

    # 同时支持 -Platform (单选) 和 -Platforms (多选逗号分隔)
    [ValidateSet("Win32", "x64")]
    [string]$Platform,

    [string]$Platforms
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

# ── 解析目标平台 ────────────────────────────────────────────────────────────
if ($Platforms) {
    $targets = $Platforms -split "," | ForEach-Object { $_.Trim() }
} elseif ($Platform) {
    $targets = @($Platform)
} else {
    $targets = @("Win32", "x64")   # 默认双平台
}

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " JiYuTrainer Driver Builder ($Config)" -ForegroundColor Cyan
Write-Host " Targets: $($targets -join ', ')" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# ── Step 1: 探测 MSBuild ────────────────────────────────────────────────────
$msbuild = $null
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    Write-Host "[1/4] vswhere found, locating MSBuild..." -ForegroundColor Gray
    $vsPath = & $vswhere -latest -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" 2>$null | Select-Object -First 1
    if ($vsPath -and (Test-Path $vsPath)) {
        $msbuild = $vsPath
        Write-Host "  -> vswhere MSBuild: $msbuild" -ForegroundColor Green
    }
}
if (-not $msbuild) {
    $candidates = @(
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2019\Community\MSBuild\Current\Bin\MSBuild.exe",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2019\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $msbuild = $c; break }
    }
}
if (-not $msbuild) {
    Write-Host ""
    Write-Host "ERROR: 找不到 MSBuild.exe" -ForegroundColor Red
    Write-Host "  请安装 Visual Studio 2019+ (Community 免费) 和 Build Tools" -ForegroundColor Red
    exit 1
}

# ── Step 2: 探测 WDK 版本 ───────────────────────────────────────────────────
Write-Host "[2/4] 探测 WDK km 头文件..." -ForegroundColor Gray
$kmHeader = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\Include" -Recurse -Filter "ntddk.h" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "Include\\([\d.]+)\\km\\" } |
    ForEach-Object { [PSCustomObject]@{ Path = $_.FullName; Version = [regex]::Match($_.FullName, 'Include\\([\d.]+)\\km').Groups[1].Value } } |
    Sort-Object Version -Descending | Select-Object -First 1

if (-not $kmHeader) {
    Write-Host ""
    Write-Host "ERROR: 找不到 WDK km 头文件 (ntddk.h)" -ForegroundColor Red
    Write-Host "  当前机器可能只装了 Windows SDK (um)，没装完整 WDK" -ForegroundColor Red
    Write-Host "  请下载安装 WDK: https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk" -ForegroundColor Red
    Write-Host "  安装时勾选: Driver Development Kits -> Windows 10/11 Driver Kit" -ForegroundColor Red
    exit 1
}
$wdkVer = $kmHeader.Version
$wdkRoot = Split-Path (Split-Path (Split-Path $kmHeader.Path -Parent) -Parent) -Parent
Write-Host "  -> WDK $wdkVer at $wdkRoot" -ForegroundColor Green

# 同时验证 x86 和 x64 的 km lib 是否存在
$kmLibs = @{}
foreach ($t in $targets) {
    $arch = if ($t -eq "Win32") { "x86" } else { "x64" }
    $libPath = "${wdkRoot}\Lib\${wdkVer}\km\${arch}\ntoskrnl.lib"
    if (-not (Test-Path $libPath)) {
        Write-Host "ERROR: 缺少 WDK km lib for $arch : $libPath" -ForegroundColor Red
        exit 1
    }
    $kmLibs[$t] = $libPath
    Write-Host "  -> km lib $($t): $libPath" -ForegroundColor Green
}

# ── Step 3: 设置编译环境变量 ────────────────────────────────────────────────
Write-Host "[3/4] 设置编译环境..." -ForegroundColor Gray
$env:DDK_INC_PATH = "$wdkRoot\Include\$wdkVer"
$env:DDK_LIB_PATH = "$wdkRoot\Lib\$wdkVer"
$env:PATH = "${env:ProgramFiles(x86)}\Windows Kits\10\bin\$wdkVer\x64;" + $env:PATH

$vcxproj = Join-Path $ScriptDir "JiYuTrainerDriver.vcxproj"
if (-not (Test-Path $vcxproj)) {
    Write-Host "ERROR: 找不到 $vcxproj" -ForegroundColor Red; exit 1
}

# ── Step 4: 逐个平台编译 ────────────────────────────────────────────────────
Write-Host "[4/4] 编译..." -ForegroundColor Gray
$allOk = $true

foreach ($t in $targets) {
    Write-Host ""
    Write-Host "  --- $Config | $t ---" -ForegroundColor Cyan
    & $msbuild $vcxproj "/p:Configuration=$Config" "/p:Platform=$t" "/t:Rebuild" "/v:minimal"
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  FAILED: $Config | $t (msbuild exit $LASTEXITCODE)" -ForegroundColor Red
        $allOk = $false
    } else {
        Write-Host "  OK: $Config | $t" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor $(if ($allOk) { 'Green' } else { 'Red' })"
if (-not $allOk) {
    Write-Host " 部分编译失败" -ForegroundColor Red
    exit 1
}

$outDir = Join-Path $ScriptDir "..\Release"
Write-Host " 驱动产物在: $outDir" -ForegroundColor White

foreach ($t in $targets) {
    $archSuffix = if ($t -eq "Win32") { "_x86" } else { "_x64" }
    $sys = Join-Path $outDir "JiYuTrainerDriver${archSuffix}.sys"
    if (Test-Path $sys) {
        $size = (Get-Item $sys).Length
        Write-Host "    $(Split-Path $sys -Leaf) -> $size bytes" -ForegroundColor White
    } else {
        Write-Host "    警告: 找不到 $(Split-Path $sys -Leaf)" -ForegroundColor Yellow
    }
}
Write-Host "========================================" -ForegroundColor Green
