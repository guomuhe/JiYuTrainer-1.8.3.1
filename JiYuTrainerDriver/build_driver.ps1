# =============================================================================
# build_driver.ps1 — JiYuTrainer 内核驱动一键编译
# =============================================================================
# 前置条件：
#   1. Visual Studio 2019 或 2022（需要 MSBuild）
#   2. WDK 10（包含 km 内核头文件 + ntoskrnl.lib）
#      下载: https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk
#
# 用法:
#   powershell -ExecutionPolicy Bypass -File build_driver.ps1
#   powershell -ExecutionPolicy Bypass -File build_driver.ps1 -Config Release
#
# 输出:
#   Release\JiYuTrainerDriver.sys  （32 位 WDM 驱动）
# =============================================================================

[CmdletBinding()]
param(
    [ValidateSet("Debug", "Release")]
    [string]$Config = "Release",
    [ValidateSet("Win32", "x64")]
    [string]$Platform = "Win32"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " JiYuTrainer Driver Builder ($Config|$Platform)" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# ── Step 1: 探测 MSBuild ────────────────────────────────────────────────────
$msbuild = $null

# 路径 1: vswhere (VS 2019+)
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    Write-Host "[1/4] vswhere found, locating VS..." -ForegroundColor Gray
    $vsPath = & $vswhere -latest -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" 2>$null | Select-Object -First 1
    if ($vsPath -and (Test-Path $vsPath)) {
        $msbuild = $vsPath
        Write-Host "  -> vswhere MSBuild: $msbuild" -ForegroundColor Green
    }
}

# 路径 2: 硬编码路径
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
        if (Test-Path $c) { $msbuild = $c; Write-Host "  -> hardcoded MSBuild: $msbuild" -ForegroundColor Green; break }
    }
}

# 路径 3: 用 Get-ChildItem 全局搜
if (-not $msbuild) {
    Write-Host "[1/4] vswhere/hardcoded 都没找到，全盘搜 MSBuild.exe..." -ForegroundColor Yellow
    $msbuild = Get-ChildItem "${env:ProgramFiles*}\Microsoft Visual Studio" -Recurse -Filter "MSBuild.exe" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -like "*\Current\Bin\MSBuild.exe" } | Select-Object -First 1 -ExpandProperty FullName
    if ($msbuild) { Write-Host "  -> glob MSBuild: $msbuild" -ForegroundColor Green }
}

if (-not $msbuild) {
    Write-Host ""
    Write-Host "ERROR: 找不到 MSBuild.exe" -ForegroundColor Red
    Write-Host "  请安装 Visual Studio 2019+ (Community 免费) 和 Build Tools" -ForegroundColor Red
    Write-Host "  下载: https://visualstudio.microsoft.com/downloads/" -ForegroundColor Red
    exit 1
}

# ── Step 2: 探测 WDK 版本 ───────────────────────────────────────────────────
Write-Host "[2/4] 探测 WDK km 头文件..." -ForegroundColor Gray
$kmHeader = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\Include" -Recurse -Filter "ntdsam.h" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "Include\\([\d.]+)\\km\\" } |
    ForEach-Object { [PSCustomObject]@{ Path = $_.FullName; Version = [regex]::Match($_.FullName, 'Include\\([\d.]+)\\km').Groups[1].Value } } |
    Sort-Object Version -Descending | Select-Object -First 1

if (-not $kmHeader) {
    Write-Host ""
    Write-Host "ERROR: 找不到 WDK km 头文件 (ntdsam.h / ntddk.h)" -ForegroundColor Red
    Write-Host "  当前机器可能只装了 Windows SDK (um)，没装完整 WDK" -ForegroundColor Red
    Write-Host "  请下载安装 WDK: https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk" -ForegroundColor Red
    Write-Host "  安装时勾选: Driver Development Kits → Windows 10/11 Driver Kit" -ForegroundColor Red
    exit 1
}
$wdkVer = $kmHeader.Version
$wdkRoot = Split-Path (Split-Path (Split-Path $kmHeader.Path -Parent) -Parent) -Parent
Write-Host "  -> WDK $wdkVer at $wdkRoot" -ForegroundColor Green

# ── Step 3: 设置编译环境变量 ────────────────────────────────────────────────
Write-Host "[3/4] 设置编译环境..." -ForegroundColor Gray
# 驱动构建需要的关键环境变量
$env:DDK_INC_PATH = "$wdkRoot\Include\$wdkVer"
$env:DDK_LIB_PATH = "$wdkRoot\Lib\$wdkVer"
$env:PATH = "${env:ProgramFiles(x86)}\Windows Kits\10\bin\$wdkVer\x86;" + $env:PATH

$vcxproj = Join-Path $ScriptDir "JiYuTrainerDriver.vcxproj"
if (-not (Test-Path $vcxproj)) {
    Write-Host "ERROR: 找不到 $vcxproj" -ForegroundColor Red; exit 1
}

# ── Step 4: 编译 ────────────────────────────────────────────────────────────
Write-Host "[4/4] 编译 ${Config}|${Platform}..." -ForegroundColor Gray
& $msbuild $vcxproj "/p:Configuration=$Config" "/p:Platform=$Platform" "/t:Rebuild" "/v:minimal"

if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "ERROR: MSBuild 退出码 $LASTEXITCODE" -ForegroundColor Red
    exit $LASTEXITCODE
}

$sysOut = Join-Path $ScriptDir "..\Release\JiYuTrainerDriver.sys"
Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host " 编译完成!" -ForegroundColor Green
if (Test-Path $sysOut) {
    $size = (Get-Item $sysOut).Length
    $time = (Get-Item $sysOut).LastWriteTime
    Write-Host "  sys 路径 : $sysOut" -ForegroundColor White
    Write-Host "  大小     : $size bytes" -ForegroundColor White
    Write-Host "  时间     : $time" -ForegroundColor White
} else {
    Write-Host "  警告: 找不到 sys 输出文件，请检查 $(Split-Path $sysOut -Parent)" -ForegroundColor Yellow
}
Write-Host "========================================" -ForegroundColor Green
