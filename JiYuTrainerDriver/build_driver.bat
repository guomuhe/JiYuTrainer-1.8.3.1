@echo off
rem =============================================================
rem build_driver.bat - JiYuTrainer kernel driver builder (Win32 + x64)
rem Ported from build_driver.ps1 (same MSBuild logic, no PowerShell encoding issues).
rem
rem Usage:
rem   build_driver.bat                          : Release, Win32 + x64
rem   build_driver.bat -Config Debug            : Debug, Win32 + x64
rem   build_driver.bat -Platform x64            : Release, x64 only
rem   build_driver.bat -Platforms Win32,x64     : explicit list
rem   build_driver.bat -Probe                   : detect toolchain only, do not run MSBuild
rem
rem Output: Release\JiYuTrainerDriver_x86.sys / JiYuTrainerDriver_x64.sys
rem         Debug builds go to Release\Debug\ (separate OutDir in the vcxproj)
rem =============================================================
setlocal EnableExtensions EnableDelayedExpansion

set "ScriptDir=%~dp0"
set "CONFIG=Release"
set "PLATFORM="
set "PLATFORMS="
set "PROBE=0"
set "PFX86=%ProgramFiles(x86)%"

:parse
if "%~1"=="" goto parsed
if /i "%~1"=="-Config" (
  set "CONFIG=%~2"
  shift
  shift
  goto parse
)
if /i "%~1"=="-Platform" (
  set "PLATFORM=%~2"
  shift
  shift
  goto parse
)
if /i "%~1"=="-Platforms" (
  set "PLATFORMS=%~2"
  shift
  shift
  goto parse
)
if /i "%~1"=="-Probe" (
  set "PROBE=1"
  shift
  goto parse
)
rem cmd splits "Win32,x64" into separate tokens; collect bare tokens after -Platforms
set "TOK=%~1"
if defined PLATFORMS if not "!TOK:~0,1!"=="-" (
  set "PLATFORMS=!PLATFORMS! !TOK!"
  shift
  goto parse
)
echo [ERROR] Unknown argument: %~1
exit /b 2

:parsed
if /i not "%CONFIG%"=="Release" if /i not "%CONFIG%"=="Debug" (
  echo [ERROR] -Config must be Release or Debug
  exit /b 2
)
if defined PLATFORMS (
  set "TARGETS=%PLATFORMS:,= %"
) else if defined PLATFORM (
  set "TARGETS=%PLATFORM%"
) else (
  set "TARGETS=Win32 x64"
)

for %%t in (%TARGETS%) do (
  if /i not "%%t"=="Win32" if /i not "%%t"=="x64" (
    echo [ERROR] Invalid platform: %%t ^(use Win32 or x64^)
    exit /b 2
  )
)

echo ========================================
echo  JiYuTrainer Driver Builder (%CONFIG%)
echo  Targets: %TARGETS%
echo ========================================

rem ---- Step 1: locate MSBuild ----
echo [1/4] Locating MSBuild...
set "MSBUILD="
set "VSWHERE=!PFX86!\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "!VSWHERE!" (
  for /f "delims=" %%i in ('"!VSWHERE!" -latest -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" 2^>nul') do (
    if not defined MSBUILD if exist "%%i" set "MSBUILD=%%i"
  )
)
if not defined MSBUILD (
  for %%c in (
    "%ProgramFiles%\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\MSBuild.exe"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe"
    "%ProgramFiles%\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
    "!PFX86!\Microsoft Visual Studio\2019\Community\MSBuild\Current\Bin\MSBuild.exe"
    "!PFX86!\Microsoft Visual Studio\2019\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
    "E:\VS2022\MSBuild\Current\Bin\MSBuild.exe"
  ) do if not defined MSBUILD if exist "%%~c" set "MSBUILD=%%~c"
)
if not defined MSBUILD (
  echo [ERROR] MSBuild.exe not found. Install Visual Studio 2019+ and Build Tools.
  exit /b 1
)
echo   -^> !MSBUILD!

rem ---- Step 2: detect WDK (highest version with km\ntddk.h) ----
echo [2/4] Detecting WDK km headers...
set "WDKROOT="
set "WDKVER="
for %%R in ("!PFX86!\Windows Kits\10" "E:\Windows Kits\10" "D:\Windows Kits\10") do (
  if exist "%%~R\Include" (
    for /f "delims=" %%v in ('dir /b /ad /on "%%~R\Include" 2^>nul') do (
      if exist "%%~R\Include\%%v\km\ntddk.h" (
        set "WDKROOT=%%~R"
        set "WDKVER=%%v"
      )
    )
  )
)
if not defined WDKROOT (
  echo [ERROR] WDK km headers ^(ntddk.h^) not found. Install Windows Driver Kit.
  exit /b 1
)
echo   -^> WDK !WDKVER! at !WDKROOT!

rem ---- Step 3: verify km libs for every requested platform ----
echo [3/4] Checking km libs and setting environment...
set "MISSING=0"
for %%t in (%TARGETS%) do (
  set "ARCH=x64"
  if /i "%%t"=="Win32" set "ARCH=x86"
  if not exist "!WDKROOT!\Lib\!WDKVER!\km\!ARCH!\ntoskrnl.lib" (
    echo [ERROR] missing km lib for !ARCH!: !WDKROOT!\Lib\!WDKVER!\km\!ARCH!\ntoskrnl.lib
    set "MISSING=1"
  ) else (
    echo   -^> km lib %%t: !WDKROOT!\Lib\!WDKVER!\km\!ARCH!\ntoskrnl.lib
  )
)
if "%MISSING%"=="1" (
  echo [ERROR] One or more WDK km libs are missing; use -Platforms to build the available target only.
  exit /b 1
)
set "DDK_INC_PATH=!WDKROOT!\Include\!WDKVER!"
set "DDK_LIB_PATH=!WDKROOT!\Lib\!WDKVER!"
set "PATH=!WDKROOT!\bin\!WDKVER!\x64;!PATH!"
set "VCXPROJ=!ScriptDir!JiYuTrainerDriver.vcxproj"
rem Debug outputs go to Release\Debug to avoid overwriting the release driver
if /i "%CONFIG%"=="Debug" (
  set "OUTDIR=!ScriptDir!..\Release\Debug"
) else (
  set "OUTDIR=!ScriptDir!..\Release"
)

if "%PROBE%"=="1" (
  echo [probe] MSBUILD=!MSBUILD!
  echo [probe] DDK_INC_PATH=!DDK_INC_PATH!
  echo [probe] DDK_LIB_PATH=!DDK_LIB_PATH!
  echo [probe] VCXPROJ=!VCXPROJ!
  echo [probe] OUTDIR=!OUTDIR!
  echo [probe] probe done, MSBuild not invoked.
  exit /b 0
)

rem ---- Step 4: build each platform ----
echo [4/4] Building...
set "ALLOK=1"
for %%t in (%TARGETS%) do (
  echo(
  echo   --- %CONFIG% ^| %%t ---
  "!MSBUILD!" "!VCXPROJ!" /p:Configuration=%CONFIG% /p:Platform=%%t /t:Rebuild /v:minimal
  if errorlevel 1 (
    echo   FAILED: %CONFIG% ^| %%t
    set "ALLOK=0"
  ) else (
    echo   OK: %CONFIG% ^| %%t
  )
)

echo(
echo ========================================
if not "%ALLOK%"=="1" (
  echo  Some builds FAILED
  exit /b 1
)
echo  Driver output: !OUTDIR!
for %%t in (%TARGETS%) do (
  set "SUF=_x64"
  if /i "%%t"=="Win32" set "SUF=_x86"
  if exist "!OUTDIR!\JiYuTrainerDriver!SUF!.sys" (
    for %%F in ("!OUTDIR!\JiYuTrainerDriver!SUF!.sys") do echo    %%~nxF -^> %%~zF bytes
  ) else (
    echo    WARNING: JiYuTrainerDriver!SUF!.sys not found
  )
)
echo ========================================
exit /b 0
