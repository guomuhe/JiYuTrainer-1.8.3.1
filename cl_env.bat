@echo off
rem ============================================================
rem cl_env.bat - Init MSVC cl.exe build env (x86 / 32-bit target)
rem Usage (in cmd):
rem   cd /d D:\code\JiYuTrainer-1.8.3.1
rem   call cl_env.bat
rem For double-click launch, use cl_env_open.bat instead.
rem ============================================================
call "E:\VS2022\VC\Auxiliary\Build\vcvarsall.bat" x86

rem Fallback: if SDK detection failed (e.g. registry unavailable),
rem set Windows SDK 10.0.26100.0 paths manually.
if not defined WindowsSdkDir set "WindowsSdkDir=C:\Program Files (x86)\Windows Kits\10\"
if not defined WindowsSDKVersion set "WindowsSDKVersion=10.0.26100.0\"
set "SDK_INC=%WindowsSdkDir%Include\%WindowsSDKVersion%"
set "SDK_LIB=%WindowsSdkDir%Lib\%WindowsSDKVersion%"
set "INCLUDE=%SDK_INC%ucrt;%SDK_INC%shared;%SDK_INC%um;%SDK_INC%winrt;%SDK_INC%cppwinrt;%INCLUDE%"
set "LIB=%SDK_LIB%ucrt\x86;%SDK_LIB%um\x86;%LIB%"
set "LIBPATH=%SDK_LIB%ucrt\x86;%SDK_LIB%um\x86;%LIBPATH%"

cd /d "%~dp0"
echo MSVC x86 build env ready. Work dir: %CD%
