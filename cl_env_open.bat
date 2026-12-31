@echo off
rem Double-click launcher: opens a cmd window with MSVC x86 env at project dir
cmd /k "call "%~dp0cl_env.bat""
