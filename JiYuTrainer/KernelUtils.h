#pragma once
#include "stdafx.h"
#include "NtHlp.h"

BOOL KFShutdown();
BOOL KFReboot();
BOOL KForceKill(DWORD pid, NTSTATUS * pStatus);

// 驱动层进程挂起/恢复（对应用户层失败的兜底，需驱动已加载）
BOOL KFSuspendProcess(DWORD pid);
BOOL KFResumeProcess(DWORD pid);

BOOL KFSendDriverinitParam(bool isXp, bool isWin7, ULONG sysBulidVer);
BOOL KFBeforeUnInitDriver();
BOOL KFInstallSelfProtect();
BOOL KFUnInstallSelfProtect();

// 驱动层：从 ActiveProcessLinks 链表隐藏 / 恢复自身进程
// 隐藏后 CreateToolhelp32Snapshot / NtQuerySystemInformation 枚举不到
// 驱动必须已加载；失败时不影响主流程（返回 FALSE 让调用方静默降级）
BOOL KFHideFromToolhelp(DWORD pid);
BOOL KFUnhideFromToolhelp(DWORD pid);

BOOL KFInjectDll(DWORD pid, LPWSTR dllPath);
