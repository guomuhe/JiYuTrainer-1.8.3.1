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

BOOL KFInjectDll(DWORD pid, LPWSTR dllPath);
