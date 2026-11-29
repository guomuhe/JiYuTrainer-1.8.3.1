#include "KernelUtils.h"
#include "KernelUtils.h"
#include "stdafx.h"
#include "JiYuTrainer.h"
#include "DriverLoader.h"
#include "KernelUtils.h"
#include "Logger.h"
#include "NtHlp.h"
#include <winioctl.h>
#include "../JiYuTrainerDriver/IoCtl.h"
#include "../JiYuTrainerDriver/IoStructs.h"

extern HANDLE hKDrv;
extern LoggerInternal * currentLogger;

BOOL KFShutdown()
{
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;
		BOOL rs = DeviceIoControl(hKDrv, CTL_SHUTDOWN, NULL, 0, NULL, 0, &ReturnLength, NULL);
		currentLogger->LogInfo(L"DeviceIoControl CTL_SHUTDOWN %s", rs ? L"TRUE" : L"FALSE");
		if (!rs) currentLogger->LogError(L"DeviceIoControl CTL_SHUTDOWN %d", GetLastError());

		return rs;
	}
	else currentLogger->LogWarn(L"驱动未加载！");
	return false;
}
BOOL KFReboot()
{
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;
		BOOL rs = DeviceIoControl(hKDrv, CTL_REBOOT, NULL, 0, NULL, 0, &ReturnLength, NULL);
		currentLogger->LogInfo(L"DeviceIoControl CTL_REBOOT %s", rs ? L"TRUE" : L"FALSE");
		if(!rs) currentLogger->LogError(L"DeviceIoControl CTL_REBOOT %d",GetLastError());

		return rs;
	}
	else currentLogger->LogWarn(L"驱动未加载！");
	return false;
}
BOOL KForceKill(DWORD pid, NTSTATUS *pStatus)
{
	if (XDriverLoaded())
	{
		NTSTATUS status = STATUS_UNSUCCESSFUL;
		DWORD ReturnLength = 0;
		ULONG_PTR pidb = pid;
		if (DeviceIoControl(hKDrv, CTL_KILL_PROCESS, &pidb, sizeof(ULONG_PTR), &status, sizeof(status), &ReturnLength, NULL))
		{
			if (status == STATUS_SUCCESS)
				return TRUE;
			else currentLogger->LogError(L"CTL_KILL_PROCESS 错误：0x08%X", status);
		}
		else currentLogger->LogError(L"DeviceIoControl CTL_KILL_PROCESS 错误：%d", GetLastError());
		if (pStatus)*pStatus = status;
	}
	else currentLogger->LogWarn(L"驱动未加载！");
	return false;
}
BOOL KFSuspendProcess(DWORD pid)
{
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;
		ULONG_PTR pidb = pid;
		if (DeviceIoControl(hKDrv, CTL_SUSPEND_PROCESS, &pidb, sizeof(ULONG_PTR), NULL, 0, &ReturnLength, NULL))
			return TRUE;
		currentLogger->LogError(L"DeviceIoControl CTL_SUSPEND_PROCESS 错误：%d", GetLastError());
	}
	else currentLogger->LogWarn(L"驱动未加载，无法使用驱动层挂起");
	return FALSE;
}

BOOL KFResumeProcess(DWORD pid)
{
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;
		ULONG_PTR pidb = pid;
		if (DeviceIoControl(hKDrv, CTL_RESUME_PROCESS, &pidb, sizeof(ULONG_PTR), NULL, 0, &ReturnLength, NULL))
			return TRUE;
		currentLogger->LogError(L"DeviceIoControl CTL_RESUME_PROCESS 错误：%d", GetLastError());
	}
	else currentLogger->LogWarn(L"驱动未加载，无法使用驱动层恢复");
	return FALSE;
}

BOOL KFSendDriverinitParam(bool isXp, bool isWin7, ULONG sysBulidVer) {
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;

		JDRV_INITPARAM pidb = { 0 };
		pidb.IsWin7 = isWin7;
		pidb.IsWinXP = isXp;
		pidb.systemVersion = sysBulidVer;
		if (DeviceIoControl(hKDrv, CTL_INITPARAM, &pidb, sizeof(pidb), NULL, 0, &ReturnLength, NULL))
			return TRUE;
		else currentLogger->LogError(L"DeviceIoControl CTL_INITPARAM 错误：%d", GetLastError());
	}
	return false;
}
BOOL KFBeforeUnInitDriver()
{
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;
		if (DeviceIoControl(hKDrv, CTL_UNINIT, NULL, NULL, NULL, NULL, &ReturnLength, NULL))
			return TRUE;
		else currentLogger->LogError(L"DeviceIoControl CTL_UNINIT 错误：%d", GetLastError());
	}
	return false;
}
BOOL KFInstallSelfProtect()
{
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;
		ULONG_PTR pidb = GetCurrentProcessId();
		if (DeviceIoControl(hKDrv, CTL_INITSELFPROTECT, &pidb, sizeof(pidb), NULL, NULL, &ReturnLength, NULL))
				return TRUE;
		else currentLogger->LogError(L"DeviceIoControl CTL_INITSELFPROTECT 错误：%d", GetLastError());
	}
	return false;
}
BOOL KFUnInstallSelfProtect()
{
	if (XDriverLoaded())
	{
		DWORD ReturnLength = 0;
		if (DeviceIoControl(hKDrv, CTL_CLIENT_QUIT, NULL, NULL, NULL, NULL, &ReturnLength, NULL))
			return TRUE;
		else currentLogger->LogError(L"DeviceIoControl CTL_CLIENT_QUIT 错误：%d", GetLastError());
	}
	return false;
}

BOOL KFInjectDll(DWORD pid, LPWSTR dllPath) {
	if (XDriverLoaded())
	{

	}
	else currentLogger->LogWarn(L"驱动未加载！");
	return false;
}

// ── ActiveProcessLinks 链表隐藏 ──────────────────────────────────────
// 让 CreateToolhelp32Snapshot / NtQuerySystemInformation 枚举不到目标 PID
// 底层驱动操作内核 EPROCESS->ActiveProcessLinks 双链表，运行时动态探测偏移
//
// 静默降级：驱动未加载 / 驱动版本不支持时返回 FALSE，不抛异常
BOOL KFHideFromToolhelp(DWORD pid)
{
	if (!XDriverLoaded()) return FALSE;
	DWORD ReturnLength = 0;
	ULONG_PTR pidb = pid;
	BOOL ok = DeviceIoControl(hKDrv, CTL_HIDE_FROM_TOOLHELP, &pidb, sizeof(pidb),
	                          NULL, 0, &ReturnLength, NULL);
	if (ok) {
		currentLogger->LogInfo(L"[HiddenProc] PID=%lu 已从 ActiveProcessLinks 摘除", pid);
	} else {
		DWORD err = GetLastError();
		currentLogger->LogWarn(L"[HiddenProc] CTL_HIDE_FROM_TOOLHELP 失败: PID=%lu err=%lu（驱动可能不支持）", pid, err);
	}
	return ok;
}

BOOL KFUnhideFromToolhelp(DWORD pid)
{
	if (!XDriverLoaded()) return FALSE;
	DWORD ReturnLength = 0;
	ULONG_PTR pidb = pid;
	BOOL ok = DeviceIoControl(hKDrv, CTL_UNHIDE_FROM_TOOLHELP, &pidb, sizeof(pidb),
	                          NULL, 0, &ReturnLength, NULL);
	if (ok) {
		currentLogger->LogInfo(L"[HiddenProc] PID=%lu 已恢复 ActiveProcessLinks", pid);
	} else {
		currentLogger->LogWarn(L"[HiddenProc] CTL_UNHIDE_FROM_TOOLHELP 失败: PID=%lu err=%lu", pid, GetLastError());
	}
	return ok;
}

