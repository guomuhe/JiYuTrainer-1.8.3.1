#include "stdafx.h"
#include "TrainerWorker.h"
#include "JiYuTrainer.h"
#include "AppPublic.h"
#include "NtHlp.h"
#include "PathHelper.h"
#include "StringHlp.h"
#include "MsgCenter.h"
#include "StringSplit.h"
#include "DriverLoader.h"
#include "KernelUtils.h"
#include "SysHlp.h"
#include "SettingHlp.h"
#include "RegHlp.h"
#include "NTDExt.h"
#include "MythwareExt.h"
#include "OpChain.h"
#include "inject.h"
#include "window_utils.h"
#include "Resource.h"
#include <tlhelp32.h>

extern JTApp *currentApp;
extern LoggerInternal * currentLogger;

TrainerWorkerInternal * TrainerWorkerInternal::currentTrainerWorker = nullptr;

extern NtQuerySystemInformationFun NtQuerySystemInformation;

using namespace std;

#define TIMER_RESET_PID 40115
#define TIMER_CK 40116

PSYSTEM_PROCESSES current_system_process = NULL;

TrainerWorkerInternal::TrainerWorkerInternal()
{
	currentTrainerWorker = this;

	//For message box center
	hMsgBoxHook = SetWindowsHookEx(
		WH_CBT,        // Type of hook 
		CBTProc,        // Hook procedure (see below)
		NULL,         // Module handle. Must be NULL (see docs)
		GetCurrentThreadId()  // Only install for THIS thread!!!
	);
}
TrainerWorkerInternal::~TrainerWorkerInternal()
{
	if (hDesktop) {
		CloseDesktop(hDesktop);
		hDesktop = NULL;
	}

	UnhookWindowsHookEx(hMsgBoxHook);

	StopInternal();
	ClearProcess();

	currentTrainerWorker = nullptr;
}

void TrainerWorkerInternal::Init()
{
	hDesktop = OpenDesktop(L"Default", 0, FALSE, DESKTOP_ENUMERATE);
	UpdateScreenSize();

	if (LocateStudentMainLocation()) currentLogger->Log(L"已定位极域电子教室位置： %s", _StudentMainPath.c_str());
	else currentLogger->LogWarn(L"无法定位极域电子教室位置");

	UpdateState();
	UpdateStudentMainInfo(false);

	InitSettings();
}
void TrainerWorkerInternal::InitSettings()
{
	SettingHlp*settings = currentApp->GetSettings();
	setAutoIncludeFullWindow = settings->GetSettingBool(L"AutoIncludeFullWindow");
	setAutoReapply = settings->GetSettingBool(L"AutoReapply", true);
	setCkInterval = currentApp->GetSettings()->GetSettingInt(L"CKInterval", 3100);
	setAllowGbTop = settings->GetSettingBool(L"AllowGbTop", false);
	if (setCkInterval < 1000 || setCkInterval > 10000) setCkInterval = 3000;

	if (_StudentMainControlled)
		SendToInjectedDll(L"hk:reset");
}
void TrainerWorkerInternal::UpdateScreenSize()
{
	screenWidth = GetSystemMetrics(SM_CXSCREEN);
	screenHeight = GetSystemMetrics(SM_CYSCREEN);
}

void TrainerWorkerInternal::Start()
{
	if (!_Running) 
	{
		_Running = true;

		//Settings
		
		SetTimer(hWndMain, TIMER_CK, setCkInterval, TimerProc);
		SetTimer(hWndMain, TIMER_RESET_PID, 2000, TimerProc);

		UpdateState();

	}
}
void TrainerWorkerInternal::Stop()
{
	if (_Running) {
		StopInternal();
		UpdateState();
	}
}
void TrainerWorkerInternal::StopInternal() {
	if (_Running) {
		_Running = false;
		KillTimer(hWndMain, TIMER_CK);
		KillTimer(hWndMain, TIMER_RESET_PID);
	}
}

void TrainerWorkerInternal::SetUpdateInfoCallback(TrainerWorkerCallback *callback)
{
	if (callback) {
		_Callback = callback;
		hWndMain = callback->GetMainHWND();
	}
}

void TrainerWorkerInternal::HandleMessageFromDll(LPCWSTR buf)
{
	wstring act(buf);
	vector<wstring> arr;
	SplitString(act, arr, L":");
	if (arr.size() >= 2)
	{
		if (arr[0] == L"hkb")
		{
			if (arr[1] == L"succ") {
				_StudentMainControlled = true;
				currentLogger->LogInfo(L"Receive ctl success message ");
				if (_Callback) _Callback->OnBeforeSendStartConf();
				UpdateState();

				//HS 
				FAST_STR_BINDER(str, L"hs:%ld", 32, (ULONG_PTR)hWndMain);
				SendToInjectedDll(str);
			}
			else if (arr[1] == L"immck") {
				RunCk();
				currentLogger->LogInfo(L"Receive  immck message ");
			}
			else if (arr[1] == L"jyk") {
				if (arr.size() >= 3) {
					_StudentMainRunningLock = arr[2] == L"1";
					UpdateState();
				}
			}
			else if (arr[1] == L"algbtop") {
				currentLogger->LogInfo(L"Receive allow gbTop message ");
				_Callback->OnAllowGbTop();
			}
			else if (arr[1] == L"gbmfull") {
				gbFullManual = true;
				ManualFull(gbFullManual);
			}
			else if (arr[1] == L"gbmnofull") {
				if (_FakeFull) FakeFull(false);
				gbFullManual = false;
				ManualFull(gbFullManual);
			}
			else if (arr[1] == L"gbuntop") ManualTop(false);
			else if (arr[1] == L"gbtop") ManualTop(true);
			else if (arr[1] == L"showhelp" && _Callback) _Callback->OnShowHelp();
		}
		else if (arr[0] == L"wcd")
		{
			//wwcd
			int wcdc = _wtoi(arr[1].c_str());
			if (wcdc % 20 == 0)
				currentLogger->LogInfo(L"Receive watch dog message %d ", wcdc);
		}
		else if (arr[0] == L"vback") {
			wstring strBuff = arr[1];
			if (arr.size() > 2) {
				for (UINT i = 2; i < arr.size(); i++)
					strBuff += L":" + arr[i];
			}
			currentLogger->Log(L"Receive virus echo : %s", strBuff.c_str());
		}
	}
}
void TrainerWorkerInternal::SendToInjectedDll(LPCWSTR buf)
{
	MsgCenterSendToInjectedDll(buf, hWndMain);
}

bool TrainerWorkerInternal::Kill(bool autoWork)
{
	if (_StudentMainPid <= 4) {
		currentLogger->LogError(L"未找到极域主进程");
		return false;
	}

	if (_StudentMainControlled){
		bool vkill = autoWork;
		if(!vkill){
			MSGBOXPARAMSW mbp = { 0 };
			mbp.hwndOwner = hWndMain;
			mbp.lpszCaption = L"JiYuTrainer - 提示";
			mbp.lpszText = L"您是否希望使用病毒进行爆破？";
			mbp.cbSize = sizeof(MSGBOXPARAMSW);
			mbp.dwStyle = MB_ICONEXCLAMATION | MB_TOPMOST | MB_YESNOCANCEL;
			int drs = MessageBoxIndirect(&mbp);
			if (drs == IDCANCEL) return false;
			else if (drs == IDYES) vkill = true;
		}
		if (vkill) {
			//Stop sginal
			SendToInjectedDll(L"ss2:0");
			return true;
		}
	}

	HANDLE hProcess;
	NTSTATUS status = MOpenProcessNt(_StudentMainPid, &hProcess);
	if (!NT_SUCCESS(status)) {
		if (status == STATUS_INVALID_CID || status == STATUS_INVALID_HANDLE) {
			_StudentMainPid = 0;
			_StudentMainControlled = false;
			UpdateState();
			UpdateStudentMainInfo(!autoWork);
			return true;
		}
		else {
			currentLogger->LogError(L"打开进程错误：0x%08X，请手动结束", status);
			return false;
		}
	}
	status = MTerminateProcessNt(0, hProcess);
	if (NT_SUCCESS(status)) {
		_StudentMainPid = 0;
		_StudentMainControlled = false;
		UpdateState();
		UpdateStudentMainInfo(!autoWork);
		CloseHandle(hProcess);
		return TRUE;
	}
	else {
		if (status == STATUS_ACCESS_DENIED) goto FORCEKILL;
		else if (status != STATUS_INVALID_CID && status != STATUS_INVALID_HANDLE) {
			currentLogger->LogError(L"结束进程错误：0x%08X，请手动结束", status);
			if (!autoWork)
				MessageBox(hWndMain, L"无法结束极域电子教室，您需要使用其他工具手动结束", L"JiYuTrainer - 错误", MB_ICONERROR);;
			CloseHandle(hProcess);
			return false;
		}
		else if (status == STATUS_INVALID_CID || status == STATUS_INVALID_HANDLE) {
			_StudentMainPid = 0;
			_StudentMainControlled = false;
			UpdateState();
			UpdateStudentMainInfo(!autoWork);
			CloseHandle(hProcess);
			return true;
		}
	}

FORCEKILL:
	if (XDriverLoaded() && MessageBox(hWndMain, L"普通无法结束极域，是否调用驱动结束极域？\n（驱动可能不稳定，请慎用。您也可以使用 PCHunter 等安全软件进行强杀）", L"JiYuTrainer - 提示", MB_ICONEXCLAMATION | MB_YESNO | MB_TOPMOST) == IDYES)
	{
		if (KForceKill(_StudentMainPid, &status)) {
			_StudentMainPid = 0;
			_StudentMainControlled = false;
			UpdateState();
			UpdateStudentMainInfo(!autoWork);
			CloseHandle(hProcess);
			return true;
		}
		else if(!autoWork) MessageBox(hWndMain, L"驱动也无法结束，请使用 PCHunter 结束它吧！", L"错误", MB_ICONEXCLAMATION);
	}
	CloseHandle(hProcess);
	return false;
}
bool TrainerWorkerInternal::KillStAuto()
{
	RunCk();
	RunResetPid();

	// 1) 先枚举并停止极域的内核驱动 (TDNetFilter 等)
	//    驱动卸载后, 它注册的回调至少会失去一个入口
	int stopped = NTDExt::ClearJyuKernelDriver();
	if (stopped > 0) {
		currentLogger->Log(L"[内核保护解除] 已停止/卸载 %d 个极域内核驱动", stopped);
	} else {
		currentLogger->Log(L"[内核保护解除] 未发现极域内核驱动 (可能未加载)");
	}

	// 2) 硬清内核回调: 用 KernelCallbackCleaner.exe (RTCore64.sys 漏洞驱动)
	//    直接操作 ntoskrnl 内的 PspCreateProcessNotifyRoutine 等全局数组
	//    把极域驱动注册的回调槽位写 NULL
	currentLogger->Log(L"[内核保护解除] 正在调用 KernelCallbackCleaner 硬清内核回调...");
	int cleanExit = NTDExt::RunKernelCallbackCleaner();
	if (cleanExit == 0) {
		currentLogger->Log(L"[内核保护解除] KernelCallbackCleaner 成功清除内核回调");
	} else if (cleanExit == 1) {
		currentLogger->Log(L"[内核保护解除] KernelCallbackCleaner 未发现极域内核回调 (可能极域未运行)");
	} else if (cleanExit == 2) {
		currentLogger->Log(L"[内核保护解除] KernelCallbackCleaner 无法加载 RTCore64.sys 漏洞驱动 (请检查 HVCI/VBS)");
	} else if (cleanExit < 0) {
		currentLogger->Log(L"[内核保护解除] KernelCallbackCleaner.exe 解压/启动失败 (退出码=%d)", cleanExit);
	}

	// 进程不被杀: 核心目标是让极域的内核层进程保护失效,
	// 这样 JiYuTrainer 后续 DLL 注入 StudentMain.exe 就能正常拿到完整句柄权限

	// 3) 融合 Injector-cap: 注入 JyuHideHook.dll 设置窗口防截屏/置顶
	//    读取 JiYuTrainer.ini 的 AllowMonitor/AllowGbTop 设置
	ApplyAntiCapture();

	return (stopped > 0 || cleanExit == 0);
}

// ============================================================
// Injector-cap 融合: 根据 AllowMonitor 设置注入 JyuHideHook 防截屏
// ============================================================
void TrainerWorkerInternal::ApplyAntiCapture() {
	// 1. 找到极域主进程 PID（多版本兼容：名单+前缀通配，覆盖改名的新版）
	DWORD targetPid = mythware_ext::FindMythwarePidAny();
	if (targetPid == 0) {
		currentLogger->LogWarn(L"[Injector-cap] 未找到极域学生端进程, 跳过防截屏注入");
		return;
	}

	// 2. 读取 ini 设置
	wchar_t iniPath[MAX_PATH] = {};
	GetModuleFileNameW(nullptr, iniPath, MAX_PATH);
	wchar_t* slash = wcsrchr(iniPath, L'\\');
	if (slash) wcscpy_s(slash + 1, MAX_PATH - (slash - iniPath), L"JiYuTrainer.ini");

	wchar_t allowMonitorW[16] = {};
	GetPrivateProfileStringW(L"JTSettings", L"AllowMonitor", L"TRUE", allowMonitorW, 16, iniPath);
	bool allowMonitor = (_wcsicmp(allowMonitorW, L"FALSE") != 0);

	wchar_t allowGbTopW[16] = {};
	GetPrivateProfileStringW(L"JTSettings", L"AllowGbTop", L"FALSE", allowGbTopW, 16, iniPath);
	bool allowGbTop = (_wcsicmp(allowGbTopW, L"TRUE") == 0);

	// anticapture = !allowMonitor — 用户不允许监视时强制防截屏
	// topmost = allowGbTop — 用户允许时置顶
	bool anticapture = !allowMonitor;

	currentLogger->Log(L"[Injector-cap] StudentMain PID=%lu, AllowMonitor=%s, AllowGbTop=%s → anticapture=%s",
	                   targetPid,
	                   allowMonitor ? L"TRUE" : L"FALSE",
	                   allowGbTop ? L"TRUE" : L"FALSE",
	                   anticapture ? L"ON" : L"OFF");

	// 3. 构造 JyuHideHook.dll 路径 (JiYuTrainer.exe 同级目录)
	wchar_t dllPath[MAX_PATH] = {};
	GetModuleFileNameW(nullptr, dllPath, MAX_PATH);
	wchar_t* sep = wcsrchr(dllPath, L'\\');
	if (sep) wcscpy_s(sep + 1, MAX_PATH - (sep - dllPath), L"JyuHideHook.dll");

	// 3a. 从内嵌 BIN 资源释放 32/64 位 DLL，供注入时按目标位数自动匹配
	HINSTANCE hInst = GetModuleHandleW(nullptr);
	auto extractRes = [&](int resId, const wchar_t* fileName) -> bool {
		wchar_t outPath[MAX_PATH] = {};
		GetModuleFileNameW(nullptr, outPath, MAX_PATH);
		wchar_t* s = wcsrchr(outPath, L'\\');
		if (s) wcscpy_s(s + 1, MAX_PATH - (s - outPath), fileName);
		HRSRC hRes = FindResourceW(hInst, MAKEINTRESOURCEW(resId), L"BIN");
		if (!hRes) return GetFileAttributesW(outPath) != INVALID_FILE_ATTRIBUTES;
		HGLOBAL hG = LoadResource(hInst, hRes);
		if (!hG) return false;
		LPVOID pData = LockResource(hG);
		DWORD sz = SizeofResource(hInst, hRes);
		HANDLE hf = CreateFileW(outPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
		if (hf == INVALID_HANDLE_VALUE) return false;
		DWORD w = 0;
		WriteFile(hf, pData, sz, &w, nullptr);
		CloseHandle(hf);
		currentLogger->Log(L"[Injector-cap] 已释放 %s (%lu bytes)", fileName, sz);
		return true;
	};
	bool has32 = extractRes(IDR_DLL_HIDE_HOOK, L"JyuHideHook.dll");
	bool has64 = extractRes(IDR_DLL_HIDE_HOOK64, L"JyuHideHook64.dll");
	if (!has64)
		currentLogger->LogWarn(L"[Injector-cap] 未找到 64 位 JyuHideHook64.dll (目标若为 64 位将无法注入)");

	DWORD attr = GetFileAttributesW(dllPath);
	if (attr == INVALID_FILE_ATTRIBUTES) {
		currentLogger->LogWarn(L"[Injector-cap] 找不到 JyuHideHook.dll at %s", dllPath);
		return;
	}

	// 4. P3 降级链：L0 注入并配置 → L1 仅注入 DLL（位数不匹配时内部走 JyuInject64.exe）
	std::wstring lastErr;
	opchain::OpResult cr = opchain::RunChain(L"防截屏注入", {
		{ 0, L"注入并配置窗口", [&] {
			inject::Result r = inject::InjectAndConfigure(targetPid, dllPath, allowGbTop, anticapture, true);
			if (!r.success) lastErr = r.error;
			return r.success; } },
		{ 1, L"仅注入 DLL", [&] {
			inject::Result r = inject::InjectDllOnly(targetPid, dllPath);
			if (!r.success) lastErr = r.error;
			return r.success; } },
	});
	if (cr.ok) {
		_AntiCaptureInjected = true;
		_AntiCapturePid = targetPid;
		currentLogger->Log(L"[降级链] 防截屏注入 -> %s", cr.detail.c_str());
	} else {
		currentLogger->LogError(L"[降级链] 防截屏注入失败: %s", lastErr.c_str());
	}
}
bool TrainerWorkerInternal::Rerun(bool autoWork)
{
	if (!_StudentMainFileLocated) {
		currentLogger->LogWarn(L"未找到极域电子教室");
		if (!autoWork && _Callback)
			_Callback->OnSimpleMessageCallback(L"<h5>我们无法在此计算机上找到极域电子教室，您需要手动启动</h5>");
		return false;
	}
	return  SysHlp::RunApplication(_StudentMainPath.c_str(), NULL);
}
void* TrainerWorkerInternal::RunOperation(TrainerWorkerOp op) 
{
	switch (op)
	{
	case TrainerWorkerOpBoomInjectHook: {
		MsgCenterSendToInjectedDll(L"ss:0", hWndMain);
		return nullptr;
	}
	case TrainerWorkerOpStopInjectHook: {
		MsgCenterSendToInjectedDll((LPWSTR)L"hk:ckend", hWndMain);
		return nullptr;
	}
	case TrainerWorkerOp1: {
		WCHAR s[300]; swprintf_s(s, L"hk:path:%s", currentApp->GetFullPath());
		MsgCenterSendToInjectedDll(s, hWndMain);
		swprintf_s(s, L"hk:inipath:%s", currentApp->GetPartFullPath(PART_INI));
		MsgCenterSendToInjectedDll(s, hWndMain);
		break;
	}
	case TrainerWorkerOpForceUnloadHookDll: {
		// 降级链：L0 通知 DLL 自行卸载 → L1 远程 FreeLibrary → L2 结束极域保护进程
		opchain::OpResult r = opchain::RunChain(L"强制卸载 Hook DLL", {
			{ 0, L"通知 DLL 自行卸载", [this] {
				MsgCenterSendToInjectedDll(L"hk:ckend", hWndMain);
				// 消息发出即视为已尝试；DLL 收到后会自行清理并 FreeLibrary
				return true; } },
			{ 1, L"远程 FreeLibrary", [this] { return UnloadHookDll(); } },
			{ 2, L"结束极域保护进程", [] {
				return NTDExt::KillProcessByName(L"ProcHelper64.exe") ||
				       NTDExt::KillProcessByName(L"ProcHelper.exe"); } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 强制卸载 Hook DLL -> %s", r.detail.c_str());
		else currentLogger->LogWarn(L"[降级链] %s", r.detail.c_str());
		break;
	}
	case TrainerWorkerOp2: {
		if (ReadTopDomanPassword(false))
			return (LPVOID)_TopDomainPassword.c_str();
		return nullptr;
	}
	case TrainerWorkerOp3: {
		if (ReadTopDomanPassword(true)) 
			return (LPVOID)_TopDomainPassword.c_str();
		return nullptr;
	}
	case TrainerWorkerOp4: {
		return (void*)UnLoadJiYuProtectDriver();
	}
	case TrainerWorkerOp5: {
		return (void*) UnLoadNetFilterDriver();
	}
	// === NoTopDomain 移植功能 ===
	case TrainerWorkerOpSuspendJiyu: {
		// 降级链：L0 NtSuspendProcess → L1 逐线程挂起 → L2 驱动层 → L3 停服务兜底
		DWORD pid = _StudentMainPid;
		if (!pid) { currentLogger->LogWarn(L"[降级链] 挂起极域：未找到进程"); return nullptr; }
		opchain::OpResult r = opchain::RunChain(L"挂起极域进程", {
			{ 0, L"NtSuspendProcess", [pid] { return NTDExt::SuspendProcess(pid); } },
			{ 1, L"逐线程挂起", [pid] { return NTDExt::SuspendProcessByThreads(pid); } },
			{ 2, L"驱动层挂起", [pid] { return KFSuspendProcess(pid) == TRUE; } },
			{ 3, L"停 STUDSRV 服务", [] { return NTDExt::StopService(L"STUDSRV"); } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 挂起极域进程 -> %s", r.detail.c_str());
		else currentLogger->LogError(L"[降级链] %s；%s", r.detail.c_str(), opchain::FormatTrace(r).c_str());
		return nullptr;
	}
	case TrainerWorkerOpResumeJiyu: {
		// 降级链：L0 NtResumeProcess → L1 逐线程恢复 → L2 驱动层 → L3 启动服务兜底
		DWORD pid = _StudentMainPid;
		if (!pid) { currentLogger->LogWarn(L"[降级链] 恢复极域：未找到进程"); return nullptr; }
		opchain::OpResult r = opchain::RunChain(L"恢复极域进程", {
			{ 0, L"NtResumeProcess", [pid] { return NTDExt::ResumeProcess(pid); } },
			{ 1, L"逐线程恢复", [pid] { return NTDExt::ResumeProcessByThreads(pid); } },
			{ 2, L"驱动层恢复", [pid] { return KFResumeProcess(pid) == TRUE; } },
			{ 3, L"启动 STUDSRV 服务", [] { return NTDExt::StartService(L"STUDSRV"); } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 恢复极域进程 -> %s", r.detail.c_str());
		else currentLogger->LogError(L"[降级链] %s；%s", r.detail.c_str(), opchain::FormatTrace(r).c_str());
		return nullptr;
	}
	case TrainerWorkerOpStopTDFileFilter: {
		NTDExt::ToggleUSBDeviceLimit(true);
		return nullptr;
	}
	case TrainerWorkerOpStartTDFileFilter: {
		NTDExt::ToggleUSBDeviceLimit(false);
		return nullptr;
	}
	case TrainerWorkerOpStopTDNetFilter: {
		NTDExt::ToggleWebsiteUnblock(true);
		return nullptr;
	}
	case TrainerWorkerOpStartTDNetFilter: {
		NTDExt::ToggleWebsiteUnblock(false);
		return nullptr;
	}
	case TrainerWorkerOpClearImageHijack: {
		NTDExt::ClearImageFileExecutionOptions();
		return nullptr;
	}
	case TrainerWorkerOpClearGroupPolicy: {
		NTDExt::ClearGroupPolicyRestrictions();
		return nullptr;
	}
	case TrainerWorkerOpRestartExplorer: {
		NTDExt::RestartExplorer();
		return nullptr;
	}
	case TrainerWorkerOpEnableNoShutdown: {
		// 降级链：L0 替换 Shutdown.exe → L1 通知 DLL 拦截关机 API → L2 停服务从源头阻断
		opchain::OpResult r = opchain::RunChain(L"脱离远程关机", {
			{ 0, L"替换极域 Shutdown.exe", [this] {
				return NTDExt::ToggleNoShutdown(_StudentMainPath.c_str(), true); } },
			{ 1, L"通知 DLL 拦截关机", [this] {
				MsgCenterSendToInjectedDll(L"hk:nosd:1", hWndMain);
				return true; } },
			{ 2, L"从源头阻断（停服务）", [] {
				bool ok = NTDExt::StopService(L"STUDSRV");
				if (ok) currentLogger->LogWarn(L"已停止 STUDSRV，广播/远程控制将不可用，可用「恢复」按钮复原");
				return ok; } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 脱离远程关机 -> %s", r.detail.c_str());
		else currentLogger->LogError(L"[降级链] %s；%s", r.detail.c_str(), opchain::FormatTrace(r).c_str());
		return nullptr;
	}
	case TrainerWorkerOpDisableNoShutdown: {
		// 恢复链：L0 还原 Shutdown.exe → L1 取消 DLL 拦截 → L2 恢复服务
		opchain::OpResult r = opchain::RunChain(L"恢复远程关机", {
			{ 0, L"还原 Shutdown.exe", [this] {
				return NTDExt::ToggleNoShutdown(_StudentMainPath.c_str(), false); } },
			{ 1, L"取消 DLL 拦截", [this] {
				MsgCenterSendToInjectedDll(L"hk:nosd:0", hWndMain);
				return true; } },
			{ 2, L"恢复服务", [] { return NTDExt::StartService(L"STUDSRV"); } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 恢复远程关机 -> %s", r.detail.c_str());
		else currentLogger->LogError(L"[降级链] %s；%s", r.detail.c_str(), opchain::FormatTrace(r).c_str());
		return nullptr;
	}
	case TrainerWorkerOpUnlockAntiKill: {
		NTDExt::UnlockJiyuAntiKill();
		return nullptr;
	}
	case TrainerWorkerOpTermByThread: {
		// 降级链：L0 逐线程终止 → L1 TerminateProcess → L2 ntsd → L3 驱动强杀
		DWORD pid = _StudentMainPid;
		if (!pid) { currentLogger->LogWarn(L"[降级链] 杀极域：未找到进程"); return nullptr; }
		opchain::OpResult r = opchain::RunChain(L"杀极域进程", {
			{ 0, L"逐线程终止", [pid] { return NTDExt::KillProcessByThread(pid); } },
			{ 1, L"TerminateProcess", [pid] {
				HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
				if (!h) return false;
				BOOL ok = TerminateProcess(h, 0);
				CloseHandle(h);
				return ok != FALSE; } },
			{ 2, L"ntsd", [] {
				// 多版本兼容：逐个尝试已知名单里的极域主进程名
				for (int i = 0; ; i++) {
					const wchar_t* n = mythware_ext::MythwareProcessNameAt(i);
					if (!n) return false;
					if (NTDExt::KillProcessNTSD(n)) return true;
				}
			} },
			{ 3, L"驱动强杀", [pid] { return KForceKill(pid, nullptr) == TRUE; } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 杀极域进程 -> %s", r.detail.c_str());
		else currentLogger->LogError(L"[降级链] %s；%s", r.detail.c_str(), opchain::FormatTrace(r).c_str());
		return nullptr;
	}
	case TrainerWorkerOpTermByNTSD: {
		// 降级链：L0 ntsd → L1 逐线程终止 → L2 驱动强杀
		opchain::OpResult r = opchain::RunChain(L"ntsd 杀极域", {
			{ 0, L"ntsd", [] {
				// 多版本兼容：逐个尝试已知名单里的极域主进程名
				for (int i = 0; ; i++) {
					const wchar_t* n = mythware_ext::MythwareProcessNameAt(i);
					if (!n) return false;
					if (NTDExt::KillProcessNTSD(n)) return true;
				}
			} },
			{ 1, L"逐线程终止", [this] {
				return _StudentMainPid ? NTDExt::KillProcessByThread(_StudentMainPid) : false; } },
			{ 2, L"驱动强杀", [this] {
				return _StudentMainPid && KForceKill(_StudentMainPid, nullptr) == TRUE; } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] ntsd 杀极域 -> %s", r.detail.c_str());
		else currentLogger->LogError(L"[降级链] %s；%s", r.detail.c_str(), opchain::FormatTrace(r).c_str());
		return nullptr;
	}
	case TrainerWorkerOpClearKeyMouseLock: {
		// P3 降级链：L0 结束锁进程 → L1 低级钩子转发 → L2 解除鼠标裁剪
		opchain::OpResult r = opchain::RunChain(L"解除键鼠锁定", {
			{ 0, L"结束极域锁键鼠进程", [] { return NTDExt::ClearKeyboardAndMouseLock(); } },
			{ 1, L"启动低级钩子转发", [] { mythware_ext::StartInputUnlock(); return mythware_ext::IsInputUnlockRunning(); } },
			{ 2, L"解除鼠标裁剪区域", [] { return ClipCursor(nullptr) != FALSE; } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 解除键鼠锁定 -> %s", r.detail.c_str());
		else currentLogger->LogWarn(L"[降级链] %s", r.detail.c_str());
		return nullptr;
	}
	case TrainerWorkerOpToggleWndHide: {
		// P3 降级链：L0 注入 DLL 隐藏 → L1 WDA 防截屏 → L2 移出屏幕
		HWND fg = GetForegroundWindow();
		if (!fg) { currentLogger->LogWarn(L"[降级链] 隐藏焦点窗口：无前台窗口"); return nullptr; }
		opchain::OpResult r = opchain::RunChain(L"隐藏焦点窗口", {
			{ 0, L"注入 DLL 隐藏", [] { return NTDExt::ToggleForegroundWindowHide(); } },
			{ 1, L"WDA 防截屏", [fg] { return SetWindowDisplayAffinity(fg, 1) != FALSE; } },
			{ 2, L"移出屏幕", [fg] {
				return SetWindowPos(fg, 0, -30000, -30000, 0, 0,
					SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE) != FALSE; } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 隐藏焦点窗口 -> %s", r.detail.c_str());
		else currentLogger->LogWarn(L"[降级链] %s", r.detail.c_str());
		return nullptr;
	}
	case TrainerWorkerOpToggleWndTop: {
		NTDExt::ToggleForegroundWindowTop();
		return nullptr;
	}
	case TrainerWorkerOpKillFocusProc: {
		// 降级链：L0 TerminateProcess → L1 逐线程终止 → L2 ntsd（按进程名）
		HWND fg = GetForegroundWindow();
		DWORD pid = 0;
		if (!fg) { currentLogger->LogWarn(L"[降级链] 杀焦点进程：无前台窗口"); return nullptr; }
		GetWindowThreadProcessId(fg, &pid);
		WCHAR procName[MAX_PATH] = { 0 };
		HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
		if (hSnap != INVALID_HANDLE_VALUE) {
			PROCESSENTRY32W pe = { sizeof(pe) };
			if (Process32FirstW(hSnap, &pe)) {
				do { if (pe.th32ProcessID == pid) { wcscpy_s(procName, pe.szExeFile); break; } }
				while (Process32NextW(hSnap, &pe));
			}
			CloseHandle(hSnap);
		}
		opchain::OpResult r = opchain::RunChain(L"杀焦点进程", {
			{ 0, L"TerminateProcess", [pid] {
				HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
				if (!h) return false;
				BOOL ok = TerminateProcess(h, 0);
				CloseHandle(h);
				return ok != FALSE; } },
			{ 1, L"逐线程终止", [pid] { return NTDExt::KillProcessByThread(pid); } },
			{ 2, L"ntsd", [procName] {
				return procName[0] && NTDExt::KillProcessNTSD(procName); } },
		});
		if (r.ok) currentLogger->Log(L"[降级链] 杀焦点进程 -> %s", r.detail.c_str());
		else currentLogger->LogError(L"[降级链] %s；%s", r.detail.c_str(), opchain::FormatTrace(r).c_str());
		return nullptr;
	}
	}
	return nullptr;
}

bool TrainerWorkerInternal::RunCk()
{
	_LastResolveWindowCount = 0;
	_LastResoveBroadcastWindow = false;
	_LastResoveBlackScreenWindow = false;
	_FirstBlackScreenWindow = false;

	EnumDesktopWindows(hDesktop, EnumWindowsProc, (LPARAM)this);

	MsgCenterSendHWNDS(hWndMain);

	ReapplyReverted();

	// P2-② 广播窗口自动策略：0=关 1=窗口化 2=全屏化
	int bmode = currentApp->GetSettings()->GetSettingInt(L"BroadcastAutoMode", 0);
	if (bmode >= 1 && bmode <= 2) {
		bool found = false, changed = false;
		mythware_ext::ApplyBroadcastPolicy(bmode == 1, &found, &changed);
		if (changed) currentLogger->LogInfo(L"[自动策略] 广播窗口已按设置处理（%s）", bmode == 1 ? L"窗口化" : L"全屏化");
	}

	return _LastResolveWindowCount > 0;
}

// ============================================================
// P1-① 功能被回滚后自动重申
// ============================================================
static DWORD FindProcIdByExeName(const wchar_t* name) {
	DWORD id = 0;
	PROCESSENTRY32W pe = {}; pe.dwSize = sizeof(pe);
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap == INVALID_HANDLE_VALUE) return 0;
	if (Process32FirstW(snap, &pe)) {
		do {
			if (_wcsicmp(pe.szExeFile, name) == 0) { id = pe.th32ProcessID; break; }
		} while (Process32NextW(snap, &pe));
	}
	CloseHandle(snap);
	return id;
}

static std::wstring ProcImageDir(DWORD pid) {
	wchar_t buf[MAX_PATH] = {};
	DWORD size = MAX_PATH;
	HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if (!h) return L"";
	QueryFullProcessImageNameW(h, 0, buf, &size);
	CloseHandle(h);
	std::wstring s(buf);
	size_t sep = s.find_last_of(L'\\');
	return sep == std::wstring::npos ? std::wstring() : s.substr(0, sep);
}

// 目标进程是否已加载指定模块（无扩展名比较）；*queried=false 表示无法查询
static bool TargetHasModule(DWORD pid, const wchar_t* nameNoExt, bool* queried) {
	*queried = false;
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
	if (snap == INVALID_HANDLE_VALUE)
		snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE32, pid);
	if (snap == INVALID_HANDLE_VALUE) return false;
	MODULEENTRY32W me = {}; me.dwSize = sizeof(me);
	bool found = false;
	if (Module32FirstW(snap, &me)) {
		*queried = true;
		do {
			std::wstring n = me.szModule;
			size_t dot = n.find_last_of(L'.');
			if (dot != std::wstring::npos) n = n.substr(0, dot);
			if (_wcsicmp(n.c_str(), nameNoExt) == 0) { found = true; break; }
		} while (Module32NextW(snap, &me));
	}
	CloseHandle(snap);
	return found;
}

void TrainerWorkerInternal::ReapplyReverted()
{
	if (!setAutoReapply) return;
	ULONGLONG now = GetTickCount64();
	if (now - _LastReapplyTick < 5000) return;
	_LastReapplyTick = now;

	// 定位极域主进程（优先用已知路径，其次按进程名）
	DWORD pid = _StudentMainPid;
	std::wstring dir;
	if (!_StudentMainPath.empty()) {
		size_t sep = _StudentMainPath.find_last_of(L'\\');
		if (sep != std::wstring::npos) dir = _StudentMainPath.substr(0, sep);
	}
	if (pid <= 4) pid = mythware_ext::FindMythwarePidAny();		// 多版本兼容
	if (pid > 4 && dir.empty()) dir = ProcImageDir(pid);

	// 1) 远程关机保护：此前应用过（存在 Shutdown_back.exe）且 Shutdown.exe 被还原时重申
	if (!dir.empty()) {
		std::wstring shut = dir + L"\\Shutdown.exe";
		std::wstring back = dir + L"\\Shutdown_back.exe";
		if (GetFileAttributesW(back.c_str()) != INVALID_FILE_ATTRIBUTES) {
			WIN32_FILE_ATTRIBUTE_DATA fad = {};
			if (GetFileAttributesExW(shut.c_str(), GetFileExInfoStandard, &fad)) {
				ULONGLONG sz = ((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
				if (sz > 4096) {
					if (NTDExt::ToggleNoShutdown(dir.c_str(), true))
						currentLogger->Log(L"[自动重申] 远程关机保护被回滚，已重新应用");
					else
						currentLogger->LogWarn(L"[自动重申] 远程关机保护重申失败");
				}
			}
		}
	}

	// 2) 防截屏注入：此前注入成功，但目标进程已重启或 Hook DLL 被卸载时重新注入
	if (_AntiCaptureInjected && pid > 4) {
		bool queried = false;
		bool present = TargetHasModule(pid, L"JyuHideHook", &queried);
		bool needReapply = queried ? !present : (pid != _AntiCapturePid);
		if (needReapply) {
			currentLogger->Log(L"[自动重申] 防截屏注入已失效，正在重新注入...");
			ApplyAntiCapture();
		}
	}
}
void TrainerWorkerInternal::RunResetPid()
{
	FlushProcess();

	//CK GET STAT DELAY
	if (_NextLoopGetCkStat) {
		_NextLoopGetCkStat = false;
		SendToInjectedDll(L"hk:ckstat");
	}

	//Find jiyu main process
	DWORD newPid = 0;
	if (LocateStudentMain(&newPid)) { //找到极域

		if (_StudentMainPid != newPid)
		{
			_StudentMainPid = newPid;

			if (InjectHookDll()) {
				_HookDllInjected = true;
				_NextLoopGetCkStat = true;

				currentLogger->Log(L"向 StudentMain.exe [%d] 注入DLL成功", newPid);
			}
			else  currentLogger->LogError(L"向 StudentMain.exe [%d] 注入DLL失败", newPid);

			currentLogger->Log(L"已锁定 StudentMain.exe [%d]", newPid);

			UpdateState();
			UpdateStudentMainInfo(false);
		}
	}
	else { //没有找到

		if (_StudentMainPid != 0)
		{
			_StudentMainPid = 0;

			currentLogger->Log(L"极域主进程 StudentMain.exe 已退出", newPid);

			UpdateState();
			UpdateStudentMainInfo(false);
		}

	}

}

bool TrainerWorkerInternal::FlushProcess()
{
	ClearProcess();

	DWORD dwSize = 0;
	NTSTATUS status = NtQuerySystemInformation(SystemProcessInformation, NULL, 0, &dwSize);
	if (status == STATUS_INFO_LENGTH_MISMATCH && dwSize > 0)
	{
		current_system_process = (PSYSTEM_PROCESSES)malloc(dwSize);
		status = NtQuerySystemInformation(SystemProcessInformation, current_system_process, dwSize, 0);
		if (!NT_SUCCESS(status)) {
			currentLogger->LogError2(L"NtQuerySystemInformation failed ! 0x%08X", status);
			return false;
		}
	}

	return true;
}
void TrainerWorkerInternal::ClearProcess()
{
	if (current_system_process) {
		free(current_system_process);
		current_system_process = NULL;
	}
}
bool TrainerWorkerInternal::FindProcess(LPCWSTR processName, DWORD * outPid)
{
	return false;
}
bool TrainerWorkerInternal::KillProcess(DWORD pid, bool force)
{
	HANDLE hProcess;
	// 修复 P1-1：使用传入的 pid，而非全局 _StudentMainPid（否则会误杀/误查错误进程）
	NTSTATUS status = MOpenProcessNt(pid, &hProcess);
	if (!NT_SUCCESS(status)) {
		if (status == STATUS_INVALID_CID || status == STATUS_INVALID_HANDLE) {
			currentLogger->LogError2(L"找不到进程 [%d] ", pid);
			return true;
		}
		else {
			currentLogger->LogError2(L"打开进程 [%d] 错误：0x%08X，请手动结束", pid);
			return false;
		}
	}
	status = MTerminateProcessNt(0, hProcess);
	if (NT_SUCCESS(status)) {
		currentLogger->Log(L"进程 [%d] 结束成功", pid);
		CloseHandle(hProcess);
		return TRUE;
	}
	else {
		if (status == STATUS_ACCESS_DENIED) {
			if (force) goto FORCEKILL;
			else currentLogger->LogError2(L"结束进程 [%d] 错误：拒绝访问。可尝试使用驱动结束", pid);
			CloseHandle(hProcess);
		}
		else if (status != STATUS_INVALID_CID && status != STATUS_INVALID_HANDLE) {
			currentLogger->LogError2(L"结束进程 [%d] 错误：0x%08X，请手动结束", pid);
			CloseHandle(hProcess);
			return false;
		}
		else if (status == STATUS_INVALID_CID || status == STATUS_INVALID_HANDLE) {
			currentLogger->LogError2(L"找不到进程 [%d] ", pid);
			CloseHandle(hProcess);
			return true;
		}
	}
FORCEKILL:
	if (XDriverLoaded())
	{
		// 修复 P1-1：强杀同样使用形参 pid
		if (KForceKill(pid, &status)) {
			currentLogger->Log(L"进程 [%d] 强制结束成功", pid);
			CloseHandle(hProcess);
			return true;
		}
		else {
			currentLogger->LogError2(L"驱动强制结束进程 [%d] 错误：0x%08X", pid);
		}
	}
	else currentLogger->Log(L"驱动未加载，无法强制结束进程");
	CloseHandle(hProcess);
	return false;
}
bool TrainerWorkerInternal::ReadTopDomanPassword(BOOL forceKnock)
{
	_TopDomainPassword.clear();

	HKEY hKey;
	LRESULT lastError;

	if (forceKnock) goto READ_EX;
	//普通注册表读取，适用于4.0版本

	WCHAR Data[32];
	if (MRegReadKeyString64And32(HKEY_LOCAL_MACHINE,
		L"SOFTWARE\\TopDomain\\e-Learning Class Standard\\1.00",
		L"SOFTWARE\\Wow6432Node\\TopDomain\\e-Learning Class Standard\\1.00", L"UninstallPasswd", Data, 32)) {
		
		if (StrEqual(Data, L"Passwd[123456]")) goto READ_EX; //6.0以后读取不了了，都显示Passwd[123456]，用新的方法读取
		else {
			_TopDomainPassword = Data;
			_TopDomainPassword = _TopDomainPassword.substr(6, _TopDomainPassword.size() - 6);
			return true;
		}

	}
	else currentLogger->LogWarn2(L"MRegReadKeyString64And32 Failed : %s (%d)", PRINT_LAST_ERROR_STR);

	//HKEY_LOCAL_MACHINE\SOFTWARE\TopDomain\e-Learning Class\Student Knock1
READ_EX:

	lastError = RegOpenKeyEx(HKEY_LOCAL_MACHINE, SysHlp::Is64BitOS() ?
		L"SOFTWARE\\Wow6432Node\\TopDomain\\e-Learning Class\\Student" : 
		L"SOFTWARE\\TopDomain\\e-Learning Class\\Student", 0, KEY_WOW64_64KEY | KEY_READ, &hKey);
	if (lastError == ERROR_SUCCESS) {

		DWORD dwType = REG_BINARY;
		BYTE DataKnock1[120];
		DWORD cbData = 120;
		lastError = RegQueryValueEx(hKey, L"Knock1", 0, &dwType, (LPBYTE)DataKnock1, &cbData);
		if (lastError == ERROR_SUCCESS) {

			RegCloseKey(hKey);

			WCHAR ss[34] = { 0 };
			if (UnDecryptJiyuKnock(DataKnock1, cbData, ss)) {
				_TopDomainPassword = ss;
				return true;
			}
			else {
				currentLogger->LogWarn2(L"UnDecryptJiyuKnock failed !");
				return false;
			}
		}
		else currentLogger->LogWarn2(L"RegQueryValueEx Failed : %d", lastError);
		RegCloseKey(hKey);
	}
	else currentLogger->LogWarn2(L"RegOpenKeyEx Failed : %d", lastError);
	return false;
}
// ===== 多版本兼容辅助：卸载表 / 安装目录软匹配 =====

// 枚举卸载表（32/64 双视图），DisplayName 含极域厂商关键词的项取 DisplayIcon
static bool FindMythwareUninstallPath(std::wstring& outPath) {
	struct View { REGSAM sam; };
	const View views[] = { { KEY_WOW64_32KEY }, { KEY_WOW64_64KEY } };
	for (int v = 0; v < 2; v++) {
		HKEY hkUn;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
			L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0,
			KEY_ENUMERATE_SUB_KEYS | views[v].sam, &hkUn) != ERROR_SUCCESS)
			continue;
		WCHAR sub[256]; DWORD idx = 0;
		while (RegEnumKeyW(hkUn, idx++, sub, 256) == ERROR_SUCCESS) {
			HKEY hk;
			if (RegOpenKeyExW(hkUn, sub, 0, KEY_QUERY_VALUE | views[v].sam, &hk) != ERROR_SUCCESS) continue;
			WCHAR disp[512] = {}, icon[MAX_PATH] = {};
			DWORD sz = sizeof(disp);
			if (RegQueryValueExW(hk, L"DisplayName", nullptr, nullptr, (BYTE*)disp, &sz) == ERROR_SUCCESS) {
				if (wcsstr(disp, L"e-Learning") || wcsstr(disp, L"\x6781\x57df") /* 极域 */ ||
				    wcsstr(disp, L"Mythware") || wcsstr(disp, L"TopDomain")) {
					sz = sizeof(icon);
					if (RegQueryValueExW(hk, L"DisplayIcon", nullptr, nullptr, (BYTE*)icon, &sz) == ERROR_SUCCESS && icon[0]) {
						std::wstring p(icon);
						// DisplayIcon 常带 ",0" 参数后缀和引号，剥离
						size_t q = p.find(L','); if (q != std::wstring::npos) p = p.substr(0, q);
						if (!p.empty() && p.front() == L'"') {
							p = p.substr(1);
							size_t r = p.find(L'"'); if (r != std::wstring::npos) p = p.substr(0, r);
						}
						outPath = p;
						RegCloseKey(hk); RegCloseKey(hkUn);
						return true;
					}
				}
			}
			RegCloseKey(hk);
		}
		RegCloseKey(hkUn);
	}
	return false;
}

// 枚举 Program Files 下极域常见厂商目录（含版本后缀目录），定位 StudentMain*.exe
static bool FindMythwareInstallDir(std::wstring& outExe) {
	WCHAR pf[MAX_PATH] = {}, pf86[MAX_PATH] = {};
	GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
	GetEnvironmentVariableW(L"ProgramFiles(x86)", pf86, MAX_PATH);
	const wchar_t* roots[] = { pf, pf86, L"C:\\Program Files", L"C:\\Program Files (x86)", nullptr };
	const wchar_t* dirPrefixes[] = { L"Mythware", L"e-Learning", L"TopDomain", L"\x6781\x57df" /* 极域 */, L"JiYu", L"\x7535\x5b50\x6559\x5ba4" /* 电子教室 */, nullptr };
	for (int r = 0; roots[r]; r++) {
		if (!roots[r][0]) continue;
		for (int d = 0; dirPrefixes[d]; d++) {
			std::wstring pat = std::wstring(roots[r]) + L"\\" + dirPrefixes[d] + L"*";
			WIN32_FIND_DATAW fdDir;
			HANDLE hDir = FindFirstFileW(pat.c_str(), &fdDir);
			if (hDir == INVALID_HANDLE_VALUE) continue;
			do {
				if (!(fdDir.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
				if (wcscmp(fdDir.cFileName, L".") == 0 || wcscmp(fdDir.cFileName, L"..") == 0) continue;
				std::wstring sub = std::wstring(roots[r]) + L"\\" + fdDir.cFileName;
				// 平面先找 Student*.exe（多版本兼容命名，全枚举避免首项不符即放弃）
				WIN32_FIND_DATAW fdExe;
				HANDLE hExe = FindFirstFileW((sub + L"\\Student*.exe").c_str(), &fdExe);
				if (hExe != INVALID_HANDLE_VALUE) {
					do {
						if (fdExe.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
						if (mythware_ext::IsMythwareProcessName(fdExe.cFileName)) {
							outExe = sub + L"\\" + fdExe.cFileName;
							FindClose(hExe); FindClose(hDir);
							return true;
						}
					} while (FindNextFileW(hExe, &fdExe));
					FindClose(hExe);
				}
				// 再扫一层子目录（部分版本套一层版本目录）；独立缓冲避免破坏外层枚举
				{
					WIN32_FIND_DATAW fdSub;
					HANDLE hSub = FindFirstFileW((sub + L"\\*").c_str(), &fdSub);
					if (hSub != INVALID_HANDLE_VALUE) {
						do {
							if (!(fdSub.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
							if (wcscmp(fdSub.cFileName, L".") == 0 || wcscmp(fdSub.cFileName, L"..") == 0) continue;
							std::wstring subDir = sub + L"\\" + fdSub.cFileName;
							WIN32_FIND_DATAW fdExe2;
							HANDLE h2 = FindFirstFileW((subDir + L"\\Student*.exe").c_str(), &fdExe2);
							if (h2 != INVALID_HANDLE_VALUE) {
								do {
									if (fdExe2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
									if (mythware_ext::IsMythwareProcessName(fdExe2.cFileName)) {
										outExe = subDir + L"\\" + fdExe2.cFileName;
										FindClose(h2); FindClose(hSub); FindClose(hDir);
										return true;
									}
								} while (FindNextFileW(h2, &fdExe2));
								FindClose(h2);
							}
						} while (FindNextFileW(hSub, &fdSub));
						FindClose(hSub);
					}
				}
			} while (FindNextFileW(hDir, &fdDir));
			FindClose(hDir);
		}
	}
	return false;
}

bool TrainerWorkerInternal::AppointStudentMainLocation(LPCWSTR fullPath) {
	// 多版本兼容：接受 StudentMain*.exe / StudentM*.exe / Student.exe 等全部极域主进程名
	if (!mythware_ext::IsMythwareProcessName(Path::GetFileName(fullPath).c_str()))	return false;
	if (Path::Exists(fullPath)) 
	{
		_StudentMainPath = fullPath;
		_StudentMainFileLocated = true;

		currentApp->GetSettings()->SetSettingStr(L"StudentMainPath", fullPath);
		currentLogger->Log(L"成功手动定位极域电子教室位置： %s", fullPath);

		UpdateStudentMainInfo(false);
		return true;
	}
	return false;
}
bool TrainerWorkerInternal::LocateStudentMainLocation()
{
	//注册表查找 极域 路径
	WCHAR Data[MAX_PATH];
	if (MRegReadKeyString64And32(HKEY_LOCAL_MACHINE,
		L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\e-Learning Class V6.0",
		L"SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\e-Learning Class V6.0",
		L"DisplayIcon", Data, MAX_PATH)) {

		if (Path::Exists(Data)) {
			_StudentMainPath = Data;
			_StudentMainFileLocated = true;
			return true;
		}
		else currentLogger->Log(L"读取注册表 [DisplayIcon] 获得了一个无效的极域电子教室路径 : %s", Data);
	}
	else currentLogger->LogWarn2(L"MRegReadKeyString64And32 Failed : %s (%d)", PRINT_LAST_ERROR_STR);

	//读取用户指定的路径
	wstring appointStudentMainPath  = currentApp->GetSettings()->GetSettingStr(L"StudentMainPath", L"", MAX_PATH);
	if (!StrEmepty(appointStudentMainPath.c_str()) && Path::Exists(appointStudentMainPath)) {
		wstring fileName = Path::GetFileName(appointStudentMainPath);
		if (mythware_ext::IsMythwareProcessName(fileName.c_str())) {
			_StudentMainPath = appointStudentMainPath;
			_StudentMainFileLocated = true;
			return true;
		}
	}

	//直接尝试查找
	LPCWSTR mabeInHere[6] = {
		L"c:\\Program Files\\Mythware\\极域课堂管理系统软件V6.0 2016 豪华版\\StudentMain.exe",
		L"C:\\Program Files\\Mythware\\e-Learning Class\\StudentMain.exe",
		L"C:\\Program Files (x86)\\Mythware\\极域课堂管理系统软件V6.0 2016 豪华版\\StudentMain.exe",
		L"C:\\Program Files (x86)\\Mythware\\e - Learning Class\\StudentMain.exe",
		L"C:\\e-Learning Class\\StudentMain.exe",
		L"c:\\极域课堂管理系统软件V6.0 2016 豪华版\\StudentMain.exe",
	};
	for (int i = 0; i < 6; i++) {
		if (Path::Exists(mabeInHere[i])) {
			_StudentMainPath = mabeInHere[i];
			_StudentMainFileLocated = true;
			return true;
		}
	}

	// ===== 多版本兼容兑底 =====
	// 1) 枚举卸载表：DisplayName 含 极域/e-Learning/Mythware/TopDomain 的项取 DisplayIcon
	std::wstring found;
	if (FindMythwareUninstallPath(found)) {
		if (mythware_ext::IsMythwareProcessName(Path::GetFileName(found).c_str()) && Path::Exists(found)) {
			_StudentMainPath = found;
			_StudentMainFileLocated = true;
			currentLogger->Log(L"通过卸载表软匹配定位到极域主进程： %s", found.c_str());
			return true;
		}
	}
	// 2) 枚举 Program Files 下 Mythware*/e-Learning*/极域*/TopDomain* 目录找 StudentMain*.exe
	if (FindMythwareInstallDir(found)) {
		_StudentMainPath = found;
		_StudentMainFileLocated = true;
		currentLogger->Log(L"通过安装目录枚举定位到极域主进程： %s", found.c_str());
		return true;
	}

	return false;
}
bool TrainerWorkerInternal::LocateStudentMain(DWORD *outFirstPid)
{
	if (current_system_process)
	{
		bool done = false;
		for (PSYSTEM_PROCESSES p = current_system_process; !done; p = PSYSTEM_PROCESSES(PCHAR(p) + p->NextEntryOffset)) {
			// 多版本兼容：名单+前缀通配（ImageName 非 null 结尾，先构造安全字符串）
			std::wstring img;
			if (p->ImageName.Length && p->ImageName.Buffer)
				img.assign(p->ImageName.Buffer, p->ImageName.Length / sizeof(WCHAR));
			if (!img.empty() && mythware_ext::IsMythwareProcessName(img.c_str()))
			{
				if (outFirstPid)*outFirstPid = (DWORD)p->ProcessId;
				if (!_StudentMainFileLocated) {
					//直接通过EXE确定进程位置
					HANDLE hProcess;
					if (NT_SUCCESS(MOpenProcessNt((DWORD)p->ProcessId, &hProcess))) {
						WCHAR buffer[MAX_PATH];
						if (MGetProcessFullPathEx(hProcess, buffer)) {
							_StudentMainPath = buffer;
							_StudentMainFileLocated = true;
							currentLogger->Log(L"通过进程 StudentMain.exe [%d] 定位到位置： %s", (DWORD)p->ProcessId, _StudentMainPath);
							CloseHandle(hProcess);
							return true;
						}
						CloseHandle(hProcess);
					}
				}

				return true;
			}
			done = p->NextEntryOffset == 0;
		}
	}
	return false;
}

void TrainerWorkerInternal::UpdateStudentMainInfo(bool byUser)
{
	if (_Callback)
		_Callback->OnUpdateStudentMainInfo(_StudentMainPid > 4, _StudentMainPath.c_str(), _StudentMainPid, byUser);
}
void TrainerWorkerInternal::UpdateState()
{
	if (_Callback) 
	{
		TrainerWorkerCallback::TrainerStatus status;
		if (_StudentMainPid > 4) {
			if (_StudentMainControlled) {
				_StatusTextMain = L"已控制极域电子教室";

				if (!_Running) {
					_StatusTextMain += L" 但控制器未启动";
					status = TrainerWorkerCallback::TrainerStatus::TrainerStatusStopped;
				}
				else if (_StudentMainRunningLock)
				{
					_StatusTextMore = L"已为您解锁极域电子教室<br/>您可以放心继续您的工作";
					status = TrainerWorkerCallback::TrainerStatus::TrainerStatusControlledAndUnLocked;
				}
				else {
					_StatusTextMore = L"您可以放心继续您的工作";
					status = TrainerWorkerCallback::TrainerStatus::TrainerStatusControlled;
				}
			}
			else {
				_StatusTextMain = L"无法控制极域电子教室";
				if (!_Running) {
					_StatusTextMain = L"控制器未启动";
					_StatusTextMore = L"您已手动停止控制器<br / >当前不会对极域做任何操作";
					status = TrainerWorkerCallback::TrainerStatus::TrainerStatusStopped;
				}
				else if (_HookDllInjected) {
					_StatusTextMore = L"毒已插入极域，但未正常运行<br / ><span style=\"color:#f41702\">您可能需要重新启动极域</span>";
					status = TrainerWorkerCallback::TrainerStatus::TrainerStatusUnknowProblem;
				}
				else {
					_StatusTextMore = L"向极域电子教室插入病毒失败<br / >错误详情请查看 <a id=\"link_log\">日志</a>";
					status = TrainerWorkerCallback::TrainerStatus::TrainerStatusControllFailed;
				}
			}
		}
		else {
			_StatusTextMain = L"极域电子教室未运行";
			if (!_Running) {
				_StatusTextMain = L"极域电子教室未运行 并且控制器未启动";
				_StatusTextMore = L"您已手动停止控制器<br / >当前不会检测极域的运行";
				status = TrainerWorkerCallback::TrainerStatus::TrainerStatusStopped;
			}
			else if (_StudentMainFileLocated) {
				status = TrainerWorkerCallback::TrainerStatus::TrainerStatusNotRunning;
				_StatusTextMore = L"已在此计算机上找到极域电子教室<br / >你可以点击 <b>下方按钮</b> 运行它";
			}
			else {
				status = TrainerWorkerCallback::TrainerStatus::TrainerStatusNotFound;
				_StatusTextMore = L"未在此计算机上找到极域电子教室";
			}
		}

		_Callback->OnUpdateState(status, _StatusTextMain.c_str(), _StatusTextMore.c_str());
	}
}

bool TrainerWorkerInternal::InjectHookDll()
{
	//F-03: InjectMode=None 降级为仅 Ring3 能力（结束进程/监控），避免被安全软件反复拦截
	wstring injectMode = currentApp->GetSettings()->GetSettingStr(L"InjectMode", L"RemoteThread", MAX_PATH);
	if (injectMode == L"None") {
		static bool warned = false;
		if (!warned) {
			currentLogger->LogWarn(L"注入已被配置禁用（InjectMode=None），广播拦截等高级功能不可用");
			warned = true;
		}
		return false;
	}
	return InjectDll(_StudentMainPid, currentApp->GetPartFullPath(PART_HOOKER));
}

// F-03：根据错误码给出用户可执行建议
static void LogInjectErrorHint(DWORD lastError) {
	switch (lastError) {
	case ERROR_ACCESS_DENIED:          // 5
	case 0xC0000022 /*STATUS_ACCESS_DENIED*/:
		currentLogger->LogWarn(L"  建议：请以管理员身份运行本程序，或关闭安全软件/加白名单"); break;
	case ERROR_NOT_ENOUGH_MEMORY:       // 8
		currentLogger->LogWarn(L"  建议：目标进程内存不足，请重启极域后重试"); break;
	case ERROR_INVALID_HANDLE:          // 6
		currentLogger->LogWarn(L"  建议：目标进程已退出，请重新检测"); break;
	case ERROR_NOACCESS:                // 998
		currentLogger->LogWarn(L"  建议：被安全软件拦截，请加白名单后重试"); break;
	case ERROR_INVALID_PARAMETER:       // 87
		currentLogger->LogWarn(L"  建议：参数无效，可能是目标位数不匹配"); break;
	case ERROR_GEN_FAILURE:             // 31
	case ERROR_BAD_EXE_FORMAT:          // 193
		currentLogger->LogWarn(L"  建议：DLL 位数与目标进程不匹配"); break;
	default:
		if (lastError >= 1)
			currentLogger->LogWarn(L"  建议：请确认 JiYuTrainerHooks.dll 未被杀毒软件隔离");
		break;
	}
}
bool TrainerWorkerInternal::InjectDll(DWORD pid, LPCWSTR dllPath)
{
	HANDLE hRemoteProcess = NULL;
	//打开进程
	NTSTATUS ntStatus = MOpenProcessNt(pid, &hRemoteProcess);
	if (!NT_SUCCESS(ntStatus)) {
		currentLogger->LogError2(L"注入模块失败：打开进程失败：0x%08X", ntStatus);
		LogInjectErrorHint((DWORD)(ntStatus & 0xFFFF));
		return FALSE;
	}

	//位数校验：跨位数注入必然失败，提前拒绝并给出明确原因
	BOOL selfWow64 = FALSE, targetWow64 = FALSE;
	BOOL selfOk = IsWow64Process(GetCurrentProcess(), &selfWow64);
	BOOL targetOk = IsWow64Process(hRemoteProcess, &targetWow64);
	if (!selfOk || !targetOk || selfWow64 != targetWow64) {
		currentLogger->LogError2(L"注入模块失败：进程位数不匹配（本程序 WoW64=%d，目标 WoW64=%d）",
			selfOk ? (int)selfWow64 : -1, targetOk ? (int)targetWow64 : -1);
		CloseHandle(hRemoteProcess);
		return FALSE;
	}

	wchar_t *pszLibFileRemote = NULL;

	//使用VirtualAllocEx函数在远程进程的内存地址空间分配DLL文件名空间
	size_t pathBytes = sizeof(wchar_t) * (lstrlen(dllPath) + 1);
	pszLibFileRemote = (wchar_t *)VirtualAllocEx(hRemoteProcess, NULL, pathBytes, MEM_COMMIT, PAGE_READWRITE);
	if (pszLibFileRemote == NULL) {
		DWORD err = GetLastError();
		currentLogger->LogError2(L"注入模块失败：VirtualAllocEx 失败（错误码 %d）", err);
		LogInjectErrorHint(err);
		CloseHandle(hRemoteProcess);
		return FALSE;
	}

	//使用WriteProcessMemory函数将DLL的路径名写入到远程进程的内存空间
	if (!WriteProcessMemory(hRemoteProcess, pszLibFileRemote, (void *)dllPath, pathBytes, NULL)) {
		DWORD err = GetLastError();
		currentLogger->LogError2(L"注入模块失败：WriteProcessMemory 失败（错误码 %d，可能被安全软件拦截）", err);
		LogInjectErrorHint(err);
		VirtualFreeEx(hRemoteProcess, pszLibFileRemote, 0, MEM_RELEASE);
		CloseHandle(hRemoteProcess);
		return FALSE;
	}

	//计算LoadLibraryW的入口地址
	PTHREAD_START_ROUTINE pfnStartAddr = (PTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandle(TEXT("Kernel32")), "LoadLibraryW");
	if (pfnStartAddr == NULL) {
		currentLogger->LogError2(L"注入模块失败：无法定位 LoadLibraryW");
		VirtualFreeEx(hRemoteProcess, pszLibFileRemote, 0, MEM_RELEASE);
		CloseHandle(hRemoteProcess);
		return FALSE;
	}

	//启动远程线程LoadLibraryW，通过远程线程调用创建新的线程
	HANDLE hRemoteThread = NULL;
	if ((hRemoteThread = CreateRemoteThread(hRemoteProcess, NULL, 0, pfnStartAddr, pszLibFileRemote, 0, NULL)) == NULL)
	{
		DWORD err = GetLastError();
		currentLogger->LogError2(L"注入模块失败：CreateRemoteThread 失败（错误码 %d）", err);
		LogInjectErrorHint(err);
		VirtualFreeEx(hRemoteProcess, pszLibFileRemote, 0, MEM_RELEASE);
		CloseHandle(hRemoteProcess);
		return FALSE;
	}

	//等待远端加载完成（带超时，避免无期限挂起）
	DWORD waitResult = WaitForSingleObject(hRemoteThread, 10000);
	DWORD remoteExitCode = 0;
	if (waitResult == WAIT_OBJECT_0)
		GetExitCodeThread(hRemoteThread, &remoteExitCode);

	VirtualFreeEx(hRemoteProcess, pszLibFileRemote, 0, MEM_RELEASE);
	CloseHandle(hRemoteThread);
	CloseHandle(hRemoteProcess);

	if (waitResult != WAIT_OBJECT_0) {
		currentLogger->LogError2(L"注入模块失败：远程线程未在 10 秒内完成（等待结果 %d）", waitResult);
		currentLogger->LogWarn(L"  建议：远端 LoadLibraryW 可能被安全软件挂钩拦截，请加白名单");
		return FALSE;
	}
	if (remoteExitCode == 0) {
		currentLogger->LogError2(L"注入模块失败：远端 LoadLibraryW 返回 0，DLL 可能被安全软件拦截或位数不匹配");
		currentLogger->LogWarn(L"  建议：请确认 JiYuTrainerHooks.dll 位数与极域进程一致，且未被安全软件隔离");
		return FALSE;
	}

	return true;
}
bool TrainerWorkerInternal::UnInjectDll(DWORD pid, LPCWSTR moduleName)
{
	HANDLE hProcess = NULL;
	//打开进程
	NTSTATUS ntStatus = MOpenProcessNt(pid, &hProcess);
	if (!NT_SUCCESS(ntStatus)) {
		currentLogger->LogError2(L"卸载模块失败：打开进程失败：0x%08X", ntStatus);
		LogInjectErrorHint((DWORD)(ntStatus & 0xFFFF));
		return FALSE;
	}
	DWORD pszLibFileRemoteSize = sizeof(wchar_t) * (lstrlen(moduleName) + 1);
	wchar_t *pszLibFileRemote = NULL;
	//使用VirtualAllocEx函数在远程进程的内存地址空间分配DLL文件名空间
	pszLibFileRemote = (wchar_t *)VirtualAllocEx(hProcess, NULL, pszLibFileRemoteSize, MEM_COMMIT, PAGE_READWRITE);
	if (pszLibFileRemote == NULL) {
		DWORD err = GetLastError();
		currentLogger->LogError2(L"卸载模块失败：VirtualAllocEx 失败（错误码 %d）", err);
		LogInjectErrorHint(err);
		CloseHandle(hProcess);
		return FALSE;
	}
	//使用WriteProcessMemory函数将DLL的路径名写入到远程进程的内存空间
	if (!WriteProcessMemory(hProcess, pszLibFileRemote, (void *)moduleName, pszLibFileRemoteSize, NULL)) {
		DWORD err = GetLastError();
		currentLogger->LogError2(L"卸载模块失败：WriteProcessMemory 失败（错误码 %d）", err);
		LogInjectErrorHint(err);
		VirtualFreeEx(hProcess, pszLibFileRemote, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		return FALSE;
	}

	DWORD dwHandle = 0;
	DWORD dwID = 0;
	LPVOID pFunc = GetProcAddress(GetModuleHandle(TEXT("Kernel32")), "GetModuleHandleW");
	HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pFunc, pszLibFileRemote, 0, &dwID);
	if (!hThread) {
		DWORD err = GetLastError();
		currentLogger->LogError2(L"卸载模块失败：创建远程线程失败：%d", err);
		LogInjectErrorHint(err);
		VirtualFreeEx(hProcess, pszLibFileRemote, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		return FALSE;
	}

	// 等待GetModuleHandle运行完毕（带超时，避免无期限挂起）
	if (WaitForSingleObject(hThread, 10000) != WAIT_OBJECT_0) {
		currentLogger->LogError2(L"卸载模块失败：GetModuleHandleW 未在 10 秒内完成");
		CloseHandle(hThread);
		VirtualFreeEx(hProcess, pszLibFileRemote, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		return FALSE;
	}
	// 获得GetModuleHandle的返回值
	GetExitCodeThread(hThread, &dwHandle);
	CloseHandle(hThread);
	// 释放目标进程中申请的空间
	VirtualFreeEx(hProcess, pszLibFileRemote, 0, MEM_RELEASE);

	// 使目标进程调用FreeLibrary，卸载DLL
	pFunc = GetProcAddress(GetModuleHandle(TEXT("Kernel32")), "FreeLibrary");
	hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pFunc, (LPVOID)dwHandle, 0, &dwID);
	if (!hThread) {
		DWORD err = GetLastError();
		currentLogger->LogError2(L"卸载模块失败：创建远程线程失败：%d", err);
		LogInjectErrorHint(err);
		CloseHandle(hProcess);
		return FALSE;
	}

	// 等待FreeLibrary卸载完毕（带超时）
	BOOL unloaded = (WaitForSingleObject(hThread, 10000) == WAIT_OBJECT_0);
	CloseHandle(hThread);
	CloseHandle(hProcess);

	if (!unloaded)
		currentLogger->LogError2(L"卸载模块失败：FreeLibrary 未在 10 秒内完成");

	return unloaded;
}
bool TrainerWorkerInternal::UnloadHookDll()
{
	bool unloaded = false;
	if (_MasterHelperPid > 4) {
		if (UnInjectDll(_MasterHelperPid, L"JiYuTrainerHooks.dll")) {
			currentLogger->Log(L"已强制卸载 MasterHelper 注入模块");
			unloaded = true;
		}
		//KillProcess(_MasterHelperPid, false);
	}
	if (_StudentMainPid > 4) {
		if (UnInjectDll(_StudentMainPid, L"JiYuTrainerHooks.dll")) {
			currentLogger->Log(L"已强制卸载 StudentMain 注入模块");
			unloaded = true;
		}
	}

	// 没有可卸载的目标也视为成功（模块本就不在，等价于已卸载）
	return unloaded || (_MasterHelperPid <= 4 && _StudentMainPid <= 4);
}
bool TrainerWorkerInternal::UnLoadNetFilterDriver()
{
	return MUnLoadDriverServiceWithMessage(L"TDNetFilter");
}
bool TrainerWorkerInternal::UnLoadJiYuProtectDriver()
{
	return false;
}

bool TrainerWorkerInternal::SwitchFakeFull()
{
	if (_FakeFull) { 
		_FakeFull = false; 
		SendToInjectedDll(L"hk:fkfull:false");
		FakeFull(_FakeFull);
	}
	else if(_StudentMainRunningLock) { 
		_FakeFull = true; 
		SendToInjectedDll(L"hk:fkfull:true");
		FakeFull(_FakeFull);
	}

	return _FakeFull;
}
void TrainerWorkerInternal::FakeFull(bool fk) {
	if (_CurrentBroadcastWnd)
	{
		if (fk) {
			SetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE, GetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE) | WS_EX_TOPMOST);
			SetWindowLong(_CurrentBroadcastWnd, GWL_STYLE, GetWindowLong(_CurrentBroadcastWnd, GWL_STYLE) ^ (WS_BORDER | WS_OVERLAPPEDWINDOW));
			SetWindowPos(_CurrentBroadcastWnd, HWND_TOPMOST, 0, 0, screenWidth, screenHeight, SWP_SHOWWINDOW);
			SendMessage(_CurrentBroadcastWnd, WM_SIZE, 0, MAKEWPARAM(screenWidth, screenHeight));
			/*HWND jiYuGBDeskRdWnd = FindWindowExW(currentGbWnd, NULL, NULL, L"TDDesk Render Window");
			if (jiYuGBDeskRdWnd != NULL) {

			}*/
			_FakeBroadcastFull = true;
			currentLogger->Log(L"调整广播窗口假装全屏状态");
		}
		else {
			_FakeBroadcastFull = false;
			FixWindow(_CurrentBroadcastWnd, (LPWSTR)L"屏幕广播");
			int w = (int)((double)screenWidth * (3.0 / 4.0)), h = (int)((double)screenHeight * (double)(4.0 / 5.0));
			SetWindowPos(_CurrentBroadcastWnd, 0, (screenWidth - w) / 2, (screenHeight - h) / 2, w, h, SWP_NOZORDER | SWP_SHOWWINDOW);
			currentLogger->Log(L"取消广播窗口假装全屏状态");
		}
	}
	if (_CurrentBlackScreenWnd) 
	{
		if (fk) {
			SetWindowLong(_CurrentBlackScreenWnd, GWL_EXSTYLE, GetWindowLong(_CurrentBlackScreenWnd, GWL_EXSTYLE) | WS_EX_TOPMOST);
			SetWindowLong(_CurrentBlackScreenWnd, GWL_STYLE, GetWindowLong(_CurrentBlackScreenWnd, GWL_STYLE) ^ (WS_BORDER | WS_OVERLAPPEDWINDOW));
			SetWindowPos(_CurrentBlackScreenWnd, HWND_TOPMOST, 0, 0, screenWidth, screenHeight, SWP_SHOWWINDOW);
			SendMessage(_CurrentBlackScreenWnd, WM_SIZE, 0, MAKEWPARAM(screenWidth, screenHeight));
			SendMessage(_CurrentBlackScreenWnd, WM_SIZE, 0, MAKEWPARAM(screenWidth, screenHeight));
			_FakeBlackScreenFull = true;
			currentLogger->Log(L"调整黑屏窗口假装全屏状态");
		}
		else {
			_FakeBlackScreenFull = false;
			FixWindow(_CurrentBlackScreenWnd, (LPWSTR)L"BlackScreen Window");
			currentLogger->Log(L"取消黑屏窗口假装全屏状态");
		}
	}
	if (!fk && !_CurrentBlackScreenWnd && !_CurrentBroadcastWnd && (_FakeBlackScreenFull || _FakeBroadcastFull)) {
		_FakeBroadcastFull = false;
		_FakeBlackScreenFull = false;
	}
}
void TrainerWorkerInternal::ManualFull(bool fk)
{
	currentLogger->Log(L"receive ManualFull %s", fk ? L"true" : L"false");
	if (_CurrentBroadcastWnd) 
	{
		if (fk) {
			SetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE, GetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE) | WS_EX_TOPMOST);
			SetWindowLong(_CurrentBroadcastWnd, GWL_STYLE, (GetWindowLong(_CurrentBroadcastWnd, GWL_STYLE) ^ (WS_BORDER | WS_OVERLAPPEDWINDOW)) | WS_SYSMENU);
			SetWindowPos(_CurrentBroadcastWnd, HWND_TOPMOST, 0, 0, screenWidth, screenHeight, SWP_SHOWWINDOW);
			SendMessage(_CurrentBroadcastWnd, WM_SIZE, 0, MAKEWPARAM(screenWidth, screenHeight));
		}
		else {
			FixWindow(_CurrentBroadcastWnd, (LPWSTR)L"屏幕广播");
			int w = (int)((double)screenWidth * (3.0 / 4.0)), h = (int)((double)screenHeight * (double)(4.0 / 5.0));
			SetWindowPos(_CurrentBroadcastWnd, 0, (screenWidth - w) / 2, (screenHeight - h) / 2, w, h, SWP_NOZORDER | SWP_SHOWWINDOW);
		}
	}
}
void TrainerWorkerInternal::ManualTop(bool fk)
{
	currentLogger->Log(L"receive ManualTop %s", fk ? L"true" : L"false");
	if (_CurrentBroadcastWnd)
	{
		if (fk) {
			SetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE, GetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE) | WS_EX_TOPMOST);
			SetWindowPos(_CurrentBroadcastWnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_SHOWWINDOW | SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
		}
		else {
			SetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE, GetWindowLong(_CurrentBroadcastWnd, GWL_EXSTYLE) ^ WS_EX_TOPMOST);
			SetWindowPos(_CurrentBroadcastWnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_SHOWWINDOW | SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
		}
	}
}
bool TrainerWorkerInternal::ChecIsJIYuWindow(HWND hWnd, LPDWORD outPid, LPDWORD outTid) {
	if (_StudentMainPid == 0) return false;
	DWORD pid = 0, tid = GetWindowThreadProcessId(hWnd, &pid);
	if (outPid) *outPid = pid;
	if (outTid) *outTid = tid;
	return pid == _StudentMainPid;
}
bool TrainerWorkerInternal::CheckIsTargetWindow(LPWSTR text, HWND hWnd) {
	bool b = false;
	
	if (StrEqual(text, L"BlackScreen Window")) {
		b = true;
		_LastResoveBlackScreenWindow = true;
		if (!_FirstBlackScreenWindow) {
			_FirstBlackScreenWindow = true;
			if (_Callback) _Callback->OnResolveBlackScreenWindow();
		}
		_CurrentBlackScreenWnd = hWnd;
		if (_FakeBlackScreenFull) return false;
	}
	else if (CheckWindowTextIsGb(text)) {
		b = true;
		_LastResoveBroadcastWindow = true;
		_CurrentBroadcastWnd = hWnd;
		if (_FakeBroadcastFull) return false;
	}
	return b;
}
void TrainerWorkerInternal::FixWindow(HWND hWnd, LPWSTR text)
{
	_LastResolveWindowCount++;

	LONG oldLong = GetWindowLong(hWnd, GWL_EXSTYLE);

	if (StrEqual(text, L"BlackScreen Window"))
	{
		oldLong = GetWindowLong(hWnd, GWL_EXSTYLE);
		{
			SetWindowLong(hWnd, GWL_EXSTYLE, (oldLong ^ WS_EX_APPWINDOW) | WS_EX_NOACTIVATE);
			SetWindowPos(hWnd, 0, 20, 20, 90, 150, SWP_NOZORDER | SWP_DRAWFRAME | SWP_NOACTIVATE);
			ShowWindow(hWnd, SW_HIDE);
		}
	}
	//Un top
	if (CheckWindowTextIsGb(text))
	{
		if (!setAllowGbTop && (oldLong & WS_EX_TOPMOST) == WS_EX_TOPMOST)
		{
			SetWindowLong(hWnd, GWL_EXSTYLE, oldLong ^ WS_EX_TOPMOST);
			SetWindowPos(hWnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
		}
		if (!gbFullManual) 
		{
			//Set border and sizeable
			SetWindowLong(hWnd, GWL_STYLE, GetWindowLong(hWnd, GWL_STYLE) | (WS_BORDER | WS_OVERLAPPEDWINDOW));
		}
	}
	else if(setAutoIncludeFullWindow)
	{
		if ((oldLong & WS_EX_TOPMOST) == WS_EX_TOPMOST)
		{
			SetWindowLong(hWnd, GWL_EXSTYLE, oldLong ^ WS_EX_TOPMOST);
			SetWindowPos(hWnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
		}

		//Set border and sizeable
		SetWindowLong(hWnd, GWL_STYLE, GetWindowLong(hWnd, GWL_STYLE) | (WS_BORDER | WS_OVERLAPPEDWINDOW));

	}

	SetWindowPos(hWnd, 0, 0, 0, 0, 0, SWP_NOZORDER | SWP_NOSIZE | SWP_NOMOVE | SWP_DRAWFRAME | SWP_NOACTIVATE);
}
bool TrainerWorkerInternal::CheckWindowTextIsGb(const wchar_t* text) {
	return StringHlp::StrContainsW(text, L"广播", nullptr) || StringHlp::StrContainsW(text, L"演示", nullptr)
		|| StringHlp::StrContainsW(text, L"共享", nullptr)
		|| StringHlp::StrEqualW(text, L"屏幕演播室窗口");
}

BOOL CALLBACK TrainerWorkerInternal::EnumWindowsProc(HWND hWnd, LPARAM lParam)
{
	TrainerWorkerInternal *self =(TrainerWorkerInternal *)lParam;
	if (IsWindowVisible(hWnd) && self->ChecIsJIYuWindow(hWnd, NULL, NULL)) {
		WCHAR text[50];
		GetWindowText(hWnd, text, 50);
		if (StrEqual(text, L"JiYu Trainer Virus Window")) return TRUE;

		RECT rc;
		GetWindowRect(hWnd, &rc);
		if (self->CheckIsTargetWindow(text, hWnd)) {
			//JiYu window
			MsgCenteAppendHWND(hWnd);
			self->FixWindow(hWnd, text);
		}
		else if (self->setAutoIncludeFullWindow && rc.top == 0 && rc.left == 0 && rc.right == self->screenWidth && rc.bottom == self->screenHeight) {
			//Full window
			MsgCenteAppendHWND(hWnd);
			self->FixWindow(hWnd, text);
		}
	}
	return TRUE;
}
VOID CALLBACK TrainerWorkerInternal::TimerProc(HWND hWnd, UINT message, UINT_PTR iTimerID, DWORD dwTime)
{
	if (currentTrainerWorker != nullptr) 
	{
		if (iTimerID == TIMER_RESET_PID) {
			currentTrainerWorker->RunResetPid();
		}
		if (iTimerID == TIMER_CK) {
			currentTrainerWorker->RunCk();
		}
	}
}
LRESULT CALLBACK TrainerWorkerInternal::CBTProc(int nCode, WPARAM wParam, LPARAM lParam)
{
	if (nCode < 0)
		return CallNextHookEx(currentTrainerWorker->hMsgBoxHook, nCode, wParam, lParam);
	switch (nCode)
	{
	case HCBT_ACTIVATE: {
		// 现在wParam中就是message box的句柄
		HWND hWnd = (HWND)wParam;
		HWND hWndOwner = GetWindow(hWnd, GW_OWNER);

		// 我们已经有了message box的句柄，在这里我们就可以定制message box了!
		if (hWndOwner && hWndOwner  == currentTrainerWorker->hWndMain)
		{
			//窗口在父窗口居中
			RECT rect; GetWindowRect(hWnd, &rect);
			RECT rectParent; GetWindowRect(hWndOwner, &rectParent);
			rect.left = ((rectParent.right - rectParent.left) - (rect.right - rect.left)) / 2 + rectParent.left;
			rect.top = ((rectParent.bottom - rectParent.top) - (rect.bottom - rect.top)) / 2 + rectParent.top;
			SetWindowPos(hWnd, 0, rect.left, rect.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
		}
		return 0;
	}
	}
	// Call the next hook, if there is one
	return CallNextHookEx(currentTrainerWorker->hMsgBoxHook, nCode, wParam, lParam);
}

bool UnDecryptJiyuKnock(BYTE* Data, DWORD cbData, WCHAR* ss)
{
	// 修复 P1-6：原反编译实现的 do...while(v15) 以"读到 0 字符"为唯一终止条件，
	// 既未校验 Data[0]（字符串偏移）是否落在 cbData 内，也未限制向栈上 v4[34] 的
	// 拷贝长度；畸形/篡改的注册表值会导致越界读 Data 与越界写栈。
	// MinGW 无 SEH，catch(...) 捕获不到访问冲突，因此改为显式边界检查。
	if (!Data || cbData < 4 || !ss) return false;

	// 与原实现一致：先把输出清零（调用方为 WCHAR[34]）
	memset(ss, 0, 32 * sizeof(WCHAR));

	// 原两轮 DWORD 异或（0x50434C45 与 0x454C4350）合并为一次等价异或，
	// 用 memcpy 避免未对齐指针解引用；仅处理完整 DWORD。
	const DWORD kXor = 0x50434C45u ^ 0x454C4350u;
	DWORD dwords = cbData >> 2;
	for (DWORD d = 0; d < dwords; ++d) {
		DWORD v;
		memcpy(&v, Data + d * 4, sizeof(v));
		v ^= kXor;
		memcpy(Data + d * 4, &v, sizeof(v));
	}

	// 解密后的首字节是字符串在 Data 内的偏移，必须落在有效范围内。
	DWORD off = Data[0];
	if (off >= cbData || (cbData - off) < sizeof(WORD)) return false;

	// 目标 v4 有 34 个 WORD；最多写 33 个（下标 0..32），末位保留给 NUL。
	WORD v4[34] = { 0 };
	DWORD maxWords = (cbData - off) / sizeof(WORD);
	if (maxWords > 33) maxWords = 33;
	bool terminated = false;
	for (DWORD k = 0; k < maxWords; ++k) {
		WORD w;
		memcpy(&w, Data + off + k * sizeof(WORD), sizeof(w));
		v4[k] = w;
		if (w == 0) { terminated = true; break; }
	}
	// 没有终止符说明数据被截断/损坏，直接失败，不猜测截断位置。
	if (!terminated) return false;

	for (DWORD i = 0; i < 32; ++i) ss[i] = (WCHAR)v4[i];
	return true;
}
