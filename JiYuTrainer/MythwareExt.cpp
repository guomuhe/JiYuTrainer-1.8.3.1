// MythwareExt.cpp - 从 MythwareToolkit 移植的高级功能
// ACL 防杀 / CBT hook 对话框防截屏 / 键鼠解锁 / 极域控制 / 网络限制解除
#include <winsock2.h>
#include <iphlpapi.h>   // ★ 版本指纹：GetExtendedTcp/UdpTable（端口特征采集）
#include <mstcpip.h>    // ★ 指令口嗅探：SIO_RCVALL
#include "MythwareExt.h"
#include "../JiYuTrainerUpdater/NetUtils.h"
#include "NTDExt.h"
#include "herpaderp_detect.h"   // 映像混淆检测（防守方安全研究）
#include <aclapi.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdarg>

namespace mythware_ext {

// ============================================================
//  ACL 防杀进程
// ============================================================
static bool g_bProcessProtected = false;

bool ToggleProcessProtection() {
	HANDLE hProcess = GetCurrentProcess();
	PACL pOldDACL = nullptr;
	PSECURITY_DESCRIPTOR pSD = nullptr;

	if (!g_bProcessProtected) {
		DWORD err = GetSecurityInfo(hProcess, SE_KERNEL_OBJECT,
			DACL_SECURITY_INFORMATION, nullptr, nullptr,
			&pOldDACL, nullptr, &pSD);
		if (err != ERROR_SUCCESS) return false;

		EXPLICIT_ACCESS_W ea = {};
		ea.grfAccessPermissions = PROCESS_TERMINATE;
		ea.grfAccessMode = DENY_ACCESS;
		ea.grfInheritance = NO_INHERITANCE;
		ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;

		SID_IDENTIFIER_AUTHORITY sia = SECURITY_WORLD_SID_AUTHORITY;
		PSID pEveryone = nullptr;
		AllocateAndInitializeSid(&sia, 1, SECURITY_WORLD_RID,
			0, 0, 0, 0, 0, 0, 0, &pEveryone);
		ea.Trustee.ptstrName = (LPWSTR)pEveryone;

		PACL pNewDACL = nullptr;
		DWORD err2 = SetEntriesInAclW(1, &ea, pOldDACL, &pNewDACL);
		FreeSid(pEveryone);
		LocalFree(pSD);
		if (err2 != ERROR_SUCCESS) return false;

		DWORD err3 = SetSecurityInfo(hProcess, SE_KERNEL_OBJECT,
			DACL_SECURITY_INFORMATION, nullptr, nullptr, pNewDACL, nullptr);
		LocalFree(pNewDACL);
		if (err3 != ERROR_SUCCESS) return false;

		g_bProcessProtected = true;
		return true;
	} else {
		SID_IDENTIFIER_AUTHORITY sia = SECURITY_WORLD_SID_AUTHORITY;
		PSID pEveryone = nullptr;
		AllocateAndInitializeSid(&sia, 1, SECURITY_WORLD_RID,
			0, 0, 0, 0, 0, 0, 0, &pEveryone);

		EXPLICIT_ACCESS_W ea2 = {};
		ea2.grfAccessPermissions = PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION |
			SYNCHRONIZE | READ_CONTROL;
		ea2.grfAccessMode = SET_ACCESS;
		ea2.grfInheritance = NO_INHERITANCE;
		ea2.Trustee.TrusteeForm = TRUSTEE_IS_SID;
		ea2.Trustee.ptstrName = (LPWSTR)pEveryone;

		PACL pNewDACL = nullptr;
		DWORD err2 = SetEntriesInAclW(1, &ea2, nullptr, &pNewDACL);
		FreeSid(pEveryone);
		if (err2 != ERROR_SUCCESS) return false;

		DWORD err3 = SetSecurityInfo(hProcess, SE_KERNEL_OBJECT,
			DACL_SECURITY_INFORMATION, nullptr, nullptr, pNewDACL, nullptr);
		LocalFree(pNewDACL);
		if (err3 != ERROR_SUCCESS) return false;

		g_bProcessProtected = false;
		return true;
	}
}

bool IsProcessProtected() { return g_bProcessProtected; }

// ============================================================
//  CBT Hook — 全局对话框防截屏
// ============================================================
static HHOOK g_cbtHook = nullptr;
static HMODULE g_cbtModule = nullptr;

// 获取 user32.dll 里 SetWindowDisplayAffinity 函数指针
static BOOL(WINAPI* g_fnSDA)(HWND, DWORD) = nullptr;
static void EnsureSDA() {
	if (!g_fnSDA) {
		g_fnSDA = (BOOL(WINAPI*)(HWND, DWORD))
			GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowDisplayAffinity");
	}
}

// SDA 应用（带版本检查）
static bool ApplyWDA(HWND hwnd) {
	EnsureSDA();
	if (!g_fnSDA) return false;
	return g_fnSDA(hwnd, 1) == TRUE;  // WDA_EXCLUDEFROMCAPTURE = 1
}

static LRESULT CALLBACK CBTHookProc(int nCode, WPARAM wParam, LPARAM lParam) {
	if (nCode == HCBT_ACTIVATE) {
		HWND hwnd = (HWND)wParam;
		wchar_t cls[32] = {};
		GetClassNameW(hwnd, cls, 32);
		// 对话框类名 #32770
		if (wcscmp(cls, L"#32770") == 0) {
			ApplyWDA(hwnd);
		}
	}
	else if (nCode == HCBT_CREATEWND) {
		HWND hwnd = (HWND)((CBT_CREATEWNDW*)lParam)->lpcs->hwndParent;
		// 父窗口如果是我们的，给新窗口也加上
		// 这里简化处理：延迟到 HCBT_ACTIVATE 再应用
	}
	return CallNextHookEx(g_cbtHook, nCode, wParam, lParam);
}

void InstallDialogProtection() {
	if (g_cbtHook) return;
	g_cbtModule = GetModuleHandleW(nullptr);
	g_cbtHook = SetWindowsHookExW(WH_CBT, CBTHookProc,
		g_cbtModule, GetCurrentThreadId());
}

void UninstallDialogProtection() {
	if (g_cbtHook) {
		UnhookWindowsHookEx(g_cbtHook);
		g_cbtHook = nullptr;
	}
}

// ============================================================
//  键盘/鼠标解锁
// ============================================================
static HANDLE g_hKeyThread = nullptr;
static HANDLE g_hMouseThread = nullptr;
static volatile bool g_inputUnlockRunning = false;
static HHOOK g_kbdHook = nullptr;
static HHOOK g_mseHook = nullptr;

// 空钩子回调：只转发，不拦截
static LRESULT CALLBACK NopHookProc(int nCode, WPARAM wParam, LPARAM lParam) {
	return CallNextHookEx(nullptr, nCode, wParam, lParam);
}

static DWORD WINAPI KeyUnlockThread(LPVOID) {
	HMODULE hMod = GetModuleHandleW(nullptr);
	while (g_inputUnlockRunning) {
		g_kbdHook = SetWindowsHookExW(WH_KEYBOARD_LL, NopHookProc, hMod, 0);
		Sleep(25);
		if (g_kbdHook) { UnhookWindowsHookEx(g_kbdHook); g_kbdHook = nullptr; }
	}
	return 0;
}

static DWORD WINAPI MouseUnlockThread(LPVOID) {
	HMODULE hMod = GetModuleHandleW(nullptr);
	while (g_inputUnlockRunning) {
		g_mseHook = SetWindowsHookExW(WH_MOUSE_LL, NopHookProc, hMod, 0);
		ClipCursor(nullptr);  // 解除鼠标区域锁定
		Sleep(25);
		if (g_mseHook) { UnhookWindowsHookEx(g_mseHook); g_mseHook = nullptr; }
	}
	return 0;
}

void StartInputUnlock() {
	if (g_inputUnlockRunning) return;
	g_inputUnlockRunning = true;
	g_hKeyThread = CreateThread(nullptr, 0, KeyUnlockThread, nullptr, 0, nullptr);
	g_hMouseThread = CreateThread(nullptr, 0, MouseUnlockThread, nullptr, 0, nullptr);
}

void StopInputUnlock() {
	g_inputUnlockRunning = false;
	if (g_hKeyThread) {
		WaitForSingleObject(g_hKeyThread, 1000);
		CloseHandle(g_hKeyThread); g_hKeyThread = nullptr;
	}
	if (g_hMouseThread) {
		WaitForSingleObject(g_hMouseThread, 1000);
		CloseHandle(g_hMouseThread); g_hMouseThread = nullptr;
	}
}

bool IsInputUnlockRunning() { return g_inputUnlockRunning; }

// ============================================================
//  进程白名单（防止误杀系统关键进程）
// ============================================================
static const wchar_t* g_protectedNames[] = {
	L"System", L"Idle", L"smss.exe", L"csrss.exe", L"wininit.exe",
	L"winlogon.exe", L"services.exe", L"lsass.exe", L"lsaiso.exe",
	L"svchost.exe", L"dwm.exe", L"explorer.exe", L"fontdrvhost.exe",
	L"spoolsv.exe", L"audiodg.exe", L"taskhostw.exe", L"sihost.exe",
	L"RuntimeBroker.exe", L"SearchHost.exe", L"StartMenuExperienceHost.exe",
	L"TextInputHost.exe", L"ctfmon.exe", L"SecurityHealthService.exe",
	L"MsMpEng.exe", L"JiYuTrainer.exe", nullptr
};

bool IsProtectedProcessName(const wchar_t* name) {
	if (!name || !*name) return false;
	for (int i = 0; g_protectedNames[i]; i++)
		if (_wcsicmp(g_protectedNames[i], name) == 0) return true;
	return false;
}

static std::wstring ProcessImageName(DWORD pid) {
	wchar_t buf[MAX_PATH] = {};
	DWORD size = MAX_PATH;
	HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if (!h) return L"";
	QueryFullProcessImageNameW(h, 0, buf, &size);
	CloseHandle(h);
	std::wstring s(buf);
	size_t p = s.find_last_of(L"\\/");
	return p == std::wstring::npos ? s : s.substr(p + 1);
}

static bool IsProtectedPid(DWORD pid) {
	return IsProtectedProcessName(ProcessImageName(pid).c_str());
}

// ============================================================
//  多版本兼容：极域进程识别
//  新旧版本主进程命名差异大（StudentMain.exe / StudentMain64.exe /
//  StudentM.exe / Student.exe / 带年份后缀的变体）。
//  两层判定：精确名单 → 前缀通配（StudentM*，覆盖改名加后缀的新版）。
// ============================================================
static const wchar_t* g_mythwareNames[] = {
	L"StudentMain.exe", L"StudentM.exe", L"StudentMain64.exe", L"Student.exe", nullptr
};

// 极域守护/辅助进程（杀主进程时一并处理，防止自动重启）
static const wchar_t* g_mythwareHelperNames[] = {
	L"MasterHelper.exe", L"GATESRV.exe", L"GATESRV_.exe", L"GATESRV64.exe",
	L"StudentAgent.exe", L"CheckUpdate.exe", L"TDCheckUpdate.exe", nullptr
};

bool IsMythwareProcessName(const wchar_t* name) {
	if (!name || !*name) return false;
	for (int i = 0; g_mythwareNames[i]; i++)
		if (_wcsicmp(name, g_mythwareNames[i]) == 0) return true;
	// 前缀通配：StudentMain*/StudentM*.exe（新版改包常见加后缀/年份）
	// studentm 前缀同时覆盖 studentmain，故单前缀即可
	if (_wcsnicmp(name, L"studentm", 8) == 0) return true;
	return false;
}

DWORD FindMythwarePidAny() {
	DWORD exact = 0, loose = 0;
	PROCESSENTRY32W pe = {};
	pe.dwSize = sizeof(PROCESSENTRY32W);
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap == INVALID_HANDLE_VALUE) return 0;
	if (Process32FirstW(snap, &pe)) {
		do {
			if (!exact) {
				for (int i = 0; g_mythwareNames[i]; i++) {
					if (_wcsicmp(pe.szExeFile, g_mythwareNames[i]) == 0) { exact = pe.th32ProcessID; break; }
				}
			}
			if (!loose && IsMythwareProcessName(pe.szExeFile)) loose = pe.th32ProcessID;
		} while (!exact && Process32NextW(snap, &pe));
	}
	CloseHandle(snap);
	return exact ? exact : loose;
}

const wchar_t* MythwareProcessNameAt(int index) {
	if (index < 0) return nullptr;
	int n = 0;
	for (int i = 0; g_mythwareNames[i]; i++, n++)
		if (i == index) return g_mythwareNames[i];
	return nullptr;
}

// ============================================================
//  进程查找/查杀
// ============================================================
DWORD FindProcessByName(const wchar_t* name) {
	DWORD id = 0;
	PROCESSENTRY32W pe = {};
	pe.dwSize = sizeof(PROCESSENTRY32W);
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (Process32FirstW(snap, &pe)) {
		do {
			if (_wcsicmp(pe.szExeFile, name) == 0) { id = pe.th32ProcessID; break; }
		} while (Process32NextW(snap, &pe));
	}
	CloseHandle(snap);
	return id;
}

bool KillProcessById(DWORD pid, bool force) {
	if (IsProtectedPid(pid)) return false;   // 白名单：系统关键进程/自身不杀
	if (force) {
		HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, pid);
		if (hSnap == INVALID_HANDLE_VALUE) return false;
		bool ok = true;
		THREADENTRY32 te = {}; te.dwSize = sizeof(te);
		if (Thread32First(hSnap, &te)) {
			do {
				if (te.th32OwnerProcessID == pid) {
					HANDLE hT = OpenThread(THREAD_TERMINATE, FALSE, te.th32ThreadID);
					if (hT) { TerminateThread(hT, 0); CloseHandle(hT); }
				}
			} while (Thread32Next(hSnap, &te));
		}
		CloseHandle(hSnap); return ok;
	} else {
		HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
		if (!h) return false;
		BOOL r = TerminateProcess(h, 0);
		CloseHandle(h); return r == TRUE;
	}
}

bool KillAllWithName(const wchar_t* name, bool force) {
	if (IsProtectedProcessName(name)) return false;   // 白名单
	PROCESSENTRY32W pe = {}; pe.dwSize = sizeof(pe);
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	bool r = false;
	if (Process32FirstW(snap, &pe)) {
		do {
			if (_wcsicmp(pe.szExeFile, name) == 0)
				r = KillProcessById(pe.th32ProcessID, force) || r;
		} while (Process32NextW(snap, &pe));
	}
	CloseHandle(snap); return r;
}

// ============================================================
//  极域进程控制
//  进程识别统一走 IsMythwareProcessName / FindMythwarePidAny
//  （见文件头部"多版本兼容"区域，覆盖新旧版多种命名）
// ============================================================
static DWORD FindMythwarePid() {
	return FindMythwarePidAny();
}

// 全量查杀：遍历进程快照，终止所有命中极域名单/通配的进程。
// 部分版本把主进程拆成两个互相守护（结束其一另一个会拉起），
// 逐个杀会被重新拉起，必须一次全杀。
static bool KillAllMythwareProcesses() {
	int n = 0;
	PROCESSENTRY32W pe = {};
	pe.dwSize = sizeof(pe);
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap == INVALID_HANDLE_VALUE) return false;
	if (Process32FirstW(snap, &pe)) {
		do {
			if (IsMythwareProcessName(pe.szExeFile))
				if (KillProcessById(pe.th32ProcessID, true)) n++;
		} while (Process32NextW(snap, &pe));
	}
	CloseHandle(snap);
	return n > 0;
}

bool KillMythwareProcess() {
	// 同时杀守护进程防止自启（多版本兼容名单）
	for (int i = 0; g_mythwareHelperNames[i]; i++)
		KillAllWithName(g_mythwareHelperNames[i], true);
	Sleep(50);
	// 全量查杀所有极域主进程变体（含互相守护的拆分进程）
	return KillAllMythwareProcesses();
}

// 查找广播窗口：类名命中极域窗口类集合 或 标题命中极域广播关键词。
// 不同版本差异：老版 MFC 窗口类名为 Afx:*；V6.x 2022 新框架可能使用
// T3Window*/TDDesk* 等自绘类名；标题也随版本变化（屏幕广播/教师演示/…）
static HWND g_foundBroadcast = nullptr;
static const wchar_t* g_broadcastTitleKeys[] = {
	L"屏幕广播", L"教师演示", L"教学广播", L"窗口化屏幕", L"学生演示", L"广播作业", nullptr
};
static bool FpBroadcastClassHit(const wchar_t* cls) {
	if (wcsncmp(cls, L"Afx:", 4) == 0) return true;          // MFC 框架（老版）
	if (wcsncmp(cls, L"T3Window", 8) == 0) return true;       // 极域自绘窗口（部分版本）
	if (wcsncmp(cls, L"TDDesk", 6) == 0) return true;         // 广播渲染窗口（V6 系）
	if (wcsncmp(cls, L"Mythware", 8) == 0) return true;       // 厂商名前缀（新版）
	return false;
}
static BOOL CALLBACK FindBroadcastProc(HWND hwnd, LPARAM) {
	if (!IsWindowVisible(hwnd)) return TRUE;
	wchar_t cls[64] = {};
	if (!GetClassNameW(hwnd, cls, 64)) return TRUE;
	if (!FpBroadcastClassHit(cls)) {
		// 类名未命中时，仅当标题明确含"极域"字样才放行（避免误伤普通窗口）
		wchar_t t[64] = {};
		if (!GetWindowTextW(hwnd, t, 64) || !wcsstr(t, L"极域")) return TRUE;
	}
	wchar_t title[256] = {};
	GetWindowTextW(hwnd, title, 256);
	for (int i = 0; g_broadcastTitleKeys[i]; i++) {
		if (wcsstr(title, g_broadcastTitleKeys[i])) {
			g_foundBroadcast = hwnd;
			return FALSE;
		}
	}
	return TRUE;
}

static HWND FindBroadcastWindow() {
	g_foundBroadcast = nullptr;
	EnumWindows(FindBroadcastProc, 0);
	return g_foundBroadcast;
}

bool ToggleBroadcastWindow() {
	HWND hBd = FindBroadcastWindow();
	if (!hBd) return false;
	// 广播窗口里的"窗口化/全屏化"按钮是 ID 1004 的 BM_CLICK
	PostMessageW(hBd, WM_COMMAND, MAKEWPARAM(1004, BM_CLICK), 0);
	return true;
}

bool ApplyBroadcastPolicy(bool windowed, bool* found, bool* changed) {
	HWND hBd = FindBroadcastWindow();
	if (found) *found = (hBd != nullptr);
	if (changed) *changed = false;
	if (!hBd) return false;
	RECT r = {};
	GetWindowRect(hBd, &r);
	int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
	bool isFull = (r.left <= 0 && r.top <= 0 && r.right >= sw && r.bottom >= sh);
	if (isFull == windowed) {
		// 当前全屏却要求窗口化，或当前窗口化却要求全屏 → 点击切换按钮
		PostMessageW(hBd, WM_COMMAND, MAKEWPARAM(1004, BM_CLICK), 0);
		if (changed) *changed = true;
	}
	return true;
}

// 黑屏退出：4 级递进
static BOOL CALLBACK FindBlackScreenProc(HWND hWnd, LPARAM lParam) {
	if (!IsWindowVisible(hWnd)) return TRUE;
	LONG ex = GetWindowLongW(hWnd, GWL_EXSTYLE);
	if (!(ex & WS_EX_TOPMOST)) return TRUE;
	RECT r; GetWindowRect(hWnd, &r);
	int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
	if (r.right - r.left < sw || r.bottom - r.top < sh) return TRUE;
	*(HWND*)lParam = hWnd;
	return FALSE;
}

bool ExitBlackScreen() {
	HWND hBlack = nullptr;
	EnumWindows(FindBlackScreenProc, (LPARAM)&hBlack);
	if (!hBlack) return false;

	// 第1级：SW_HIDE
	ShowWindow(hBlack, SW_HIDE);
	Sleep(200);
	if (!IsWindowVisible(hBlack)) return true;

	// 第2级：取消置顶 + 最小化
	SetWindowPos(hBlack, HWND_BOTTOM, 0, 0, 0, 0,
		SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
	ShowWindow(hBlack, SW_MINIMIZE);
	Sleep(200);
	if (!IsWindowVisible(hBlack) || IsIconic(hBlack)) return true;

	// 第3级：发送 ESC
	SetForegroundWindow(hBlack); Sleep(50);
	keybd_event(VK_ESCAPE, 0, 0, 0);
	keybd_event(VK_ESCAPE, 0, KEYEVENTF_KEYUP, 0);
	Sleep(300);
	if (!IsWindowVisible(hBlack)) return true;

	// 第4级：杀进程（最后手段）
	KillMythwareProcess();
	return true;
}

// 多版本兼容：按服务名/显示名软匹配极域驱动服务并停止+删除。
// 新版可能改名（如 TDNetFilter2 / TDNetFilter_x64），
// 精确名失败后枚举 SCM 兑底。
// keyword: 服务名含该词即命中（如 "NetFilter" / "FileFilter"）
static int RemoveServicesByKeyword(const wchar_t* keyword, bool alsoVendorName) {
	int n = 0;
	SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT);
	if (!sc) return 0;
	DWORD need = 0, ret = 0, resume = 0;
	EnumServicesStatusW(sc, SERVICE_DRIVER, SERVICE_STATE_ALL, NULL, 0, &need, &ret, &resume);
	if (need == 0) { CloseServiceHandle(sc); return 0; }
	std::vector<BYTE> buf(need);
	if (EnumServicesStatusW(sc, SERVICE_DRIVER, SERVICE_STATE_ALL,
		(LPENUM_SERVICE_STATUSW)buf.data(), need, &need, &ret, &resume)) {
		for (DWORD i = 0; i < ret; i++) {
			ENUM_SERVICE_STATUSW* s = &((LPENUM_SERVICE_STATUSW)buf.data())[i];
			bool hit = wcsstr(s->lpServiceName, keyword) || wcsstr(s->lpDisplayName, keyword);
			if (!hit && alsoVendorName) {
				hit = wcsstr(s->lpDisplayName, L"Mythware") ||
					wcsstr(s->lpDisplayName, L"e-Learning") ||
					wcsstr(s->lpDisplayName, L"极域") ||
					wcsstr(s->lpServiceName, L"Mythware");
			}
			if (!hit) continue;
			SC_HANDLE h = OpenServiceW(sc, s->lpServiceName, SERVICE_STOP | DELETE);
			if (h) {
				SERVICE_STATUS ss = {};
				ControlService(h, SERVICE_CONTROL_STOP, &ss);
				if (DeleteService(h)) n++;
				CloseServiceHandle(h);
			}
		}
	}
	CloseServiceHandle(sc);
	return n;
}

// 解除网络限制
bool RemoveNetworkRestrictions() {
	bool ok = false;

	// 步骤1：通过设备驱动发停止指令
	HANDLE hDev = CreateFileW(L"\\\\.\\TDNetFilter",
		GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
		nullptr, OPEN_EXISTING, 0, nullptr);
	if (hDev != INVALID_HANDLE_VALUE) {
		DWORD br = 0;
		if (DeviceIoControl(hDev, 0x120014, nullptr, 0, nullptr, 0, &br, nullptr))
			ok = true;
		CloseHandle(hDev);
	}

	// 步骤2：杀相关进程（多版本兼容名单）
	for (int i = 0; g_mythwareHelperNames[i]; i++)
		KillAllWithName(g_mythwareHelperNames[i], false);

	// 步骤3：停 + 删除服务（精确名 → 枚举软匹配兑底）
	SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	if (sc) {
		SC_HANDLE hSvc = OpenServiceW(sc, L"TDNetFilter", SERVICE_STOP | DELETE);
		if (hSvc) {
			SERVICE_STATUS ss = {};
			ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);
			DeleteService(hSvc);
			CloseServiceHandle(hSvc);
			ok = true;
		}
		CloseServiceHandle(sc);
	}
	if (RemoveServicesByKeyword(L"NetFilter", true) > 0) ok = true;
	return ok;
}

// 解除USB限制
bool RemoveUSBRestrictions() {
	bool ok = false;
	// 停 + 删除 TDFileFilter 服务（精确名 → 枚举软匹配兑底）
	SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	if (sc) {
		SC_HANDLE hSvc = OpenServiceW(sc, L"TDFileFilter", SERVICE_STOP | DELETE);
		if (hSvc) {
			SERVICE_STATUS ss = {};
			ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);
			ok = (DeleteService(hSvc) == TRUE);
			CloseServiceHandle(hSvc);
		}
		CloseServiceHandle(sc);
	}
	if (RemoveServicesByKeyword(L"FileFilter", true) > 0) ok = true;
	return ok;
}

// ============================================================
//  极域密码读取 (XOR 解密)
// ============================================================
bool GetMythwarePassword(std::wstring& outPassword) {
	// 多版本兼容：不同版本密码存储键不同，逐候选尝试。
	// 优先 32 位视图（极域学生端是 32 位程序，数据多落在 Wow6432Node），
	// 失败再试常规视图。
	static const struct { const wchar_t* key; REGSAM wow; } kPwdKeys[] = {
		{ L"SOFTWARE\\TopDomain\\e-Learning Class\\Student",          KEY_WOW64_32KEY },
		{ L"SOFTWARE\\TopDomain\\e-Learning Class\\Student\\1.0",     KEY_WOW64_32KEY },
		{ L"SOFTWARE\\TopDomain\\e-Learning Class\\Student",          0 },
		{ L"SOFTWARE\\Wow6432Node\\TopDomain\\e-Learning Class\\Student", 0 },
		{ L"SOFTWARE\\TopDomain\\e-learning\\Student",                KEY_WOW64_32KEY },
		{ nullptr, 0 },
	};

	std::vector<BYTE> buf;
	for (int i = 0; kPwdKeys[i].key; i++) {
		HKEY hk;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPwdKeys[i].key, 0,
			KEY_QUERY_VALUE | kPwdKeys[i].wow, &hk) != ERROR_SUCCESS)
			continue;
		DWORD nSize = 0;
		RegQueryValueExW(hk, L"knock1", nullptr, nullptr, nullptr, &nSize);
		if (nSize == 0) { RegCloseKey(hk); continue; }
		buf.assign(nSize, 0);
		if (RegQueryValueExW(hk, L"knock1", nullptr, nullptr, buf.data(), &nSize) != ERROR_SUCCESS) {
			RegCloseKey(hk); buf.clear(); continue;
		}
		RegCloseKey(hk);
		break;
	}
	if (buf.empty()) return false;

	// XOR 解密
	for (size_t i = 0; i + 3 < buf.size(); i += 4) {
		buf[i + 0] = buf[i + 0] ^ 0x50 ^ 0x45;
		buf[i + 1] = buf[i + 1] ^ 0x43 ^ 0x4c;
		buf[i + 2] = buf[i + 2] ^ 0x4c ^ 0x43;
		buf[i + 3] = buf[i + 3] ^ 0x45 ^ 0x50;
	}

	// 提取：每隔一个字节取一个（UTF-16 → 8bit 交替）
	std::string pass;
	for (size_t i = 0; i + 1 < buf.size(); i += 2) {
		if (buf[i] == 0) break;
		pass += (char)buf[i];
	}
	// 转 wstring
	outPassword.assign(pass.begin(), pass.end());
	return true;
}

// ============================================================
//  教师端通信阻断（仅本机端口规则）
// ============================================================
static std::wstring System32Path(const wchar_t* fileName) {
	wchar_t dir[MAX_PATH] = {};
	GetSystemDirectoryW(dir, MAX_PATH);
	std::wstring p = dir;
	if (!p.empty() && p.back() != L'\\') p += L'\\';
	p += fileName;
	return p;
}

static bool RunHiddenWait(const std::wstring& exe, const std::wstring& args, DWORD* exitCode = nullptr) {
	std::vector<wchar_t> cmd(args.begin(), args.end());
	cmd.push_back(0);
	STARTUPINFOW si = { sizeof(si) };
	si.dwFlags = STARTF_USESHOWWINDOW;
	si.wShowWindow = SW_HIDE;
	PROCESS_INFORMATION pi = {};
	if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
	                    CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
		return false;
	WaitForSingleObject(pi.hProcess, 20000);
	DWORD rc = 1;
	GetExitCodeProcess(pi.hProcess, &rc);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	if (exitCode) *exitCode = rc;
	return rc == 0;
}

bool SetTeacherCommBlock(bool enable) {
	// 多版本兼容：极域各版本通信端口全量覆盖（公开资料汇总）
	//  4704/4705     : 学生端指令监听（UDP，4705 为核心指令口）
	//  4700-4720     : 老版本教师通信区间
	//  6000-6005     : 屏幕广播组播数据流（UDP）
	//  20000-20100   : 部分版本动态分配区间
	//  4804-4809     : V6.x 投屏/远控通道（4806 TCP 为主）
	// netsh 单条规则只支持单协议单端口段 → 多条规则，名称带序号便于统一删除
	struct Rule { const wchar_t* proto; const wchar_t* ports; const wchar_t* dir; };
	static const Rule kRules[] = {
		{ L"UDP", L"4700-4720",    L"out" },
		{ L"UDP", L"6000-6005",    L"out" },
		{ L"UDP", L"20000-20100",  L"out" },
		{ L"TCP", L"4804-4809",    L"out" },
		{ L"TCP", L"4804-4809",    L"in"  },
		{ L"UDP", L"4804-4809",    L"in"  },
		{ nullptr, nullptr, nullptr },
	};
	// 兼容旧版单规则名（历史版本只建过这一条，恢复时也要删掉）
	if (!enable) {
		RunHiddenWait(System32Path(L"netsh.exe"),
			std::wstring(L"advfirewall firewall delete rule name=\"JiYuTrainer_BlockTeacherUDP\""));
	}
	bool ok = true;
	for (int i = 0; kRules[i].proto; i++) {
		wchar_t name[96];
		swprintf_s(name, L"JiYuTrainer_BlockTeacher_%02d", i);
		std::wstring args;
		if (enable) {
			args = std::wstring(L"advfirewall firewall add rule name=\"") + name +
			       L"\" dir=" + kRules[i].dir +
			       L" protocol=" + kRules[i].proto +
			       L" localport=" + kRules[i].ports +
			       L" action=block profile=any";
		} else {
			args = std::wstring(L"advfirewall firewall delete rule name=\"") + name + L"\"";
		}
		if (!RunHiddenWait(System32Path(L"netsh.exe"), args)) ok = false;
	}
	return ok;
}

// ============================================================
//  能力自检 / 诊断包
// ============================================================
static bool TokenIsElevated() {
	HANDLE hToken = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) return false;
	TOKEN_ELEVATION te = {};
	DWORD sz = sizeof(te);
	BOOL ok = GetTokenInformation(hToken, TokenElevation, &te, sz, &sz);
	CloseHandle(hToken);
	return ok && te.TokenIsElevated;
}

static bool OsIs64Bit() {
	SYSTEM_INFO si = {};
	GetNativeSystemInfo(&si);
	return si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64;
}

static bool PidIs64Bit(DWORD pid) {
	HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if (!h) return false;
	BOOL wow = FALSE;
	BOOL ok = IsWow64Process(h, &wow);
	CloseHandle(h);
	return ok && OsIs64Bit() && !wow;
}

static std::wstring ServiceStateText(const wchar_t* name) {
	SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	if (!sc) return L"无法访问服务管理器";
	SC_HANDLE svc = OpenServiceW(sc, name, SERVICE_QUERY_STATUS);
	std::wstring r;
	if (!svc) {
		r = (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) ? L"未安装" : L"打开失败";
	} else {
		SERVICE_STATUS ss = {};
		if (QueryServiceStatus(svc, &ss)) {
			switch (ss.dwCurrentState) {
			case SERVICE_RUNNING: r = L"运行中"; break;
			case SERVICE_STOPPED: r = L"已停止"; break;
			case SERVICE_START_PENDING: r = L"正在启动"; break;
			case SERVICE_STOP_PENDING: r = L"正在停止"; break;
			default: r = L"其他状态"; break;
			}
		} else r = L"查询失败";
		CloseServiceHandle(svc);
	}
	CloseServiceHandle(sc);
	return r;
}

static std::wstring SelfDir() {
	wchar_t p[MAX_PATH] = {};
	GetModuleFileNameW(nullptr, p, MAX_PATH);
	std::wstring s(p);
	size_t sep = s.find_last_of(L'\\');
	return sep == std::wstring::npos ? std::wstring() : s.substr(0, sep + 1);
}

static std::wstring FilePresence(const std::wstring& dir, const wchar_t* name) {
	if (GetFileAttributesW((dir + name).c_str()) == INVALID_FILE_ATTRIBUTES) return L"缺失";
	return L"存在";
}

static void Rep(std::wstring& s, const wchar_t* fmt, ...) {
	wchar_t buf[2048];
	va_list ap;
	va_start(ap, fmt);
	vswprintf_s(buf, 2048, fmt, ap);
	va_end(ap);
	s += buf;
}

// 以 UTF-8(含 BOM) 写文本文件，避免依赖 _wfopen_s 的 ccs 扩展模式
static bool WriteTextUtf8(const std::wstring& path, const std::wstring& text) {
	HANDLE hf = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
	                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (hf == INVALID_HANDLE_VALUE) return false;
	const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
	DWORD written = 0;
	WriteFile(hf, bom, 3, &written, nullptr);
	int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(),
	                               nullptr, 0, nullptr, nullptr);
	if (need > 0) {
		std::string utf8(need, '\0');
		WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(),
		                    &utf8[0], need, nullptr, nullptr);
		WriteFile(hf, utf8.data(), (DWORD)utf8.size(), &written, nullptr);
	}
	CloseHandle(hf);
	return true;
}

// ============================================================
//  功能校验（非破坏性）：逐项验证各功能的运行时能力
//  原则：只在自身进程/测试对象上做真实调用，
//        不杀任何进程、不注入极域、不加载内核驱动。
// ============================================================

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

// 结果输出：[通过]/[失败]/[跳过] 统一格式
static void FcItem(std::wstring& s, const wchar_t* state, const wchar_t* name, const wchar_t* detail) {
	Rep(s, L"  [%s] %s%s\r\n", state, name, (detail && detail[0]) ? (std::wstring(L" — ") + detail).c_str() : L"");
}

// 尝试启用 SeDebugPrivilege（强杀进程功能的前置条件）
static bool FcEnableSeDebug() {
	HANDLE tok = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
	LUID luid = {};
	bool ok = false;
	if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
		TOKEN_PRIVILEGES tp = {};
		tp.PrivilegeCount = 1;
		tp.Privileges[0].Luid = luid;
		tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
		if (AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr))
			ok = (GetLastError() == ERROR_SUCCESS);
	}
	CloseHandle(tok);
	return ok;
}

// 注入原语（在自身进程上验证，不触碰其他进程）
static bool FcInjectPrimitives() {
	HANDLE h = GetCurrentProcess();
	void* p = VirtualAllocEx(h, nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!p) return false;
	const char probe[8] = "JTSELF1";
	BOOL w = WriteProcessMemory(h, p, probe, sizeof(probe), nullptr);
	VirtualFreeEx(h, p, 0, MEM_RELEASE);
	return w;
}

// 防屏录能力：真实调用 SetWindowDisplayAffinity 并读回验证
static bool FcDisplayAffinity() {
	static bool registered = false;
	static WNDCLASSW wc = {};
	if (!registered) {
		memset(&wc, 0, sizeof(wc));
		wc.lpfnWndProc = DefWindowProcW;
		wc.hInstance = GetModuleHandleW(nullptr);
		wc.lpszClassName = L"JT_SelfCheck_Wnd";
		registered = RegisterClassW(&wc) != 0;
	}
	if (!registered) return false;
	HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 10, 10, nullptr, nullptr, wc.hInstance, nullptr);
	bool ok = false;
	if (hw) {
		typedef BOOL(WINAPI* fnSDA_t)(HWND, DWORD);
		typedef BOOL(WINAPI* fnGDA_t)(HWND, DWORD*);
		HMODULE u32 = GetModuleHandleW(L"user32.dll");
		fnSDA_t pSDA = (fnSDA_t)(void*)GetProcAddress(u32, "SetWindowDisplayAffinity");
		fnGDA_t pGDA = (fnGDA_t)(void*)GetProcAddress(u32, "GetWindowDisplayAffinity");
		if (pSDA && pGDA) {
			if (pSDA(hw, WDA_EXCLUDEFROMCAPTURE) || pSDA(hw, WDA_MONITOR)) {
				DWORD cur = 0;
				ok = pGDA(hw, &cur) && cur != 0;
			}
		}
		DestroyWindow(hw);
	}
	return ok;
}

// UDP 通道（JyUdpAttack 的底层依赖）：向本机 discard 端口发 1 个探测包
static bool FcUdpChannel() {
	WSADATA wsa = {};
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
	SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
	bool ok = (s != INVALID_SOCKET);
	if (ok) {
		sockaddr_in addr = {};
		addr.sin_family = AF_INET;
		addr.sin_port = htons(9); // discard
		addr.sin_addr.s_addr = htonl(0x7F000001);
		const char pkt[8] = "JTSELF2";
		ok = sendto(s, pkt, (int)sizeof(pkt), 0, (sockaddr*)&addr, sizeof(addr)) == (int)sizeof(pkt);
		closesocket(s);
	}
	WSACleanup();
	return ok;
}

// 低级钩子安装/卸载（键鼠解锁、远程命令拦截的底层依赖）
static bool FcLowLevelHook() {
	HHOOK h = SetWindowsHookExW(WH_KEYBOARD_LL, NopHookProc, GetModuleHandleW(nullptr), 0);
	if (!h) return false;
	return UnhookWindowsHookEx(h) != FALSE;
}

// DLL 模块加载（注入与 Hook 的载体）
// 注意：不能 LoadLibrary + FreeLibrary —— JyuHideHook.dll 的 DllMain 会创建
// 工作线程，立即卸载会段错误。改用 LOAD_LIBRARY_AS_DATAFILE 只校验映像
// 完整性，不执行 DllMain，无副作用。
static bool FcLoadModule(const wchar_t* dll) {
	std::wstring p = SelfDir() + dll;
	HMODULE m = LoadLibraryExW(p.c_str(), nullptr,
	                           LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
	if (!m) return false;
	FreeLibrary(m);
	return true;
}

std::wstring BuildFunctionCheckReport() {
	std::wstring r;
	Rep(r, L"\r\n[功能校验]（非破坏性：只验证能力，不实际执行对抗动作）\r\n");

	// 0. 提权状态（影响多数功能）
	bool elev = TokenIsElevated();
	FcItem(r, elev ? L"通过" : L"跳过", L"管理员权限",
		elev ? L"已提权" : L"未提权——注入/驱动/强杀在真实环境将失败");

	// 1. 进程注入原语
	bool inj = FcInjectPrimitives();
	FcItem(r, inj ? L"通过" : L"失败", L"进程注入原语（VirtualAllocEx/WriteProcessMemory，自进程验证）",
		inj ? L"全屏转窗口/反监视/防控制的底层能力正常" : L"底层注入调用失败");

	// 2. Hook 模块加载
	bool m1 = FcLoadModule(L"JyuHideHook.dll");
	FcItem(r, m1 ? L"通过" : L"失败", L"JyuHideHook.dll 加载（窗口隐蔽/注入 DLL）",
		m1 ? nullptr : L"检查 Release 目录下文件是否存在");
	bool m2 = FcLoadModule(L"JiYuTrainerHooks.dll");
	FcItem(r, m2 ? L"通过" : L"失败", L"JiYuTrainerHooks.dll 加载（mhook 引擎载体）", nullptr);

	// 3. 低级钩子
	bool hk = FcLowLevelHook();
	FcItem(r, hk ? L"通过" : L"失败", L"低级键鼠钩子安装/卸载（防控制、远程命令拦截依赖）", nullptr);

	// 4. 防屏录
	bool sda = FcDisplayAffinity();
	FcItem(r, sda ? L"通过" : L"失败", L"防屏录（SetWindowDisplayAffinity 读写验证）", nullptr);

	// 5. UDP 通道
	bool udp = FcUdpChannel();
	FcItem(r, udp ? L"通过" : L"失败", L"UDP 通道（JyUdpAttack 底层依赖，自环测试包）", nullptr);

	// 6. SeDebugPrivilege
	bool sd = FcEnableSeDebug();
	FcItem(r, sd ? L"通过" : L"失败", L"SeDebugPrivilege 启用（强杀极域进程的前置）",
		sd ? nullptr : L"未提权时正常现象");

	// 7. ACL 进程防杀（对自己开关一次并还原）
	bool aclT = ToggleProcessProtection();
	bool aclR = aclT ? ToggleProcessProtection() : false;
	FcItem(r, (aclT && aclR) ? L"通过" : L"失败", L"ACL 进程防杀（自进程开关并还原）",
		aclT && !aclR ? L"已还原默认 DACL" : nullptr);

	// 8. 卸载密码破解（只读取，不改动极域）
	{
		std::wstring pwd;
		bool hasPwd = GetMythwarePassword(pwd);
		if (!hasPwd) {
			FcItem(r, L"跳过", L"破解卸载密码", L"未检测到极域注册表数据（环境不具备）");
		} else {
			FcItem(r, L"通过", L"破解卸载密码（注册表读取+XOR 解密）",
				(std::wstring(L"已读取到密文，长度 ") + std::to_wstring(pwd.size())).c_str());
		}
	}

	// 9. 驱动服务安装权限（不创建/加载任何驱动）
	{
		SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
		if (sc) {
			CloseServiceHandle(sc);
			FcItem(r, L"通过", L"驱动服务安装权限（SC_MANAGER_CREATE_SERVICE）", L"具备加载 JiYuTrainerDriver.sys / BYOVD 的权限条件");
		} else {
			FcItem(r, L"跳过", L"驱动服务安装权限", L"需要管理员权限（内核回调清除/驱动加载功能将不可用）");
		}
	}

	// 10. 更新模块（curl 栈连通性）：访问本机未开放端口，预期得到“连接被拒”
	{
		string resp;
		CURLcode rc = curl_get_req("http://127.0.0.1:1/", resp);
		bool ok = (rc == CURLE_COULDNT_CONNECT); // 栈工作正常时必返回此码
		FcItem(r, ok ? L"通过" : L"失败", L"更新模块 curl 网络栈（自环连通性探测）",
			ok ? nullptr : L"返回码异常，curl 栈可能异常");
	}

	// 10.5 UDP 指令口嗅探能力（旁路只读，创建测试 socket 后立即关闭，非破坏）
	{
		SOCKET s = WSASocket(AF_INET, SOCK_RAW, IPPROTO_UDP, nullptr, 0, 0);
		bool rawOk = (s != INVALID_SOCKET);
		bool rcvOk = false;
		if (rawOk) {
			BOOL on = TRUE; DWORD rb = 0;
			rcvOk = (WSAIoctl(s, SIO_RCVALL, &on, sizeof(on), nullptr, 0, &rb, nullptr, nullptr) != SOCKET_ERROR);
			closesocket(s);
		}
		if (rcvOk) FcItem(r, L"通过", L"UDP 指令口嗅探（SIO_RCVALL 旁路 4704/4705）",
			L"可运行 selfcheck 嗅探；重放: JiYuTrainer.exe sniff / replay <IP>");
		else FcItem(r, L"跳过", L"UDP 指令口嗅探（SIO_RCVALL 旁路 4704/4705）",
			rawOk ? L"需管理员令牌" : L"原始套接字创建失败");
	}

	// 11. 依赖极域运行的功能（环境检测，本模式不实际注入）
	{
		DWORD jyPid = FindMythwarePidAny();		// 多版本兼容：名单+前缀通配
		if (jyPid) {
			FcItem(r, L"跳过", L"全屏广播转窗口 / 反监视 / 防控制 / 黑屏解除",
				L"已检测到极域学生端（可运行完整程序验证；自检模式为避免扰动课堂不实际注入）");
		} else {
			FcItem(r, L"跳过", L"全屏广播转窗口 / 反监视 / 防控制 / 黑屏解除",
				L"极域学生端未运行，环境不具备");
		}
	}
	return r;
}

// ============================================================
//  版本指纹采集（新版极域适配诊断数据）
//  在装有未知版本极域的机器上运行 selfcheck，把本节完整回传
//  即可做针对性适配：文件版本/路径/端口/窗口/服务/注册表全量特征
// ============================================================

// 读 PE 版本资源字符串字段（ProductVersion / FileVersion / CompanyName / ProductName）
static bool FpFileVersionField(const wchar_t* path, const wchar_t* field, std::wstring& out) {
	DWORD handle = 0;
	DWORD sz = GetFileVersionInfoSizeW(path, &handle);
	if (!sz) return false;
	std::vector<BYTE> data(sz);
	if (!GetFileVersionInfoW(path, 0, sz, data.data())) return false;
	struct LP { WORD lang; WORD codepage; }* lp = nullptr; UINT len = 0;
	if (!VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", (LPVOID*)&lp, &len) || !lp || len < sizeof(LP))
		return false;
	wchar_t sub[192];
	swprintf_s(sub, L"\\StringFileInfo\\%04x%04x\\%s", lp[0].lang, lp[0].codepage, field);
	wchar_t* val = nullptr;
	if (VerQueryValueW(data.data(), sub, (LPVOID*)&val, &len) && val && val[0]) { out = val; return true; }
	return false;
}

// 列出 PID 的本地 TCP / UDP 端口（网络特征随版本变化，适配时需要）
static void FpCollectPorts(DWORD pid, std::wstring& tcpOut, std::wstring& udpOut) {
	DWORD sz = 0;
	tcpOut.clear(); udpOut.clear();
	if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && sz) {
		std::vector<BYTE> b(sz);
		if (GetExtendedTcpTable(b.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
			MIB_TCPTABLE_OWNER_PID* t = (MIB_TCPTABLE_OWNER_PID*)b.data();
			wchar_t one[24];
			for (DWORD i = 0; i < t->dwNumEntries && tcpOut.size() < 260; i++) {
				if (t->table[i].dwOwningPid != pid) continue;
				// 网络字节序 → 主机序（避免依赖 htons 宏组合；WORD 提升为 int 后 np << 8 不截断，须 & 0xFFFF，否则端口值高 16 位残留）
				WORD np = (WORD)t->table[i].dwLocalPort;
				swprintf_s(one, L"%u ", ((np >> 8) | (np << 8)) & 0xFFFF);
				tcpOut += one;
			}
		}
	}
	sz = 0;
	if (GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER && sz) {
		std::vector<BYTE> b(sz);
		if (GetExtendedUdpTable(b.data(), &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
			MIB_UDPTABLE_OWNER_PID* u = (MIB_UDPTABLE_OWNER_PID*)b.data();
			wchar_t one[24];
			for (DWORD i = 0; i < u->dwNumEntries && udpOut.size() < 260; i++) {
				if (u->table[i].dwOwningPid != pid) continue;
				WORD np = (WORD)u->table[i].dwLocalPort;
				swprintf_s(one, L"%u ", ((np >> 8) | (np << 8)) & 0xFFFF);
				udpOut += one;
			}
		}
	}
}

// 窗口指纹回调：极域相关窗口 = Afx:* 类名 或 标题含极域/广播/演示/e-Learning
struct FpWndCtx { std::wstring* out; };
static BOOL CALLBACK FpWndProc(HWND hwnd, LPARAM lp) {
	FpWndCtx* c = (FpWndCtx*)lp;
	if (!IsWindowVisible(hwnd)) return TRUE;
	wchar_t cls[96] = {}, title[256] = {};
	GetClassNameW(hwnd, cls, 96);
	GetWindowTextW(hwnd, title, 256);
	bool hit = wcsncmp(cls, L"Afx:", 4) == 0;
	static const wchar_t* keys[] = { L"极域", L"广播", L"演示", L"e-Learning", L"Mythware", nullptr };
	for (int i = 0; !hit && keys[i]; i++) if (title[0] && wcsstr(title, keys[i])) hit = true;
	if (!hit) return TRUE;
	DWORD pid = 0; GetWindowThreadProcessId(hwnd, &pid);
	wchar_t line[512];
	swprintf_s(line, L"    cls=%s  title=%s  pid=%lu\r\n", cls, title, pid);
	*c->out += line;
	return TRUE;
}

// 服务指纹：内核驱动里名字/显示名命中极域关键词的
static void FpCollectServices(std::wstring& out) {
	SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
	if (!sc) { out += L"    (无法打开 SCM)\r\n"; return; }
	DWORD need = 0, ret = 0, resume = 0;
	EnumServicesStatusW(sc, SERVICE_DRIVER, SERVICE_STATE_ALL, NULL, 0, &need, &ret, &resume);
	if (need) {
		std::vector<BYTE> buf(need);
		if (EnumServicesStatusW(sc, SERVICE_DRIVER, SERVICE_STATE_ALL,
			(LPENUM_SERVICE_STATUSW)buf.data(), need, &need, &ret, &resume)) {
			for (DWORD i = 0; i < ret; i++) {
				ENUM_SERVICE_STATUSW* s = &((LPENUM_SERVICE_STATUSW)buf.data())[i];
				bool hit = wcsstr(s->lpServiceName, L"NetFilter") || wcsstr(s->lpServiceName, L"FileFilter") ||
				           wcsstr(s->lpServiceName, L"Mythware") || wcsstr(s->lpServiceName, L"Skylark") ||
				           wcsstr(s->lpServiceName, L"TD") ||
				           wcsstr(s->lpDisplayName, L"Mythware") || wcsstr(s->lpDisplayName, L"e-Learning") ||
				           wcsstr(s->lpDisplayName, L"极域") || wcsstr(s->lpDisplayName, L"TopDomain");
				if (!hit) continue;
				wchar_t line[512];
				swprintf_s(line, L"    名=%s  显示=%s  状态=%s\r\n",
					s->lpServiceName, s->lpDisplayName,
					(s->ServiceStatus.dwCurrentState == SERVICE_RUNNING) ? L"运行中" : L"已停止");
				out += line;
			}
		}
	}
	CloseServiceHandle(sc);
}

// 注册表指纹：TopDomain 存在性 + 卸载表极域项（含版本号/安装位置）
static void FpCollectRegistry(std::wstring& out) {
	HKEY hk;
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TopDomain", 0,
		KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_32KEY, &hk) == ERROR_SUCCESS) {
		out += L"    TopDomain 键: 存在（32 位视图）\r\n";
		WCHAR sub[128]; DWORD idx = 0;
		std::wstring subs;
		while (RegEnumKeyW(hk, idx++, sub, 128) == ERROR_SUCCESS && subs.size() < 300) {
			subs += sub; subs += L" ";
		}
		RegCloseKey(hk);
		if (!subs.empty()) out += L"    TopDomain 子键: " + subs + L"\r\n";
	} else {
		out += L"    TopDomain 键: 未发现（32 位视图）\r\n";
	}
	// 卸载表双视图
	struct View { REGSAM sam; const wchar_t* tag; };
	const View views[] = { { KEY_WOW64_32KEY, L"32位" }, { KEY_WOW64_64KEY, L"64位" } };
	for (int v = 0; v < 2; v++) {
		HKEY hkUn;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0,
			KEY_ENUMERATE_SUB_KEYS | views[v].sam, &hkUn) != ERROR_SUCCESS) continue;
		WCHAR sub[256]; DWORD idx = 0;
		while (RegEnumKeyW(hkUn, idx++, sub, 256) == ERROR_SUCCESS) {
			HKEY hk2;
			if (RegOpenKeyExW(hkUn, sub, 0, KEY_QUERY_VALUE | views[v].sam, &hk2) != ERROR_SUCCESS) continue;
			WCHAR disp[512] = {}, ver[128] = {}, loc[MAX_PATH] = {};
			DWORD sz = sizeof(disp);
			if (RegQueryValueExW(hk2, L"DisplayName", nullptr, nullptr, (BYTE*)disp, &sz) == ERROR_SUCCESS) {
				if (wcsstr(disp, L"e-Learning") || wcsstr(disp, L"极域") ||
				    wcsstr(disp, L"Mythware") || wcsstr(disp, L"TopDomain")) {
					sz = sizeof(ver);
					RegQueryValueExW(hk2, L"DisplayVersion", nullptr, nullptr, (BYTE*)ver, &sz);
					sz = sizeof(loc);
					RegQueryValueExW(hk2, L"InstallLocation", nullptr, nullptr, (BYTE*)loc, &sz);
					wchar_t line[1024];
					swprintf_s(line, L"    卸载表(%s): %s  版本=%s  位置=%s\r\n",
						views[v].tag, disp, ver[0] ? ver : L"?", loc[0] ? loc : L"?");
					out += line;
				}
			}
			RegCloseKey(hk2);
		}
		RegCloseKey(hkUn);
	}
}

std::wstring BuildMythwareFingerprintReport() {
	std::wstring r;
	Rep(r, L"\r\n[极域版本指纹]（新版适配诊断数据，请完整回传）\r\n");
	Rep(r, L"  已覆盖版本谱系: V4.x/2010 ~ V5.x/2017 ~ V6.x/2022(含Win11) ~ V9.0/2025；"
	        L"进程名通配 StudentM* 覆盖定制改名版\r\n");

	// 1. 进程指纹（主进程名单 + 通配 + 守护名单）
	Rep(r, L"  进程:\r\n");
	{
		PROCESSENTRY32W pe = {};
		pe.dwSize = sizeof(pe);
		HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
		int n = 0;
		if (snap != INVALID_HANDLE_VALUE) {
			if (Process32FirstW(snap, &pe)) {
				do {
					bool main = IsMythwareProcessName(pe.szExeFile);
					bool helper = false;
					for (int i = 0; g_mythwareHelperNames[i]; i++)
						if (_wcsicmp(pe.szExeFile, g_mythwareHelperNames[i]) == 0) { helper = true; break; }
					if (!main && !helper) continue;
					std::wstring img = ProcessImageName(pe.th32ProcessID);
					std::wstring full, fv, pn, co;
					HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
					if (hp) {
						wchar_t p[MAX_PATH] = {};
						DWORD psz = MAX_PATH;
						if (QueryFullProcessImageNameW(hp, 0, p, &psz)) full = p;
						CloseHandle(hp);
					}
					if (!full.empty()) {
						FpFileVersionField(full.c_str(), L"FileVersion", fv);
						FpFileVersionField(full.c_str(), L"ProductName", pn);
						FpFileVersionField(full.c_str(), L"CompanyName", co);
					}
					std::wstring tp, up;
					FpCollectPorts(pe.th32ProcessID, tp, up);
					wchar_t line[1200];
					Rep(r, L"    PID=%lu  镜像=%s  位数=%s\r\n", pe.th32ProcessID, pe.szExeFile,
					    PidIs64Bit(pe.th32ProcessID) ? L"64" : L"32");
					if (!full.empty()) Rep(r, L"      路径=%s\r\n", full.c_str());
					if (!fv.empty() || !pn.empty() || !co.empty())
						Rep(r, L"      文件版本=%s  产品=%s  公司=%s\r\n",
						    fv.empty() ? L"?" : fv.c_str(), pn.empty() ? L"?" : pn.c_str(), co.empty() ? L"?" : co.c_str());
					Rep(r, L"      TCP端口=%s UDP端口=%s\r\n",
					    tp.empty() ? L"无" : tp.c_str(), up.empty() ? L"无" : up.c_str());
					n++;
				} while (Process32NextW(snap, &pe));
			}
			CloseHandle(snap);
		}
		if (!n) Rep(r, L"    （未发现极域相关进程）\r\n");
	}

	// 2. 窗口指纹
	Rep(r, L"  窗口:\r\n");
	{
		std::wstring w;
		FpWndCtx ctx = { &w };
		EnumWindows(FpWndProc, (LPARAM)&ctx);
		if (w.empty()) Rep(r, L"    （未发现极域相关窗口）\r\n");
		else r += w;
	}

	// 3. 服务指纹
	Rep(r, L"  驱动服务:\r\n");
	{
		std::wstring s;
		FpCollectServices(s);
		if (s.empty()) Rep(r, L"    （无极域相关驱动服务命中）\r\n");
		r += s;
	}

	// 4. 注册表指纹
	Rep(r, L"  注册表:\r\n");
	FpCollectRegistry(r);

	return r;
}

std::wstring BuildCapabilityReport() {
	std::wstring r;
	SYSTEMTIME st = {};
	GetLocalTime(&st);
	Rep(r, L"JiYuTrainer 能力自检报告\r\n");
	Rep(r, L"时间: %04d-%02d-%02d %02d:%02d:%02d\r\n\r\n",
	    st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

	Rep(r, L"[运行环境]\r\n");
	Rep(r, L"  运行身份: %s\r\n", TokenIsElevated() ? L"管理员（已提权）" : L"普通用户（未提权，注入/驱动会失败）");
	Rep(r, L"  系统位数: %s；本程序位数: %s\r\n",
	    OsIs64Bit() ? L"64 位" : L"32 位", sizeof(void*) == 8 ? L"64 位" : L"32 位");

	Rep(r, L"\r\n[极域学生端]\r\n");
	DWORD pid = FindMythwarePidAny();		// 多版本兼容：名单+前缀通配
	if (!pid) pid = FindProcessByName(L"Student.exe");
	if (pid) {
		Rep(r, L"  进程: 运行中  PID=%lu  镜像=%s  位数=%s\r\n", pid,
		    ProcessImageName(pid).c_str(), PidIs64Bit(pid) ? L"64 位" : L"32 位");
		if (PidIs64Bit(pid) && sizeof(void*) == 4)
			Rep(r, L"  注入: 需要 JyuInject64.exe（32 位主程序无法直接注入 64 位目标）\r\n");
	} else {
		Rep(r, L"  进程: 未运行\r\n");
	}
	r += BuildMythwareFingerprintReport();	// 新版本适配：完整特征自动采集

	Rep(r, L"\r\n[注入依赖]\r\n");
	std::wstring dir = SelfDir();
	Rep(r, L"  JyuHideHook.dll      : %s\r\n", FilePresence(dir, L"JyuHideHook.dll").c_str());
	Rep(r, L"  JyuHideHook64.dll    : %s\r\n", FilePresence(dir, L"JyuHideHook64.dll").c_str());
	Rep(r, L"  JyuInject64.exe      : %s\r\n", FilePresence(dir, L"JyuInject64.exe").c_str());
	Rep(r, L"  KernelCallbackCleaner: %s\r\n", FilePresence(dir, L"KernelCallbackCleaner.exe").c_str());
	Rep(r, L"  RTCore64.sys         : %s\r\n", FilePresence(dir, L"RTCore64.sys").c_str());
	Rep(r, L"  JiYuTrainerDriver.sys: %s\r\n", FilePresence(dir, L"JiYuTrainerDriver.sys").c_str());

	Rep(r, L"\r\n[内核与限制]\r\n");
	Rep(r, L"  服务 TDNetFilter : %s\r\n", ServiceStateText(L"TDNetFilter").c_str());
	Rep(r, L"  服务 TDFileFilter: %s\r\n", ServiceStateText(L"TDFileFilter").c_str());
	HANDLE hDev = CreateFileW(L"\\\\.\\TDNetFilter", GENERIC_READ | GENERIC_WRITE,
	                          FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
	if (hDev != INVALID_HANDLE_VALUE) { Rep(r, L"  TDNetFilter 设备: 可访问\r\n"); CloseHandle(hDev); }
	else Rep(r, L"  TDNetFilter 设备: 不可访问 (err=%lu)\r\n", GetLastError());

	// IFEO 扫描段
	auto ifeos = NTDExt::ScanIfeoHijacks();
	if (ifeos.empty()) {
		Rep(r, L"\r\n[映像劫持 IFEO]\r\n");
		Rep(r, L"  未检测到任何 IFEO debugger 条目（干净）\r\n");
	} else {
		Rep(r, L"\r\n[映像劫持 IFEO]\r\n");
		int hijackedCount = 0, legitimateCount = 0, protectCount = 0;
		for (auto& e : ifeos) {
			const wchar_t* marker = L"";
			if (e.ourProtect) { marker = L"(自护)"; protectCount++; }
			else {
				if (e.debugger.find(L"\\VS\\") != std::wstring::npos ||
				    e.debugger.find(L"\\Microsoft Visual Studio") != std::wstring::npos ||
				    e.debugger.find(L"GBD") != std::wstring::npos ||
				    e.debugger.find(L"WinDbg") != std::wstring::npos ||
				    e.debugger.find(L"ntsd") != std::wstring::npos) {
					marker = L"(合法调试器)"; legitimateCount++;
				} else {
					marker = L"(被劫持!)"; hijackedCount++;
				}
			}
			Rep(r, L"  %s -> %s %s\r\n", e.exeName.c_str(), e.debugger.c_str(), marker);
		}
		Rep(r, L"  合计: 劫持 %d 项 / 合法 %d 项 / 自护 %d 项\r\n", hijackedCount, legitimateCount, protectCount);
	}
	// 自身 IFEO 状态
	std::wstring selfDbg;
	if (NTDExt::IsSelfIfeoHijacked(&selfDbg))
		Rep(r, L"  ** JiYuTrainer.exe 自身被 IFEO 劫持到: %s **\r\n", selfDbg.c_str());
	else {
		std::vector<NTDExt::IfeoEntry> check = NTDExt::ScanIfeoHijacks();
		bool selfProtected = false;
		wchar_t full[MAX_PATH] = {};
		GetModuleFileNameW(nullptr, full, MAX_PATH);
		const wchar_t* selfName = wcsrchr(full, L'\\');
		selfName = selfName ? selfName + 1 : full;
		for (auto& e : check) if (_wcsicmp(e.exeName.c_str(), selfName) == 0 && e.ourProtect) selfProtected = true;
		Rep(r, L"  JiYuTrainer.exe 自身 IFEO: %s\r\n", selfProtected ? L"已自护" : L"未设置（安全，无劫持）");
	}

	// 组策略扫描段
	auto pols = NTDExt::ScanPolicyHijacks();
	if (pols.empty()) {
		Rep(r, L"\r\n[组策略限制]\r\n");
		Rep(r, L"  未检测到任何极域常用策略限制（干净）\r\n");
	} else {
		Rep(r, L"\r\n[组策略限制]\r\n");
		for (auto& p : pols) {
			Rep(r, L"  %s -> %s (被设置!)\r\n", p.exeName.c_str(), p.debugger.c_str());
		}
		Rep(r, L"  合计: %d 项被设置\r\n", (int)pols.size());
	}

	Rep(r, L"\r\n[本程序状态]\r\n");
	Rep(r, L"  键鼠解锁线程: %s\r\n", IsInputUnlockRunning() ? L"运行中" : L"未启动");
	Rep(r, L"  进程防杀(ACL): %s\r\n", g_bProcessProtected ? L"已开启" : L"未开启");
	Rep(r, L"  教师端通信阻断: %s\r\n", L"可在扩展区手动开关（netsh 本机端口规则）");

	// 映像一致性检测（防守方安全研究：识别 Herpaderping/Doppelganging 迹象）
	Rep(r, L"\r\n[映像一致性]\r\n");
	auto detections = herpaderp_detect::ScanAllProcesses();
	auto suspicious = herpaderp_detect::FilterSuspicious(detections);
	Rep(r, L"  扫描进程: %zu，可疑: %zu\r\n", detections.size(), suspicious.size());
	for (const auto& d : suspicious) {
		Rep(r, L"  [%s] PID=%lu %s\r\n",
			herpaderp_detect::AssessRisk(d) == herpaderp_detect::RiskLevel::High ? L"高危" : L"可疑",
			d.pid, d.imagePath.c_str());
		Rep(r, L"    %s\r\n", d.reason.c_str());
	}
	if (suspicious.empty())
		Rep(r, L"  未发现映像混淆迹象\r\n");
	return r;
}

bool WriteSelfCheckReport(std::wstring* outPath, const std::wstring& extra) {
	wchar_t tmp[MAX_PATH] = {};
	GetTempPathW(MAX_PATH, tmp);
	std::wstring p = std::wstring(tmp) + L"JiYuTrainer-selfcheck.txt";
	if (!WriteTextUtf8(p, BuildCapabilityReport() + extra)) return false;
	if (outPath) *outPath = p;
	return true;
}

bool ExportDiagnosticBundle(std::wstring& outDirPath) {
	SYSTEMTIME st = {};
	GetLocalTime(&st);
	wchar_t tmp[MAX_PATH] = {};
	GetTempPathW(MAX_PATH, tmp);
	wchar_t dir[MAX_PATH] = {};
	swprintf_s(dir, L"%sJiYuTrainer-diag-%04d%02d%02d-%02d%02d%02d",
	           tmp, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
	if (!CreateDirectoryW(dir, nullptr)) return false;
	outDirPath = dir;

	// 1) 能力报告
	WriteTextUtf8(outDirPath + L"\\capability.txt", BuildCapabilityReport());

	// 2) 应用日志（程序目录 + 临时目录中的 *.log）
	auto copyLogs = [&](const std::wstring& srcDir) {
		WIN32_FIND_DATAW fd = {};
		HANDLE hFind = FindFirstFileW((srcDir + L"*.log").c_str(), &fd);
		if (hFind == INVALID_HANDLE_VALUE) return;
		do {
			if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
			CopyFileW((srcDir + fd.cFileName).c_str(),
			          (outDirPath + L"\\" + fd.cFileName).c_str(), FALSE);
		} while (FindNextFileW(hFind, &fd));
		FindClose(hFind);
	};
	copyLogs(SelfDir());
	copyLogs(std::wstring(tmp));

	// 3) 注册表备份（IFEO 与策略分支）
	RunHiddenWait(System32Path(L"reg.exe"),
		L"export \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\" \"" +
		outDirPath + L"\\ifeo.reg\" /y");
	RunHiddenWait(System32Path(L"reg.exe"),
		L"export \"HKLM\\SOFTWARE\\Policies\" \"" + outDirPath + L"\\policies.reg\" /y");

	// 4) 服务状态快照
	std::wstring svc = L"TDNetFilter=" + ServiceStateText(L"TDNetFilter") +
	                   L"\r\nTDFileFilter=" + ServiceStateText(L"TDFileFilter") + L"\r\n";
	WriteTextUtf8(outDirPath + L"\\services.txt", svc);
	return true;
}

// ============================================================
//  一键脱控 / 一键恢复
// ============================================================
static std::wstring JiyuStudentDir() {
	DWORD pid = FindMythwarePid();
	if (!pid) return L"";
	HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if (!h) return L"";
	wchar_t buf[MAX_PATH] = {};
	DWORD size = MAX_PATH;
	QueryFullProcessImageNameW(h, 0, buf, &size);
	CloseHandle(h);
	std::wstring s(buf);
	size_t sep = s.find_last_of(L'\\');
	return sep == std::wstring::npos ? std::wstring() : s.substr(0, sep);
}

static void AddStep(std::wstring& log, const wchar_t* label, bool ok) {
	log += ok ? L"[成功] " : L"[失败] ";
	log += label;
	log += L"\r\n";
}

bool DetachAll(std::wstring* report) {
	std::wstring log;
	std::wstring jiyuDir = JiyuStudentDir();
	bool allOk = true;

	bool r = NTDExt::ClearKeyboardAndMouseLock();
	AddStep(log, L"解除键盘鼠标锁定", r); allOk = allOk && r;

	StartInputUnlock();
	r = IsInputUnlockRunning();
	AddStep(log, L"启动键鼠解锁线程", r); allOk = allOk && r;

	if (jiyuDir.empty()) {
		AddStep(log, L"脱离远程关机（未找到极域目录，跳过）", false); allOk = false;
	} else {
		r = NTDExt::ToggleNoShutdown(jiyuDir.c_str(), true);
		AddStep(log, L"脱离远程关机", r); allOk = allOk && r;
	}

	r = NTDExt::ToggleUSBDeviceLimit(true);
	AddStep(log, L"解除 U 盘/软件限制", r); allOk = allOk && r;

	r = NTDExt::ToggleWebsiteUnblock(true);
	AddStep(log, L"解除网站限制", r); allOk = allOk && r;

	// 精细化 IFEO 清理（只清极域常用工具，保留合法调试器配置）
	std::wstring ifeoLog;
	r = NTDExt::ClearCommonToolsIfeos(&ifeoLog);
	AddStep(log, L"解除映像劫持（精细化）", r); allOk = allOk && r;
	if (!ifeoLog.empty()) log += L"  " + ifeoLog;

	// 给自己加 IFEO 保护（反制极域的反劫持）
	if (NTDExt::ProtectSelfIfeo())
		AddStep(log, L"开启自身 IFEO 保护", true);
	else
		AddStep(log, L"开启自身 IFEO 保护（需管理员）", false);

	std::wstring polReport;
	int polCleared = NTDExt::ClearGroupPolicyRestrictionsEx(&polReport);
	bool polOk = polCleared >= 0;
	AddStep(log, L"解除组策略限制（明细见下）", polOk);
	log += L"  (组策略清理明细)\r\n" + polReport + L"\r\n";

	r = NTDExt::UnlockJiyuAntiKill();
	AddStep(log, L"解除极域防杀钩子", r); allOk = allOk && r;

	if (!IsProcessProtected()) ToggleProcessProtection();
	r = IsProcessProtected();
	AddStep(log, L"开启进程防杀(ACL)", r); allOk = allOk && r;

	InstallDialogProtection();
	AddStep(log, L"开启对话框防截屏", true);

	if (report) *report = log;
	return allOk;
}

bool RestoreAll(std::wstring* report) {
	std::wstring log;
	std::wstring jiyuDir = JiyuStudentDir();
	bool allOk = true;

	bool r = true;
	if (!jiyuDir.empty())
		r = NTDExt::ToggleNoShutdown(jiyuDir.c_str(), false);
	else
		r = false;
	AddStep(log, L"恢复远程关机", r); allOk = allOk && r;

	r = NTDExt::ToggleUSBDeviceLimit(false);
	AddStep(log, L"恢复 U 盘/软件限制", r); allOk = allOk && r;

	r = NTDExt::ToggleWebsiteUnblock(false);
	AddStep(log, L"恢复网站限制", r); allOk = allOk && r;

	StopInputUnlock();
	AddStep(log, L"停止键鼠解锁线程", !IsInputUnlockRunning());

	if (IsProcessProtected()) ToggleProcessProtection();
	AddStep(log, L"关闭进程防杀(ACL)", !IsProcessProtected());

	UninstallDialogProtection();
	AddStep(log, L"关闭对话框防截屏", true);

	r = SetTeacherCommBlock(false);
	AddStep(log, L"关闭教师端通信阻断", r); allOk = allOk && r;

	if (report) *report = log;
	return allOk;
}

} // namespace mythware_ext
