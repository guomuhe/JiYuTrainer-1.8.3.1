// JyuInject64.cpp - 64 位外部注入器（自包含 Win32 声明，不依赖 windows.h）
//
// 背景：JiYuTrainer 主程序是 32 位进程，无法用 CreateRemoteThread 向 64 位目标
// 进程注入 DLL（LoadLibraryW 地址取自 32 位 kernel32，跨位数调用会崩溃）。
// 因此由本 64 位辅助进程代劳，是 Alt+H 隐藏焦点窗口链路在 64 位目标上的必需环节。
//
// 用法: JyuInject64.exe <pid> <dllPath> <mode> <arg1> <arg2>
//   mode=1 call: arg1=hwnd(十进制 ULONG_PTR), arg2=affinity
//                → 注入 DLL 并远程调用 RemoteSetAffinity（Alt+H 隐藏链）
//   mode=0 load: arg1=topmost(0|1), arg2=anticapture(0|1)
//                → 注入 DLL 并远程调用 SetFlags（InjectAndConfigure 链路）
// 返回: 0=成功；非 0=失败（RunExternalInjector 用退出码判定）
//
// 适配环境：本机 MSVC x64 (cl.exe 14.44.35207)。本机 Windows SDK 仅含 WDK 内核头，
// 缺少 um/windows.h 与 um/x64 导入库，故本文件自带最小 Win32 类型/API 声明，
// 并配合同目录生成的 kernel32.lib（由 dumpbin /exports + lib /def 从系统
// C:\Windows\System32\kernel32.dll 生成）链接。
//
// 构建：
//   cl   /nologo /c /O2 /MT /utf-8 JyuInject64.cpp /Fo:JyuInject64.obj
//   link /NOLOGO /SUBSYSTEM:CONSOLE /MACHINE:X64 /ENTRY:wmainCRTStartup \
//        /OUT:JyuInject64.exe JyuInject64.obj kernel32.lib

#include <stdio.h>
#include <wchar.h>
#include <stdarg.h>

// ===== 最小 Win32 类型 =====
#define WINAPI __stdcall
typedef unsigned long       DWORD;
typedef int                 BOOL;
typedef void*               HANDLE;
typedef void*               HWND;
typedef void*               HMODULE;
typedef unsigned char       BYTE;
typedef wchar_t             WCHAR;   // 与 MSVC CRT 的原生 wchar_t 一致
typedef unsigned __int64    ULONG_PTR;
typedef unsigned __int64    DWORD_PTR;
typedef unsigned __int64    SIZE_T;
typedef __int64             LONG_PTR;
typedef const WCHAR*        LPCWSTR;
typedef WCHAR*              LPWSTR;
typedef void*               FARPROC;
typedef DWORD (WINAPI* LPTHREAD_START_ROUTINE)(void*);

#define TRUE                1
#define FALSE               0
#define MAX_PATH            260
#define MAX_MODULE_NAME32   255
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#define INFINITE            0xFFFFFFFFu

#define PROCESS_CREATE_THREAD      0x0002
#define PROCESS_VM_OPERATION       0x0008
#define PROCESS_VM_READ            0x0010
#define PROCESS_VM_WRITE           0x0020
#define PROCESS_QUERY_INFORMATION  0x0400
#define MEM_COMMIT                 0x1000
#define MEM_RESERVE                0x2000
#define MEM_RELEASE                0x8000
#define PAGE_READWRITE             0x04
#define TH32CS_SNAPMODULE          0x00000008
#define TH32CS_SNAPMODULE32        0x00000010
#define GENERIC_READ               0x80000000
#define FILE_SHARE_READ            0x00000001
#define FILE_SHARE_WRITE           0x00000002
#define FILE_APPEND_DATA           0x00000004
#define OPEN_ALWAYS                0x00000004
#define FILE_ATTRIBUTE_NORMAL      0x00000080

typedef struct tagMODULEENTRY32W {
    DWORD   dwSize;
    DWORD   th32ModuleID;
    DWORD   th32ProcessID;
    DWORD   GlblcntUsage;
    DWORD   ProccntUsage;
    BYTE*   modBaseAddr;
    HMODULE hModule;
    WCHAR   szModule[MAX_MODULE_NAME32 + 1];
    WCHAR   szExePath[MAX_PATH];
} MODULEENTRY32W;

extern "C" {
__declspec(dllimport) HMODULE  WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) BOOL     WINAPI FreeLibrary(HMODULE);
__declspec(dllimport) FARPROC  WINAPI GetProcAddress(HMODULE, const char*);
__declspec(dllimport) HMODULE  WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HANDLE   WINAPI OpenProcess(DWORD, BOOL, DWORD);
__declspec(dllimport) BOOL     WINAPI CloseHandle(HANDLE);
__declspec(dllimport) void*    WINAPI VirtualAllocEx(HANDLE, void*, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL     WINAPI VirtualFreeEx(HANDLE, void*, SIZE_T, DWORD);
__declspec(dllimport) BOOL     WINAPI WriteProcessMemory(HANDLE, void*, const void*, SIZE_T, SIZE_T*);
__declspec(dllimport) HANDLE   WINAPI CreateRemoteThread(HANDLE, void*, SIZE_T, LPTHREAD_START_ROUTINE, void*, DWORD, DWORD*);
__declspec(dllimport) DWORD    WINAPI WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL     WINAPI GetExitCodeThread(HANDLE, DWORD*);
__declspec(dllimport) HANDLE   WINAPI CreateToolhelp32Snapshot(DWORD, DWORD);
__declspec(dllimport) BOOL     WINAPI Module32FirstW(HANDLE, MODULEENTRY32W*);
__declspec(dllimport) BOOL     WINAPI Module32NextW(HANDLE, MODULEENTRY32W*);
__declspec(dllimport) DWORD    WINAPI GetLastError(void);
__declspec(dllimport) HANDLE   WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL     WINAPI WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) DWORD    WINAPI GetTempPathW(DWORD, LPWSTR);
}

// 即时落盘诊断：注入器由主程序以 CREATE_NO_WINDOW 启动，stdout 不可见
static void TraceLog(const WCHAR* fmt, ...) {
    WCHAR buf[1024] = {}, path[MAX_PATH] = {};
    va_list ap;
    va_start(ap, fmt);
    vswprintf(buf, 1023, fmt, ap);
    va_end(ap);
    if (!GetTempPathW(MAX_PATH, path)) return;
    wcscat(path, L"jy_inject64.log");
    HANDLE h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, buf, (DWORD)(wcslen(buf) * sizeof(WCHAR)), &written, nullptr);
    WriteFile(h, L"\r\n", 4, &written, nullptr);
    CloseHandle(h);
}

// ===== 与 JyuHideHook.cpp 一致的远程参数结构 =====
struct RemoteAffinityParams { HWND hwnd; DWORD affinity; };
struct Flags { BOOL topmost; BOOL anticapture; };

static ULONG_PTR ParseNum(const WCHAR* s) {
    ULONG_PTR v = 0;
    while (*s >= L'0' && *s <= L'9') { v = v * 10 + (ULONG_PTR)(*s - L'0'); ++s; }
    return v;
}

static bool WeqNoCase(const WCHAR* a, const WCHAR* b) {
    while (*a && *b) {
        WCHAR ca = *a, cb = *b;
        if (ca >= L'a' && ca <= L'z') ca = (WCHAR)(ca - 32);
        if (cb >= L'a' && cb <= L'z') cb = (WCHAR)(cb - 32);
        if (ca != cb) return false;
        ++a; ++b;
    }
    return *a == *b;
}

// Toolhelp 在部分权限组合下拿不到 64 位模块基址，用 psapi 动态加载作兜底
typedef BOOL (WINAPI* EnumProcessModules_t)(HANDLE, HMODULE*, DWORD, DWORD*);
typedef DWORD (WINAPI* GetModuleBaseNameW_t)(HANDLE, HMODULE, LPWSTR, DWORD);

static DWORD_PTR RemoteModuleBasePsapi(HANDLE hp, const WCHAR* shortName) {
    HMODULE ps = LoadLibraryW(L"psapi.dll");
    if (!ps) { TraceLog(L"[inject64] psapi LoadLibrary failed err=%lu", GetLastError()); return 0; }
    auto pEnum = (EnumProcessModules_t)GetProcAddress(ps, "EnumProcessModules");
    auto pName = (GetModuleBaseNameW_t)GetProcAddress(ps, "GetModuleBaseNameW");
    if (!pEnum || !pName) { TraceLog(L"[inject64] psapi exports missing"); return 0; }
    HMODULE mods[1024] = {};
    DWORD need = 0;
    if (!pEnum(hp, mods, sizeof(mods), &need)) {
        TraceLog(L"[inject64] EnumProcessModules failed err=%lu", GetLastError());
        return 0;
    }
    DWORD count = need / sizeof(HMODULE);
    if (count > 1024) count = 1024;
    TraceLog(L"[inject64] psapi modules=%lu", count);
    for (DWORD i = 0; i < count; ++i) {
        WCHAR name[MAX_PATH] = {};
        if (pName(hp, mods[i], name, MAX_PATH) && WeqNoCase(name, shortName))
            return (DWORD_PTR)mods[i];
    }
    return 0;
}

// 在目标进程模块列表中找到已注入 DLL 的基址
static DWORD_PTR RemoteModuleBase(DWORD pid, HANDLE hp, const WCHAR* dllPath) {
    const WCHAR* shortName = wcsrchr(dllPath, L'\\');
    shortName = shortName ? shortName + 1 : dllPath;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me = {};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (WeqNoCase(me.szModule, shortName)) {
                    DWORD_PTR base = (DWORD_PTR)me.modBaseAddr;
                    CloseHandle(snap);
                    return base;
                }
            } while (Module32NextW(snap, &me));
        }
        else TraceLog(L"[inject64] Module32First failed err=%lu dwSize=%llu",
                      GetLastError(), (unsigned long long)sizeof(me));
        CloseHandle(snap);
    }
    else TraceLog(L"[inject64] snapshot failed err=%lu", GetLastError());
    return RemoteModuleBasePsapi(hp, shortName);
}

// 把参数写入目标进程并远程调用导出函数，返回线程退出码
static DWORD CallRemote(HANDLE hp, DWORD_PTR fn, const void* param, SIZE_T size) {
    TraceLog(L"[inject64] CallRemote enter fn=0x%llx size=%llu",
             (unsigned long long)fn, (unsigned long long)size);
    void* rp = VirtualAllocEx(hp, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rp) return 100;
    SIZE_T written = 0;
    if (!WriteProcessMemory(hp, rp, param, size, &written) || written != size) {
        VirtualFreeEx(hp, rp, 0, MEM_RELEASE);
        return 101;
    }
    HANDLE t = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)fn, rp, 0, nullptr);
    if (!t) {
        VirtualFreeEx(hp, rp, 0, MEM_RELEASE);
        return 102;
    }
    WaitForSingleObject(t, 10000);
    DWORD rc = 999;
    GetExitCodeThread(t, &rc);
    CloseHandle(t);
    VirtualFreeEx(hp, rp, 0, MEM_RELEASE);
    return rc;
}

int wmain(int argc, WCHAR** argv) {
    if (argc < 6) {
        wprintf(L"用法: JyuInject64.exe <pid> <dllPath> <mode> <arg1> <arg2>\n");
        return 2;
    }
    DWORD pid = (DWORD)ParseNum(argv[1]);
    const WCHAR* dll = argv[2];
    int mode = (int)ParseNum(argv[3]);
    ULONG_PTR arg1 = ParseNum(argv[4]);
    DWORD arg2 = (DWORD)ParseNum(argv[5]);

    TraceLog(L"[inject64] START pid=%lu mode=%d arg1=%llu arg2=%lu dll=%s",
             pid, mode, (unsigned long long)arg1, arg2, dll);

    // 本地加载一份以取得导出 RVA。
    // 关键：不调用 FreeLibrary。JyuHideHook64.dll 的 DllMain 会创建 WorkerThread，
    // 立即卸载会让该线程的返回地址落在已释放模块上，触发 0xC0000005。
    // 注入器是短命进程，DLL 由进程退出时统一卸载。
    HMODULE local = LoadLibraryW(dll);
    if (!local) {
        TraceLog(L"[inject64] local LoadLibrary failed err=%lu", GetLastError());
        wprintf(L"本地加载 DLL 失败 err=%lu\n", GetLastError());
        return 3;
    }
    const char* fnName = (mode == 1) ? "RemoteSetAffinity" : "SetFlags";
    FARPROC fn = GetProcAddress(local, fnName);
    if (!fn) { wprintf(L"缺少导出 %S\n", fnName); return 4; }
    DWORD_PTR rva = (DWORD_PTR)((BYTE*)fn - (BYTE*)local);
    TraceLog(L"[inject64] local base=%llu %S rva=0x%llx",
             (unsigned long long)(DWORD_PTR)local, fnName, (unsigned long long)rva);

    HANDLE hp = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                            PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                            FALSE, pid);
    if (!hp) {
        TraceLog(L"[inject64] OpenProcess failed err=%lu", GetLastError());
        wprintf(L"OpenProcess 失败 err=%lu\n", GetLastError());
        return 5;
    }

    // Step 1: 远程 LoadLibraryW
    SIZE_T bytes = (SIZE_T)((wcslen(dll) + 1) * sizeof(WCHAR));
    void* rp = VirtualAllocEx(hp, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rp || !WriteProcessMemory(hp, rp, dll, bytes, nullptr)) {
        wprintf(L"写入 DLL 路径失败 err=%lu\n", GetLastError());
        CloseHandle(hp);
        return 6;
    }
    FARPROC ll = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    HANDLE t = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)ll, rp, 0, nullptr);
    if (!t) {
        wprintf(L"CreateRemoteThread(LoadLibraryW) 失败 err=%lu\n", GetLastError());
        VirtualFreeEx(hp, rp, 0, MEM_RELEASE);
        CloseHandle(hp);
        return 7;
    }
    WaitForSingleObject(t, 10000);
    DWORD modBase = 0;
    GetExitCodeThread(t, &modBase);   // 64 位 HMODULE 会被截断，仅用于判空
    CloseHandle(t);
    VirtualFreeEx(hp, rp, 0, MEM_RELEASE);
    if (!modBase) { wprintf(L"LoadLibraryW 返回 NULL\n"); CloseHandle(hp); return 8; }

    // Step 2: 目标进程中的导出函数 = 模块基址 + 本地 RVA
    TraceLog(L"[inject64] remote LoadLibrary exitCode(low32)=%lu", modBase);
    DWORD_PTR base = RemoteModuleBase(pid, hp, dll);
    TraceLog(L"[inject64] remote module base=0x%llx", (unsigned long long)base);
    if (!base) { wprintf(L"目标进程中找不到 DLL 模块\n"); CloseHandle(hp); return 9; }
    DWORD_PTR remoteFn = base + rva;
    TraceLog(L"[inject64] remoteFn=0x%llx", (unsigned long long)remoteFn);

    DWORD rc;
    if (mode == 1) {
        RemoteAffinityParams p;
        p.hwnd = (HWND)arg1;
        p.affinity = arg2;
        rc = CallRemote(hp, remoteFn, &p, sizeof(p));   // RemoteSetAffinity: 0=成功
    } else {
        Flags f;
        f.topmost = (BOOL)arg1;
        f.anticapture = (BOOL)arg2;
        rc = CallRemote(hp, remoteFn, &f, sizeof(f));   // SetFlags: 1=成功
    }
    CloseHandle(hp);
    TraceLog(L"[inject64] DONE mode=%d remote_rc=%lu", mode, rc);
    wprintf(L"mode=%d remote_rc=%lu\n", mode, rc);
    return ((mode == 1) ? (rc == 0) : (rc == 1)) ? 0 : 10;
}
