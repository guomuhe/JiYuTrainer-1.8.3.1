// herpaderp.h - Process Herpaderping (合法 PE 做跳板, 内存替换, 让磁盘无对应文件)
// 用法见 herpaderp.cpp 顶部注释
#pragma once
#include <windows.h>
#include <string>

namespace herpaderp {

struct Result {
    bool success = false;
    DWORD pid = 0;
    std::wstring error;
};

// ── 核心：用合法 PE 句柄创建挂起进程 → 删磁盘 PE → 替换内存 → 改 Rax/Eax → 恢复 ──

// 变体 A: 写入原始 Shellcode (PIC), Rax/Eax 直接指向 payload
//   legitimateExe = 签名合法 PE 路径，如 C:\Windows\System32\calc.exe
//   payload       = 原始 Shellcode 字节
//   payloadSize   = payload 长度
//   resumeNow     = true 立即恢复执行 / false 返回后由调用方恢复
Result HerpaderpRaw(const wchar_t* legitimateExe,
                    const void* payload, size_t payloadSize,
                    bool resumeNow = true);

// 变体 B: Herpaderp + DLL 注入（更适合 JiYuTrainer）
//   先用合法 PE 创建挂起进程并删磁盘源文件，然后在那个进程里
//   正常 CreateRemoteThread(LoadLibraryW) 把 hook DLL 注进去
//   好处: 合法 PE 的 PsSetCreateProcessNotifyRoutine 回调已触发（签名校验过）
//         极域的 ObRegisterCallbacks 对"已创建进程"的 DLL 加载可能拦不住
Result HerpaderpAndInjectDll(const wchar_t* legitimateExe,
                             const wchar_t* dllPath);

// 便捷：自动挑一个合法 PE（依次尝试 calc.exe / notepad.exe / mspaint.exe，
// 先在 %SystemRoot%\System32\，32 位进程再加 WOW64 重定向目录）
// 如果 caller 指定 preferExeName = L"calc.exe"，就优先用它
Result HerpaderpAuto(const void* payload, size_t payloadSize, bool resumeNow = true);
Result HerpaderpAutoInjectDll(const wchar_t* dllPath);

// 辅助：找到一个可用的合法 PE 路径（返回空串表示找不到）
std::wstring FindLegitimatePe(const wchar_t* preferName = nullptr);

} // namespace herpaderp
