// MythwareExt.h - 从 MythwareToolkit 移植的高级功能
// ACL 防杀 / CBT hook 对话框防截屏 / 键鼠解锁 / 极域控制 / 网络限制解除
#pragma once
#include <windows.h>
#include <string>

namespace mythware_ext {

// ── ACL 防杀进程 ────────────────────────────────────
// 通过修改进程 DACL 添加 Everyone DENY PROCESS_TERMINATE
// 任务管理器"结束任务"会返回"拒绝访问"
bool ToggleProcessProtection();
bool IsProcessProtected();

// ── 全局对话框防截屏 ────────────────────────────────
// WH_CBT 钩子：所有 HCBT_ACTIVATE 的 #32770 对话框
// 自动调用 SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)
void InstallDialogProtection();
void UninstallDialogProtection();

// ── 键盘/鼠标解锁 ──────────────────────────────────
// 开两个后台线程持续重装 WH_KEYBOARD_LL / WH_MOUSE_LL
// 并反复 ClipCursor(NULL) 解除鼠标锁
void StartInputUnlock();
void StopInputUnlock();
bool IsInputUnlockRunning();

// ── 极域进程控制 ────────────────────────────────────
// 杀 StudentMain + MasterHelper + GATESRV
bool KillMythwareProcess();
// 查找极域广播窗口并窗口化/全屏化
bool ToggleBroadcastWindow();
// 广播窗口自动策略：windowed=true 切窗口化，false 切全屏；*found 是否找到，*changed 是否实际切换
bool ApplyBroadcastPolicy(bool windowed, bool* found = nullptr, bool* changed = nullptr);
// 退出黑屏（4级递进）
bool ExitBlackScreen();
// 解除网络限制（TDNetFilter 驱动 + 杀进程 + 停服务）
bool RemoveNetworkRestrictions();
// 解除USB限制（停 TDFileFilter 服务）
bool RemoveUSBRestrictions();

// ── 密码读取 ────────────────────────────────────────
// 从注册表 XOR 解密极域学生端密码
bool GetMythwarePassword(std::wstring& outPassword);

// ── 辅助 ────────────────────────────────────────────
// 进程查找/查杀（公开给 UI 层直接调用）
DWORD FindProcessByName(const wchar_t* name);
bool KillProcessById(DWORD pid, bool force = true);
bool KillAllWithName(const wchar_t* name, bool force = true);

// ── 多版本兼容：极域进程识别 ────────────────────────
// 判定进程名是否属于极域学生端（覆盖新旧版多种命名，大小写不敏感）。
// 新版极域可能将主进程改名为 StudentMain64.exe / StudentM.exe 或
// 带后缀的变体（如 StudentMain_2024.exe），统一在此判定，避免散落硬编码。
bool IsMythwareProcessName(const wchar_t* name);
// 枚举进程查找极域主进程 PID：优先精确名单命中，其次前缀通配命中。
// 找不到返回 0。替代散落各处的 FindProcessByName(L"StudentMain.exe")。
DWORD FindMythwarePidAny();
// 极域主进程/守护进程的已知名单（供逐个尝试，如 NTSD 按名杀）
// 返回名单第 index 项，越界返回 nullptr
const wchar_t* MythwareProcessNameAt(int index);

// ── 进程白名单（防止误杀系统关键进程） ───────────────
bool IsProtectedProcessName(const wchar_t* name);

// ── 教师端通信阻断（可选，仅本机端口规则） ──────────
// 通过 netsh advfirewall 阻断/放行极域默认端口的出站通信
bool SetTeacherCommBlock(bool enable);

// ── 能力自检 / 诊断包 ───────────────────────────────
// 探测管理员、驱动、服务、位数、注入依赖等，返回可读报告
std::wstring BuildCapabilityReport();
// 极域版本指纹采集：进程(含文件版本/端口)/窗口/服务/注册表全量特征。
// 用于在新版本极域机器上收集适配数据——回传该节即可做针对性兼容。
std::wstring BuildMythwareFingerprintReport();
// 逐项功能校验（非破坏性）：注入原语/Hook/防屏录/UDP/权限等，返回可读报告
std::wstring BuildFunctionCheckReport();
// 把能力报告写到 %TEMP%\JiYuTrainer-selfcheck.txt，返回路径（extra 为附加段落）
bool WriteSelfCheckReport(std::wstring* outPath, const std::wstring& extra = std::wstring());
// 导出诊断包（报告 + 日志 + 注册表备份 + 服务状态）到独立目录，返回目录路径
bool ExportDiagnosticBundle(std::wstring& outDirPath);

// ── 一键脱控 / 一键恢复 ─────────────────────────────
// 按依赖顺序批量执行多项限制解除/恢复，逐项结果写入 report（可为空）
bool DetachAll(std::wstring* report);
bool RestoreAll(std::wstring* report);

} // namespace mythware_ext
