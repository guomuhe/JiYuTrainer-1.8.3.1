#pragma once
#include "Driver.h"

// =============================================================================
// ActiveProcessLinks 链表隐藏 —— 让 CreateToolhelp32Snapshot / NtQuerySystemInformation
// 枚举不到目标进程的 EPROCESS。
//
// 原理:
//   NtQuerySystemInformation(SystemProcessInformation) 遍历内核进程链表时，
//   底层用 PsGetNextProcess() → 读 EPROCESS->ActiveProcessLinks.Flink。
//   我们把目标节点从链表中摘掉（prev->Flink = next, next->Blink = prev），
//   这样 Toolhelp、Process Explorer、tasklist 全都看不到它。
//
//   偏移不硬编码: KxFindActiveProcessLinksOffset() 用 PsGetNextProcess 遍历前
//   两个进程，扫描 EPROCESS 前 0x600 字节找到那组 LIST_ENTRY（其 FLINK 必然指
//   向下一个 EPROCESS 基址 + 同一偏移），运行时动态锁定。
//
// 风险:
//   - 进程退出前必须恢复链表（PsRemoveProcessFromProcessList 会访问 Flink/Blink）
//   - 已注册的 PsSetCreateProcessNotifyRoutineEx 仍然看得到（回调在链表维护层）
//   - MiniDump / 内核调试器不受影响（直接按 EPROCESS 枚举）
//   - EDR 如果有内核回调 PsSetLoadImageNotifyRoutineEx 或 EPROCESS 扫描不受影响
//
// 退出恢复: Monitor.c 的 KxCreateProcessNotifyEx 在目标进程退出时自动调用
// KxUnhideProcessFromToolhelp()。
// =============================================================================

// 动态探测 EPROCESS->ActiveProcessLinks 字段偏移（运行时，零版本依赖）
// 返回 0 表示探测失败
ULONG KxFindActiveProcessLinksOffset();

// 全局缓存（探测成功后复用）
extern ULONG gActiveProcessLinksOffset;
extern BOOLEAN gActiveProcessLinksOffsetKnown;

// 隐藏 / 恢复。内部维护全局状态，多次 Hide 安全。
NTSTATUS KxHideProcessFromToolhelp(PEPROCESS targetEproc);
NTSTATUS KxUnhideProcessFromToolhelp(PEPROCESS targetEproc);

// 简易自检：返回目标进程当前是否在链表里
BOOLEAN KxIsProcessInActiveLinks(PEPROCESS targetEproc);

// Driver 卸载前清理：把所有处于隐藏状态的进程恢复链表
// （进程退出时 Monitor 回调已经处理，但 Driver 可能在进程退出前被卸载）
VOID KxHiddenProcDriverUnloadCleanup();
