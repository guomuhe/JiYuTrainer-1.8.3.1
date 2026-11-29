#include "HiddenProc.h"

// ==================== 全局状态 ====================

ULONG gActiveProcessLinksOffset = 0;
BOOLEAN gActiveProcessLinksOffsetKnown = FALSE;

// 记录被隐藏进程的链表邻接节点，恢复时用
typedef struct _HIDDEN_LINK_STATE {
    BOOLEAN hidden;
    PEPROCESS prevEproc;    // 摘掉前的前驱
    PEPROCESS nextEproc;    // 摘掉前的后继
} HIDDEN_LINK_STATE, *PHIDDEN_LINK_STATE;

// 简化版：只支持隐藏一个进程（即驱动 client 自己）
static HIDDEN_LINK_STATE gHiddenState = { FALSE, NULL, NULL };

// ==================== 偏移探测 ====================

// KxFindActiveProcessLinksOffset — 动态扫描 EPROCESS->ActiveProcessLinks 字段偏移
//
// 技巧:
//   PsGetNextProcess(firstEproc) 返回 secondEproc
//   firstEproc->ActiveProcessLinks.Flink == &secondEproc->ActiveProcessLinks
//   即 *(PVOID*)(firstEproc + OFFSET) == secondEproc + OFFSET
//   在 EPROCESS 前半段（0x40 ~ 0x600 字节，LIST_ENTRY 对齐）扫描即可锁定 OFFSET
//
// 返回值: 偏移（字节）；0 表示探测失败
ULONG KxFindActiveProcessLinksOffset()
{
    if (gActiveProcessLinksOffsetKnown && gActiveProcessLinksOffset != 0)
        return gActiveProcessLinksOffset;

    UNICODE_STRING funcName;
    RtlInitUnicodeString(&funcName, L"PsGetNextProcess");
    PEPROCESS (*PsGetNextProcess)(PEPROCESS) =
        (PEPROCESS(*)(PEPROCESS))MmGetSystemRoutineAddress(&funcName);
    if (!PsGetNextProcess) {
        KdPrint(("[HiddenProc] MmGetSystemRoutineAddress(PsGetNextProcess) failed\n"));
        return 0;
    }

    PEPROCESS first = PsGetNextProcess(NULL);   // System (PID 4)
    if (!first) {
        KdPrint(("[HiddenProc] PsGetNextProcess(NULL) returned NULL\n"));
        return 0;
    }
    PEPROCESS second = PsGetNextProcess(first);
    if (!second) {
        KdPrint(("[HiddenProc] PsGetNextProcess(first) returned NULL (only 1 process?)\n"));
        return 0;
    }

    // 按 LIST_ENTRY 对齐（指针大小的 2 倍）扫描
    // x86: sizeof(LIST_ENTRY) = 8 字节; x64: = 16 字节
    ULONG step = (ULONG)(2 * sizeof(PVOID));
    ULONG scanEnd = 0x600;  // 足够覆盖 Win7 ~ Win11 所有已知偏移

    for (ULONG off = 0x40; off < scanEnd; off += step) {
        // first + off 处的 LIST_ENTRY.Flink
        PVOID flink = *(PVOID*)((PUCHAR)first + off);
        // 如果 flink == second + off，说明 off 就是 ActiveProcessLinks 偏移
        if (flink == (PVOID)((PUCHAR)second + off)) {
            // 再反查 second 的 Flink，应该指向 third + off
            // 或者直接确认 prev 条件对 first 成立（BLINK 指向 prev + off）
            PEPROCESS third = PsGetNextProcess(second);
            if (!third) {
                // 只剩两个进程，直接用
                gActiveProcessLinksOffset = off;
                gActiveProcessLinksOffsetKnown = TRUE;
                KdPrint(("[HiddenProc] ActiveProcessLinks offset = 0x%X (only 2 procs)\n", off));
                return off;
            }
            PVOID flink2 = *(PVOID*)((PUCHAR)second + off);
            if (flink2 == (PVOID)((PUCHAR)third + off)) {
                // 三重验证通过
                gActiveProcessLinksOffset = off;
                gActiveProcessLinksOffsetKnown = TRUE;
                KdPrint(("[HiddenProc] ActiveProcessLinks offset = 0x%X (verified 3 procs)\n", off));
                return off;
            }
        }
    }

    KdPrint(("[HiddenProc] scan failed, no valid LIST_ENTRY found in first 0x600 bytes\n"));
    return 0;
}

// ==================== 链表操作辅助 ====================

static PLIST_ENTRY GetLinksEntry(PEPROCESS eproc)
{
    return (PLIST_ENTRY)((PUCHAR)eproc + gActiveProcessLinksOffset);
}

// 遍历完整链表，找到 target 的 prev 和 next
// 成功时 *outPrev / *outNext 填充，返回 TRUE
static BOOLEAN FindNeighborsInActiveLinks(PEPROCESS target,
                                           PEPROCESS* outPrev,
                                           PEPROCESS* outNext)
{
    UNICODE_STRING funcName;
    RtlInitUnicodeString(&funcName, L"PsGetNextProcess");
    PEPROCESS (*PsGetNextProcess)(PEPROCESS) =
        (PEPROCESS(*)(PEPROCESS))MmGetSystemRoutineAddress(&funcName);
    if (!PsGetNextProcess) return FALSE;

    PEPROCESS prev = NULL;
    PEPROCESS curr = PsGetNextProcess(NULL);
    while (curr) {
        PEPROCESS next = PsGetNextProcess(curr);
        if (curr == target) {
            *outPrev = prev;
            *outNext = next;
            return TRUE;
        }
        prev = curr;
        curr = next;
    }
    return FALSE;  // 不在链表里
}

// ==================== 公开接口 ====================

BOOLEAN KxIsProcessInActiveLinks(PEPROCESS targetEproc)
{
    if (!gActiveProcessLinksOffsetKnown) {
        ULONG off = KxFindActiveProcessLinksOffset();
        if (!off) return FALSE;
    }
    PEPROCESS dummyPrev, dummyNext;
    return FindNeighborsInActiveLinks(targetEproc, &dummyPrev, &dummyNext);
}

NTSTATUS KxHideProcessFromToolhelp(PEPROCESS targetEproc)
{
    if (!targetEproc) return STATUS_INVALID_PARAMETER;
    if (!gActiveProcessLinksOffsetKnown) {
        ULONG off = KxFindActiveProcessLinksOffset();
        if (!off) return STATUS_NOT_SUPPORTED;
    }

    // 幂等：已经处于隐藏状态则直接成功返回
    if (gHiddenState.hidden) {
        KdPrint(("[HiddenProc] already hidden (pid=%ld)\n", PsGetProcessId(targetEproc)));
        return STATUS_SUCCESS;
    }

    PEPROCESS prevEproc = NULL, nextEproc = NULL;
    if (!FindNeighborsInActiveLinks(targetEproc, &prevEproc, &nextEproc)) {
        KdPrint(("[HiddenProc] target not in active links (already hidden?)\n"));
        return STATUS_SUCCESS;
    }

    PLIST_ENTRY targetLinks = GetLinksEntry(targetEproc);

    // ── 双链表摘除（标准 LIST_ENTRY 操作）───────────────────────────────
    // ActiveProcessLinks 是循环双向链表：
    //   prev->Flink == targetLinks
    //   next->Blink == targetLinks
    // 摘除后: prev->Flink = nextLinks, next->Blink = prevLinks
    // 邻居为 NULL 时不修改那个方向（PsGetNextProcess 在循环边界返回 NULL）
    if (prevEproc && nextEproc) {
        // 常规场景：两个邻居都存在
        PLIST_ENTRY prevLinks = GetLinksEntry(prevEproc);
        PLIST_ENTRY nextLinks = GetLinksEntry(nextEproc);
        prevLinks->Flink = nextLinks;
        nextLinks->Blink = prevLinks;
    } else if (prevEproc) {
        // 只有前驱（PsGetNextProcess 边界场景）
        // prev->Flink 原本指向 target，现在让它保持不变
        // 因为循环链表中 prev->Flink 就是我们的后继
        PLIST_ENTRY prevLinks = GetLinksEntry(prevEproc);
        // prev->Flink 当前就是 targetLinks->Flink 指向的节点 → 循环链表场景下有效
        prevLinks->Flink = targetLinks->Flink;  // prev 跳过 target，直连 target 的下一个
        if (targetLinks->Flink) {
            PLIST_ENTRY nextLinks = (PLIST_ENTRY)targetLinks->Flink;
            nextLinks->Blink = prevLinks;
        }
    } else if (nextEproc) {
        // 只有后继（PsGetNextProcess 边界场景）
        PLIST_ENTRY nextLinks = GetLinksEntry(nextEproc);
        // target 的 Blink 指向 prev 的 Links
        if (targetLinks->Blink) {
            PLIST_ENTRY prevLinks = (PLIST_ENTRY)targetLinks->Blink;
            prevLinks->Flink = nextLinks;
        }
        nextLinks->Blink = targetLinks->Blink;
    }
    // 两个邻居都 NULL：不可能（系统至少有 2 个进程）

    // 保存邻接节点，恢复时用
    gHiddenState.hidden = TRUE;
    gHiddenState.prevEproc = prevEproc;
    gHiddenState.nextEproc = nextEproc;

    KdPrint(("[HiddenProc] Hid pid=%ld (prev=0x%p next=0x%p)\n",
             PsGetProcessId(targetEproc), prevEproc, nextEproc));
    return STATUS_SUCCESS;
}

NTSTATUS KxUnhideProcessFromToolhelp(PEPROCESS targetEproc)
{
    if (!gHiddenState.hidden) return STATUS_SUCCESS;

    PLIST_ENTRY targetLinks = GetLinksEntry(targetEproc);

    // 恢复 prev->Flink -> target
    if (gHiddenState.prevEproc) {
        PLIST_ENTRY prevLinks = GetLinksEntry(gHiddenState.prevEproc);
        prevLinks->Flink = targetLinks;
    }
    // 恢复 next->Blink -> target
    if (gHiddenState.nextEproc) {
        PLIST_ENTRY nextLinks = GetLinksEntry(gHiddenState.nextEproc);
        nextLinks->Blink = targetLinks;
    }

    // 清空 target 自己的 Flink/Blink（可选，进程退出后会被内核清理）
    gHiddenState.hidden = FALSE;
    gHiddenState.prevEproc = NULL;
    gHiddenState.nextEproc = NULL;

    KdPrint(("[HiddenProc] Restored pid=%ld\n", PsGetProcessId(targetEproc)));
    return STATUS_SUCCESS;
}

// Driver 卸载前清理
VOID KxHiddenProcDriverUnloadCleanup()
{
    if (!gHiddenState.hidden) return;
    PEPROCESS prevEproc = gHiddenState.prevEproc;
    PEPROCESS nextEproc = gHiddenState.nextEproc;
    // 把 gHiddenState 当作隐藏时的 target 邻接记录来反向恢复
    // 注意：这里不知道 target 本身的 EPROCESS（因为可能已退出）
    // 所以直接用 prev->Flink = next 和 next->Blink = prev
    if (prevEproc && nextEproc && gActiveProcessLinksOffsetKnown) {
        PLIST_ENTRY prevLinks = (PLIST_ENTRY)((PUCHAR)prevEproc + gActiveProcessLinksOffset);
        PLIST_ENTRY nextLinks = (PLIST_ENTRY)((PUCHAR)nextEproc + gActiveProcessLinksOffset);
        prevLinks->Flink = nextLinks;
        nextLinks->Blink = prevLinks;
    }
    gHiddenState.hidden = FALSE;
    gHiddenState.prevEproc = NULL;
    gHiddenState.nextEproc = NULL;
    KdPrint(("[HiddenProc] DriverUnload cleanup done\n"));
}
