# -*- coding: utf-8 -*-
"""复刻 FloatingWindow.cpp 的候选窗口判据，对比「旧枚举」与「新枚举(仅可前台窗口)」的收窄效果。
适配：Windows 10/11 + Python 3.14(64位)。仅用于验证判据逻辑，不调用主程序。"""
import ctypes
import ctypes.wintypes as wt
import os
import sys

u32 = ctypes.WinDLL("user32", use_last_error=True)
dwm = ctypes.WinDLL("dwmapi", use_last_error=True)
k32 = ctypes.WinDLL("kernel32", use_last_error=True)

u32.EnumWindows.argtypes = [ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM), wt.LPARAM]
u32.IsWindowVisible.argtypes, u32.IsWindowVisible.restype = [wt.HWND], wt.BOOL
u32.IsIconic.argtypes, u32.IsIconic.restype = [wt.HWND], wt.BOOL
u32.GetAncestor.argtypes, u32.GetAncestor.restype = [wt.HWND, wt.UINT], wt.HWND
u32.GetWindow.argtypes, u32.GetWindow.restype = [wt.HWND, wt.UINT], wt.HWND
u32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
u32.GetWindowLongPtrW.argtypes, u32.GetWindowLongPtrW.restype = [wt.HWND, ctypes.c_int], ctypes.c_longlong
u32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
u32.GetWindowTextLengthW.argtypes = [wt.HWND]
u32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
u32.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
u32.GetForegroundWindow.restype = wt.HWND
dwm.DwmGetWindowAttribute.argtypes = [wt.HWND, wt.DWORD, ctypes.c_void_p, wt.DWORD]

GA_ROOT = 2
GW_OWNER = 4
GWL_EXSTYLE = -20
WS_EX_NOACTIVATE = 0x08000000
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_APPWINDOW = 0x00040000
DWMWA_CLOAKED = 14
EXCLUDE_CLASSES = {"JyuPickOverlay", "JyuWndPicker", "JyuWndListPopup", "JyuFloatingWnd"}
me = os.getpid()


def title(hwnd):
    n = u32.GetWindowTextLengthW(hwnd)
    b = ctypes.create_unicode_buffer(n + 1)
    u32.GetWindowTextW(hwnd, b, n + 1)
    return b.value


def cls(hwnd):
    b = ctypes.create_unicode_buffer(64)
    u32.GetClassNameW(hwnd, b, 64)
    return b.value


def pid_of(hwnd):
    p = wt.DWORD(0)
    u32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
    return p.value


def old_ok(hwnd):
    if not u32.IsWindowVisible(hwnd) or u32.IsIconic(hwnd):
        return False
    if pid_of(hwnd) == me:
        return False
    return bool(title(hwnd))


def new_ok(hwnd):
    if not old_ok(hwnd):
        return False
    if u32.GetAncestor(hwnd, GA_ROOT) != hwnd:
        return False
    ex = u32.GetWindowLongPtrW(hwnd, GWL_EXSTYLE)
    if ex & WS_EX_NOACTIVATE:
        return False
    if (ex & WS_EX_TOOLWINDOW) and not (ex & WS_EX_APPWINDOW):
        return False
    if u32.GetWindow(hwnd, GW_OWNER) and not (ex & WS_EX_APPWINDOW):
        return False
    cloaked = wt.DWORD(0)
    if dwm.DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, ctypes.byref(cloaked), 4) == 0 and cloaked.value:
        return False
    if cls(hwnd) in EXCLUDE_CLASSES:
        return False
    r = wt.RECT()
    u32.GetWindowRect(hwnd, ctypes.byref(r))
    return (r.right - r.left) >= 120 and (r.bottom - r.top) >= 80


def collect():
    old, new = [], []
    cb_type = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    @cb_type
    def cb(hwnd, _):
        t = title(hwnd)
        c = cls(hwnd)
        if old_ok(hwnd):
            old.append((hwnd, t, c))
        if new_ok(hwnd):
            new.append((hwnd, t, c))
        return True

    u32.EnumWindows(cb, 0)
    return old, new


def main():
    old, new = collect()
    fg = u32.GetForegroundWindow()
    print(f"当前前台窗口: hwnd=0x{fg:X} 标题={title(fg)!r}")
    print(f"\n旧判据(可见+未最小化+有标题+非本进程): {len(old)} 个")
    for h, t, c in old:
        mark = "  <== 前台" if h == fg else ""
        print(f"  0x{h:08X} [{c}] {t[:70]}{mark}")
    print(f"\n新判据(仅可前台/Alt+Tab 候选): {len(new)} 个")
    for h, t, c in new:
        mark = "  <== 前台(默认高亮)" if h == fg else ""
        print(f"  0x{h:08X} [{c}] {t[:70]}{mark}")
    dropped = [x for x in old if x[0] not in {y[0] for y in new}]
    print(f"\n被新判据过滤掉: {len(dropped)} 个")
    for h, t, c in dropped:
        print(f"  0x{h:08X} [{c}] {t[:70]}")
    in_new = any(h == fg for h, _, _ in new)
    print(f"\n结论: 前台窗口在新列表中 = {in_new}；"
          f"卡片数 = {min(len(new), 8)}（上限 8，4列×2行）")
    return 0 if in_new else 1


if __name__ == "__main__":
    sys.exit(main())
