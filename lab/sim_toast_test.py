# -*- coding: utf-8 -*-
"""模拟测试：复刻 FloatingWindow.cpp 的 SetAntiCapture 判定与 ShowAntiCaptureToast 窗口行为。

适配：Windows 10/11 + Python 3.14(64 位) + mss / Pillow / psutil。
不向 High 完整性的主程序投递输入（UIPI 限制），仅用同 API 链路做等价模拟。

覆盖：
  1. SetAntiCapture 成功路径：0x11 优先、1 回退、GetWindowDisplayAffinity 复核
  2. SetAntiCapture 失败路径：无效 HWND 返回 False
  3. Toast 窗口创建、绘制「防屏录成功」、淡入/停留/淡出、自动销毁
  4. Toast 不抢焦点、不进入 EnumForegroundCandidates 候选列表
  5. 仅显示可前台窗口的候选判据不被 Toast 污染
"""
import ctypes
import ctypes.wintypes as wt
import importlib.util
import json
import os
import subprocess
import sys
import time

import mss
from PIL import Image

MOCK_DIR = r"D:\code\JiYuTrainer-mock-teacher"
OUT_DIR = r"D:\code\JiYuTrainer-1.8.3.1\out"
SHOT = os.path.join(OUT_DIR, "toast_sim_screen.png")
RESULT = os.path.join(OUT_DIR, "toast_sim_result.json")

_spec = importlib.util.spec_from_file_location("mock_teacher", os.path.join(MOCK_DIR, "mock_teacher.py"))
mt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mt)
mt.set_dpi_aware()

# ── Win32 声明 ────────────────────────────────────────
u32 = ctypes.WinDLL("user32", use_last_error=True)
g32 = ctypes.WinDLL("gdi32", use_last_error=True)
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
LRESULT = ctypes.c_longlong
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [("cbSize", wt.UINT), ("style", wt.UINT), ("lpfnWndProc", ctypes.c_void_p),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", wt.HINSTANCE), ("hIcon", wt.HICON), ("hCursor", wt.HANDLE),
                ("hbrBackground", wt.HANDLE), ("lpszMenuName", wt.LPCWSTR),
                ("lpszClassName", wt.LPCWSTR), ("hIconSm", wt.HICON)]


class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [("hdc", wt.HDC), ("fErase", wt.BOOL), ("rcPaint", wt.RECT),
                ("fRestore", wt.BOOL), ("fIncUpdate", wt.BOOL),
                ("rgbReserved", ctypes.c_byte * 32)]


u32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
u32.RegisterClassExW.restype = ctypes.c_ushort
u32.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
                               ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                               wt.HWND, wt.HMENU, wt.HINSTANCE, ctypes.c_void_p]
u32.CreateWindowExW.restype = wt.HWND
u32.SetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_void_p]
u32.SetWindowLongPtrW.restype = ctypes.c_void_p
u32.GetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int]
u32.GetWindowLongPtrW.restype = ctypes.c_longlong
u32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
u32.DefWindowProcW.restype = LRESULT
u32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int,
                            ctypes.c_int, ctypes.c_int, wt.UINT]
u32.InvalidateRect.argtypes = [wt.HWND, ctypes.c_void_p, wt.BOOL]
u32.FindWindowW.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
u32.FindWindowW.restype = wt.HWND
u32.GetForegroundWindow.restype = wt.HWND
u32.GetSystemMetrics.argtypes = [ctypes.c_int]
u32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
u32.SetTimer.restype = ctypes.c_size_t
u32.KillTimer.argtypes = [wt.HWND, ctypes.c_size_t]
u32.DestroyWindow.argtypes = [wt.HWND]
u32.SetLayeredWindowAttributes.argtypes = [wt.HWND, ctypes.c_uint32, ctypes.c_byte, wt.DWORD]
u32.SetWindowRgn.argtypes = [wt.HWND, wt.HRGN, wt.BOOL]
u32.SetWindowDisplayAffinity.argtypes = [wt.HWND, wt.DWORD]
u32.SetWindowDisplayAffinity.restype = wt.BOOL
u32.GetWindowDisplayAffinity.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
u32.GetWindowDisplayAffinity.restype = wt.BOOL
u32.IsWindow.argtypes = [wt.HWND]
u32.IsWindow.restype = wt.BOOL
u32.PeekMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT, wt.UINT]
u32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
u32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
k32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
k32.GetModuleHandleW.restype = wt.HMODULE
u32.LoadCursorW.argtypes = [wt.HINSTANCE, ctypes.c_void_p]
u32.LoadCursorW.restype = wt.HANDLE
u32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
u32.EnumWindows.argtypes = [ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM), wt.LPARAM]
u32.IsWindowVisible.argtypes, u32.IsWindowVisible.restype = [wt.HWND], wt.BOOL
u32.IsIconic.argtypes, u32.IsIconic.restype = [wt.HWND], wt.BOOL
u32.GetAncestor.argtypes, u32.GetAncestor.restype = [wt.HWND, wt.UINT], wt.HWND
u32.GetWindow.argtypes, u32.GetWindow.restype = [wt.HWND, wt.UINT], wt.HWND
u32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
u32.GetWindowTextLengthW.argtypes = [wt.HWND]
u32.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]

g32.CreateSolidBrush.argtypes = [ctypes.c_uint32]
g32.CreateSolidBrush.restype = wt.HBRUSH
g32.CreatePen.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint32]
g32.CreatePen.restype = wt.HPEN
g32.SelectObject.argtypes = [wt.HDC, wt.HGDIOBJ]
g32.SelectObject.restype = wt.HGDIOBJ
g32.DeleteObject.argtypes = [wt.HGDIOBJ]
g32.GetStockObject.argtypes = [ctypes.c_int]
g32.GetStockObject.restype = wt.HGDIOBJ
u32.FillRect.argtypes = [wt.HDC, ctypes.POINTER(wt.RECT), wt.HBRUSH]
g32.Ellipse.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
g32.CreateFontW.argtypes = [ctypes.c_int] * 5 + [wt.DWORD] * 8 + [wt.LPCWSTR]
g32.CreateFontW.restype = wt.HFONT
g32.SetBkMode.argtypes = [wt.HDC, ctypes.c_int]
g32.SetTextColor.argtypes = [wt.HDC, ctypes.c_uint32]
u32.DrawTextW.argtypes = [wt.HDC, wt.LPCWSTR, ctypes.c_int,
                          ctypes.POINTER(wt.RECT), wt.UINT]
u32.BeginPaint.argtypes = [wt.HWND, ctypes.POINTER(PAINTSTRUCT)]
u32.BeginPaint.restype = wt.HDC
u32.EndPaint.argtypes = [wt.HWND, ctypes.POINTER(PAINTSTRUCT)]
g32.CreateRoundRectRgn.argtypes = [ctypes.c_int] * 6
g32.CreateRoundRectRgn.restype = wt.HRGN
g32.MoveToEx.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
g32.LineTo.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int]

# ── 常量（与 FloatingWindow.cpp 一致） ────────────────
WM_PAINT, WM_DESTROY, WM_TIMER = 0x000F, 0x0002, 0x0113
WS_POPUP = 0x80000000
WS_EX_TOPMOST, WS_EX_TOOLWINDOW = 0x00000008, 0x00000080
WS_EX_NOACTIVATE, WS_EX_LAYERED = 0x08000000, 0x00080000
SWP_NOMOVE, SWP_NOSIZE, SWP_NOACTIVATE, SWP_SHOWWINDOW = 0x0002, 0x0001, 0x0010, 0x0040
LWA_ALPHA = 0x00000002
GWLP_WNDPROC, GWLP_USERDATA, GWL_EXSTYLE = -4, -21, -20
PM_REMOVE = 0x0001
IDC_ARROW, NULL_PEN, NULL_BRUSH = 32512, 8, 5
FW_MEDIUM, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS = 500, 1, 0
CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY = 0, 5
DEFAULT_PITCH, FF_DONTCARE, TRANSPARENT = 0, 0, 1
DT_LEFT, DT_VCENTER, DT_SINGLELINE = 0x0000, 0x0004, 0x0020
GA_ROOT, GW_OWNER = 2, 4
WS_EX_APPWINDOW = 0x00040000
EXCLUDE_CLASSES = {"JyuPickOverlay", "JyuWndPicker", "JyuWndListPopup", "JyuFloatingWnd"}
TOAST_CLASS = "JyuAntiCaptureToastSim"
TOAST_TEXT = "防屏录成功"
TOAST_W, TOAST_H = 260, 68

# ── 复刻 SetAntiCapture ───────────────────────────────
def set_anti_capture(hwnd):
    """等价 FloatingWindow.cpp::SetAntiCapture，返回 (是否生效, 明细)"""
    if not hwnd or not u32.IsWindow(hwnd):
        return False, {"reason": "invalid hwnd"}
    ok = bool(u32.SetWindowDisplayAffinity(hwnd, 0x11))
    used = 0x11
    if not ok:
        ok = bool(u32.SetWindowDisplayAffinity(hwnd, 1))
        used = 1
    aff = wt.DWORD(0)
    read = bool(u32.GetWindowDisplayAffinity(hwnd, ctypes.byref(aff)))
    good = bool(ok and (not read or aff.value in (0x11, 1)))
    return good, {"set_0x11_or_fallback": ok, "used": used,
                  "get_ok": read, "affinity": aff.value}


_probe_cb = None


def create_own_target():
    """创建本进程可见窗口，用于复刻 SetAntiCapture 的「本进程成功路径」"""
    global _probe_cb
    inst = k32.GetModuleHandleW(None)
    cb = WNDPROC(lambda h, m, w, l: u32.DefWindowProcW(h, m, w, l))
    _probe_cb = cb
    wc = WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(wc)
    wc.lpfnWndProc = ctypes.cast(cb, ctypes.c_void_p)
    wc.hInstance = inst
    wc.lpszClassName = "JyuSimTargetWnd"
    u32.RegisterClassExW(ctypes.byref(wc))
    return u32.CreateWindowExW(0, "JyuSimTargetWnd", "JY-SIM-OWN", WS_POPUP,
                               60, 60, 300, 200, None, None, inst, None)


# ── 复刻 Toast ───────────────────────────────────────
class ToastState:
    def __init__(self):
        self.alpha = 0
        self.stage = 0
        self.hwnd = None
        self.alpha_trace = []
        self.done = False
        self.painted = 0


state = ToastState()
_cb_keepalive = None


def paint_toast(h):
    ps = PAINTSTRUCT()
    hdc = u32.BeginPaint(h, ctypes.byref(ps))
    rc = wt.RECT(0, 0, TOAST_W, TOAST_H)
    brush = g32.CreateSolidBrush(0x2E241E)          # RGB(30,36,46)
    u32.FillRect(hdc, ctypes.byref(rc), brush)
    green = g32.CreateSolidBrush(0x71CC2E)          # RGB(46,204,113)
    old_brush = g32.SelectObject(hdc, green)
    old_pen = g32.SelectObject(hdc, g32.GetStockObject(NULL_PEN))
    g32.Ellipse(hdc, 18, 20, 46, 48)
    g32.SelectObject(hdc, old_brush)
    g32.SelectObject(hdc, old_pen)
    pen = g32.CreatePen(0, 3, 0xFFFFFF)
    old_pen = g32.SelectObject(hdc, pen)
    g32.MoveToEx(hdc, 25, 34, None)
    g32.LineTo(hdc, 30, 39)
    g32.LineTo(hdc, 39, 28)
    g32.SelectObject(hdc, old_pen)
    g32.DeleteObject(pen)
    font = g32.CreateFontW(-20, 0, 0, 0, FW_MEDIUM, 0, 0, 0, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                           DEFAULT_PITCH | FF_DONTCARE, "Microsoft YaHei")
    old_font = g32.SelectObject(hdc, font)
    g32.SetBkMode(hdc, TRANSPARENT)
    g32.SetTextColor(hdc, 0xF8F5F5)                  # RGB(245,248,252)
    tr = wt.RECT(56, 0, TOAST_W - 8, TOAST_H)
    u32.DrawTextW(hdc, TOAST_TEXT, -1, ctypes.byref(tr), DT_LEFT | DT_VCENTER | DT_SINGLELINE)
    g32.SelectObject(hdc, old_font)
    g32.DeleteObject(font)
    g32.DeleteObject(green)
    g32.DeleteObject(brush)
    u32.EndPaint(h, ctypes.byref(ps))
    state.painted += 1


def toast_proc(h, m, w, l):
    if m == WM_TIMER and w == 1:
        if state.stage == 0:
            state.alpha += 40
            if state.alpha >= 235:
                state.alpha, state.stage = 235, 1
                u32.SetTimer(h, 1, 1400, None)
            u32.SetLayeredWindowAttributes(h, 0, state.alpha, LWA_ALPHA)
        elif state.stage == 1:
            state.stage = 2
            u32.SetTimer(h, 1, 35, None)
        else:
            state.alpha -= 32
            if state.alpha <= 0:
                u32.DestroyWindow(h)
                return 0
            u32.SetLayeredWindowAttributes(h, 0, state.alpha, LWA_ALPHA)
        state.alpha_trace.append(state.alpha)
        return 0
    if m == WM_PAINT:
        paint_toast(h)
        return 0
    if m == WM_DESTROY:
        u32.KillTimer(h, 1)
        state.done = True
        return 0
    return u32.DefWindowProcW(h, m, w, l)


def create_toast():
    global _cb_keepalive
    inst = k32.GetModuleHandleW(None)
    cb = WNDPROC(toast_proc)
    _cb_keepalive = cb
    wc = WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(wc)
    wc.lpfnWndProc = ctypes.cast(cb, ctypes.c_void_p)
    wc.hInstance = inst
    wc.hCursor = u32.LoadCursorW(None, ctypes.c_void_p(IDC_ARROW))
    wc.lpszClassName = TOAST_CLASS
    if not u32.RegisterClassExW(ctypes.byref(wc)):
        return None
    sw, sh = u32.GetSystemMetrics(0), u32.GetSystemMetrics(1)
    x, y = (sw - TOAST_W) // 2, sh - TOAST_H - 120
    if y < 0:
        y = (sh - TOAST_H) // 2
    h = u32.CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
                            TOAST_CLASS, "", WS_POPUP, x, y, TOAST_W, TOAST_H,
                            None, None, inst, None)
    if not h:
        return None
    u32.SetWindowLongPtrW(h, GWLP_WNDPROC, ctypes.cast(cb, ctypes.c_void_p))
    rgn = g32.CreateRoundRectRgn(0, 0, TOAST_W + 1, TOAST_H + 1, 18, 18)
    if rgn:
        u32.SetWindowRgn(h, rgn, True)
    u32.SetLayeredWindowAttributes(h, 0, 0, LWA_ALPHA)
    u32.SetWindowPos(h, wt.HWND(-1), 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW)
    u32.SetTimer(h, 1, 30, None)
    u32.InvalidateRect(h, None, True)
    state.hwnd = h
    return h, x, y


def pump_until_done(timeout=8.0):
    msg = wt.MSG()
    end = time.time() + timeout
    while not state.done and time.time() < end:
        if u32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_REMOVE):
            u32.TranslateMessage(ctypes.byref(msg))
            u32.DispatchMessageW(ctypes.byref(msg))
        else:
            time.sleep(0.01)
    return state.done


def capture_toast(x, y):
    with mss.mss() as sct:
        mon = sct.monitors[0]
        img = sct.grab(mon)
        full = Image.frombytes("RGB", img.size, img.bgra, "raw", "BGRX")
        crop = full.crop((x - mon["left"], y - mon["top"],
                          x - mon["left"] + TOAST_W, y - mon["top"] + TOAST_H))
        crop.save(SHOT)
    px = list(crop.getdata())
    n = len(px)
    dark = sum(1 for r, g, b in px if abs(r - 30) < 28 and abs(g - 36) < 28 and abs(b - 46) < 28)
    green = sum(1 for r, g, b in px if g > 150 and r < 130 and b < 180)
    white = sum(1 for r, g, b in px if r > 200 and g > 200 and b > 200)
    return {"pixels": n, "dark": dark, "dark_ratio": round(dark / n, 4),
            "green": green, "white": white}


def class_name(hwnd):
    b = ctypes.create_unicode_buffer(64)
    u32.GetClassNameW(hwnd, b, 64)
    return b.value


def exstyle(hwnd):
    return u32.GetWindowLongPtrW(hwnd, GWL_EXSTYLE)


def foreground_candidate(hwnd, me):
    """复刻 EnumForegroundCandidates 的排除判据，返回 (是否入选, 排除原因列表)"""
    reasons = []
    if not u32.IsWindowVisible(hwnd) or u32.IsIconic(hwnd):
        reasons.append("不可见/最小化")
    if u32.GetAncestor(hwnd, GA_ROOT) != hwnd:
        reasons.append("非 GA_ROOT 顶层")
    p = wt.DWORD(0)
    u32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
    if p.value == me:
        reasons.append("本进程窗口")
    ex = u32.GetWindowLongPtrW(hwnd, GWL_EXSTYLE)
    if ex & WS_EX_NOACTIVATE:
        reasons.append("WS_EX_NOACTIVATE")
    if (ex & WS_EX_TOOLWINDOW) and not (ex & WS_EX_APPWINDOW):
        reasons.append("WS_EX_TOOLWINDOW")
    if u32.GetWindow(hwnd, GW_OWNER) and not (ex & WS_EX_APPWINDOW):
        reasons.append("owned 弹窗")
    if class_name(hwnd) in EXCLUDE_CLASSES:
        reasons.append("本工具覆盖窗类名")
    if u32.GetWindowTextLengthW(hwnd) <= 0:
        reasons.append("无标题")
    r = wt.RECT()
    u32.GetWindowRect(hwnd, ctypes.byref(r))
    if (r.right - r.left) < 120 or (r.bottom - r.top) < 80:
        reasons.append("尺寸过小")
    return (len(reasons) == 0), reasons


def real_app_toast_present():
    return bool(u32.FindWindowW("JyuAntiCaptureToast", None))


def find_target():
    for _ in range(40):
        hwnd = u32.FindWindowW("JYTarget32Wnd", None)
        if hwnd:
            return hwnd
        # 直接按类名/标题兜底
        found = []
        CB = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
        def cb(h, _l):
            t = mt.win_text(h)
            if t and ("target" in t.lower() or "靶" in t):
                found.append(h)
            return True
        keep = cb
        u32.EnumWindows(CB(keep), 0)
        if found:
            return found[0]
        time.sleep(0.15)
    return None


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    out = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "checks": {}}
    print("=== 防屏录成功提示：模拟测试 ===")

    # 0. 主程序只读观察
    app_toast_before = real_app_toast_present()
    print(f"[0] 主程序真实 Toast 窗口当前存在: {app_toast_before}（用户尚未点菜单，预期 False）")
    out["real_app_toast_before"] = app_toast_before

    # 1. 启动靶窗口
    proc = subprocess.Popen([os.path.join(MOCK_DIR, "target32.exe")])
    time.sleep(0.8)
    hwnd = find_target()
    print(f"[1] 靶窗口 hwnd={hex(hwnd) if hwnd else None} pid={proc.pid}")
    if not hwnd:
        print("!! 靶窗口未找到，终止")
        proc.terminate()
        return 2
    aff_before = mt.wda_get(hwnd)
    print(f"    设置前 affinity={aff_before}")
    out["target"] = {"hwnd": int(hwnd), "pid": proc.pid, "affinity_before": aff_before}

    # 2. 成功路径判定（本进程窗口）
    own = create_own_target()
    ok, detail = set_anti_capture(own)
    aff_after = mt.wda_get(own)
    print(f"[2] SetAntiCapture 本进程窗口 -> {ok}  明细={detail}  复核 affinity={aff_after}")
    out["set_anti_capture_success"] = {"ok": ok, "detail": detail, "affinity_after": aff_after}
    out["checks"]["成功路径(本进程窗口)返回 True 且 affinity 为 0x11/1"] = bool(
        ok and aff_after in (0x11, 1))

    # 2b. 外部进程窗口对照（关键事实核验）
    ctypes.set_last_error(0)
    ext_ok = bool(u32.SetWindowDisplayAffinity(hwnd, 0x11))
    ext_err = ctypes.get_last_error()
    ok2, detail2 = set_anti_capture(hwnd)
    print(f"[2b] 外部进程窗口直接调用: ret={ext_ok} GetLastError={ext_err}; "
          f"SetAntiCapture -> {ok2} {detail2}")
    out["cross_process_probe"] = {"direct_ret": ext_ok, "last_error": ext_err,
                                  "set_anti_capture": ok2, "detail": detail2}
    out["checks"]["已复现跨进程调用失败(ERROR_ACCESS_DENIED=5)"] = bool(
        (not ext_ok) and ext_err == 5 and ok2 is False)

    # 3. 失败路径判定
    bad, bad_detail = set_anti_capture(0)
    print(f"[3] SetAntiCapture 无效 HWND -> {bad}  {bad_detail}")
    out["checks"]["失败路径(无效 HWND)返回 False"] = (bad is False)
    out["checks"]["失败路径不创建 Toast"] = (not bool(u32.FindWindowW(TOAST_CLASS, None)))

    # 4. 创建 Toast 并跑消息泵
    fg_before = u32.GetForegroundWindow()
    made = create_toast()
    if not made:
        print("!! Toast 创建失败")
        proc.terminate()
        return 3
    h_toast, tx, ty = made
    ex = exstyle(h_toast)
    print(f"[4] Toast hwnd={hex(h_toast)} 位置=({tx},{ty}) exstyle=0x{ex & 0xFFFFFFFF:08X}")
    out["toast"] = {"hwnd": int(h_toast), "x": tx, "y": ty, "exstyle": hex(ex & 0xFFFFFFFF)}

    flags = {"TOPMOST": bool(ex & WS_EX_TOPMOST), "TOOLWINDOW": bool(ex & WS_EX_TOOLWINDOW),
             "NOACTIVATE": bool(ex & WS_EX_NOACTIVATE), "LAYERED": bool(ex & WS_EX_LAYERED)}
    print(f"    窗口样式: {flags}")
    out["checks"]["Toast 具备 TOPMOST/TOOLWINDOW/NOACTIVATE/LAYERED"] = all(flags.values())
    out["toast"]["flags"] = flags
    included, reasons = foreground_candidate(h_toast, os.getpid())
    print(f"    候选判据: 入选={included} 排除原因={reasons}")
    out["checks"]["Toast 不进入仅可前台窗口候选列表"] = (not included)
    out["toast"]["candidate_excluded_by"] = reasons

    fg_during = u32.GetForegroundWindow()
    print(f"    前台窗口: 创建前={hex(fg_before or 0)} 显示中={hex(fg_during or 0)}")
    out["checks"]["Toast 不抢焦点"] = (fg_during != h_toast)
    out["foreground"] = {"before": int(fg_before or 0), "during": int(fg_during or 0)}

    # 5. 消息泵 + 停留期抓屏
    t0 = time.time()
    shot = None
    msg = wt.MSG()
    end = time.time() + 8.0
    while not state.done and time.time() < end:
        if u32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_REMOVE):
            u32.TranslateMessage(ctypes.byref(msg))
            u32.DispatchMessageW(ctypes.byref(msg))
        else:
            time.sleep(0.01)
        if shot is None and state.stage == 1 and state.alpha >= 235:
            time.sleep(0.15)
            shot = capture_toast(tx, ty)
            print(f"[5] 停留期抓屏 -> {SHOT}")
            print(f"    像素统计: {shot}")
    elapsed = round(time.time() - t0, 2)
    print(f"[6] Toast 自动销毁: done={state.done} 耗时={elapsed}s 绘制次数={state.painted} "
          f"alpha 轨迹={state.alpha_trace[:6]}...{state.alpha_trace[-4:]}")
    out["toast_lifecycle"] = {"done": state.done, "elapsed_s": elapsed,
                              "paint_count": state.painted,
                              "alpha_trace": state.alpha_trace}
    out["shot"] = shot
    out["checks"]["Toast 完成淡入/停留/淡出并自动销毁"] = bool(state.done and 1.0 < elapsed < 5.0)
    out["checks"]["Toast 发生实际绘制(WM_PAINT)"] = (state.painted >= 1)
    out["checks"]["销毁后窗口类不再存在"] = (not bool(u32.FindWindowW(TOAST_CLASS, None)))
    if shot:
        out["checks"]["抓屏含深色卡片背景(占比>0.45)"] = (shot["dark_ratio"] > 0.45)
        out["checks"]["抓屏含绿色对勾像素(>200)"] = (shot["green"] > 200)
        out["checks"]["抓屏含白色文字/勾线像素(>100)"] = (shot["white"] > 100)

    out["real_app_toast_after"] = real_app_toast_present()
    out["passed"] = all(out["checks"].values())
    with open(RESULT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)

    print("\n=== 判据汇总 ===")
    for k, v in out["checks"].items():
        print(f"  {'PASS' if v else 'FAIL'}  {k}")
    print(f"\n结论 passed={out['passed']}  结果={RESULT}")

    if own:
        u32.DestroyWindow(own)
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        pass
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
