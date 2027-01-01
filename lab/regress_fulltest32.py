# -*- coding: utf-8 -*-
"""32 位目标窗口上的 JiYuTrainer Alt+H 完整链路回归。

复用 D:/code/JiYuTrainer-mock-teacher/mock_teacher.py 的窗口/WDA/抓屏辅助函数，
但把目标窗口由 64 位 Python 换成 32 位 target32.exe，用于覆盖
「32 位主程序 -> 32 位目标」的同架构注入路径（ALT+H 修复的 64 位路径已单独验证）。

运行（需带 mss/psutil/Pillow 的 Python 3.14）：
  C:/Users/admin/AppData/Local/Programs/Python/Python314/python.exe regress_fulltest32.py
"""
import ctypes
import json
import os
import subprocess
import sys
import time

# 复用已运行实例：用户手动启动 JiYuTrainer.exe 后传 --reuse-app，
# 脚本不再 Popen 该 exe（避免本机安全中心对 execute 该路径的规则拦截）。
REUSE_APP = "--reuse-app" in sys.argv

import psutil  # noqa: E402

MOCK_DIR = r"D:\code\JiYuTrainer-mock-teacher"
APP = r"D:\code\JiYuTrainer-1.8.3.1\build32\bin\JiYuTrainer.exe"
TARGET32 = os.path.join(MOCK_DIR, "target32.exe")
SHOTS = os.path.join(MOCK_DIR, "shots")
TITLE = "JY-TEST-TARGET"
WAIT = 10.0
ATTEMPTS = 3

sys.path.insert(0, MOCK_DIR)
import mock_teacher as mt  # noqa: E402
import mss  # noqa: E402

user32 = ctypes.WinDLL("user32", use_last_error=True)
wt = mt.wt


def log(msg):
    print(msg, flush=True)


def running_app_pids():
    return [p.pid for p in psutil.process_iter(["name"])
            if (p.info["name"] or "").lower() == "jiyutrainer.exe"]


def app_alive(app):
    return bool(running_app_pids()) if app is None else app.poll() is None


def proc_integrity(pid=None):
    """返回进程 Token 完整性级别；UIPI 要求脚本与主程序同级才能投递模拟按键。"""
    try:
        from ctypes import wintypes as W
        k, a = ctypes.windll.kernel32, ctypes.windll.advapi32
        k.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
        k.OpenProcess.restype = W.HANDLE
        k.GetCurrentProcess.restype = W.HANDLE
        h = k.GetCurrentProcess() if pid is None else k.OpenProcess(0x1000, False, pid)
        if not h:
            return "unknown"
        tok = W.HANDLE()
        a.OpenProcessToken.argtypes = [W.HANDLE, W.DWORD, ctypes.POINTER(W.HANDLE)]
        if not a.OpenProcessToken(h, 8, ctypes.byref(tok)):
            return "unknown"

        class TML(ctypes.Structure):
            _fields_ = [("Label", ctypes.c_void_p), ("Attributes", W.DWORD)]

        buf, n = ctypes.create_string_buffer(64), W.DWORD()
        a.GetTokenInformation.argtypes = [W.HANDLE, W.DWORD, ctypes.c_void_p,
                                          W.DWORD, ctypes.POINTER(W.DWORD)]
        if not a.GetTokenInformation(tok, 25, ctypes.byref(buf), 64, ctypes.byref(n)):
            return "unknown"
        label = ctypes.cast(buf, ctypes.POINTER(TML)).contents.Label
        a.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
        a.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
        a.GetSidSubAuthority.argtypes = [ctypes.c_void_p, W.DWORD]
        a.GetSidSubAuthority.restype = ctypes.POINTER(W.DWORD)
        cnt = a.GetSidSubAuthorityCount(label).contents.value
        rid = a.GetSidSubAuthority(label, cnt - 1).contents.value
        return {0x1000: "Low", 0x2000: "Medium", 0x3000: "High",
                0x4000: "System"}.get(rid, hex(rid))
    except Exception as e:
        return f"unknown({e})"


def black_run_stats(sct, hwnd):
    """列扫描找最大连续近黑区，返回 (宽度占比, 该区近黑占比)。

    主程序 jiyutrainer.ini 的 TopMost=TRUE 会把其 Sciter 界面盖在目标窗口上，
    整窗黑占比被稀释（本次实测 0.4795）；未遮挡区黑占比才是 WDA_MONITOR
    生效的有效判据。与 mt.analyze 一致，近黑定义为灰度 < 16。
    """
    rect = mt.win_rect(hwnd)
    if not rect:
        return None
    mon = sct.monitors[0]
    region = mt.grab(sct).crop((rect[0] - mon["left"], rect[1] - mon["top"],
                                rect[2] - mon["left"], rect[3] - mon["top"]))
    gray = region.convert("L")
    w, h = gray.size
    if not w or not h:
        return None
    px = gray.load()
    ys = range(0, h, 4)
    cols = [sum(1 for y in ys if px[x, y] < 16) / len(ys) for x in range(w)]
    best_w, best_b, i = 0, 0.0, 0
    while i < w:
        if cols[i] >= 0.90:
            j = i
            while j < w and cols[j] >= 0.90:
                j += 1
            if j - i > best_w:
                best_w, best_b = j - i, sum(cols[i:j]) / (j - i)
            i = j
        else:
            i += 1
    return {"width_ratio": round(best_w / w, 4), "black_ratio": round(best_b, 4)}


def main():
    mt.set_dpi_aware()
    os.makedirs(SHOTS, exist_ok=True)
    target = subprocess.Popen([TARGET32, TITLE])
    running = running_app_pids()
    log(f"完整性级别: 脚本={proc_integrity()}，主程序={proc_integrity(running[0]) if running else 'N/A'}")
    if REUSE_APP and running:
        app = None
        log(f"复用已运行实例 PID={running[0]}（不启动新 exe）")
    else:
        app = subprocess.Popen([APP], cwd=os.path.dirname(APP))
    result = {"bits": 32, "target": TARGET32, "app": APP,
              "reuse_app": bool(app is None)}
    try:
        hwnd = None
        for _ in range(40):
            hwnd = mt.find_window(TITLE)
            if hwnd:
                break
            time.sleep(0.25)
        if not hwnd:
            log("32 位目标窗口未出现")
            return 2
        pid = mt.win_pid(hwnd)
        log(f"32 位目标窗口: {mt.win_text(hwnd)} hwnd=0x{hwnd:X} pid={pid}")
        log(f"JiYuTrainer PID: {running[0] if app is None else app.pid}，等待初始化 {WAIT} 秒…")
        time.sleep(WAIT)

        with mss.MSS() as sct:
            before = mt.capture_round(sct, hwnd, SHOTS, "full32_before")
            log(f"隐藏前: 亮度={before.get('region_mean')} 黑色占比={before.get('region_black_ratio')}"
                f" -> {before.get('verdict')}")

            after, stats = {}, None
            for attempt in range(1, ATTEMPTS + 1):
                user32.SetForegroundWindow(wt.HWND(hwnd))
                time.sleep(0.4)
                mt.send_alt_h()
                time.sleep(1.5)
                aff = mt.wda_get(hwnd)
                log(f"  第 {attempt} 次 Alt+H 后 WDA={mt.WDA_NAME.get(aff, aff)}"
                    f"  进程存活={app_alive(app)}")
                if aff and aff != mt.WDA_NONE:
                    after = mt.capture_round(sct, hwnd, SHOTS, "full32_after")
                    stats = black_run_stats(sct, hwnd)
                    log(f"隐藏后: 亮度={after.get('region_mean')} "
                        f"黑色占比={after.get('region_black_ratio')} -> {after.get('verdict')}")
                    if stats:
                        log(f"  连续近黑区: 宽度占比={stats['width_ratio']} "
                            f"区内黑占比={stats['black_ratio']}（遮挡感知判据）")
                    break

        aff_final = mt.wda_get(hwnd)
        passed = after.get("region_black_ratio", 0) >= 0.90 or (
            aff_final == mt.WDA_MONITOR and stats
            and stats["width_ratio"] >= 0.30 and stats["black_ratio"] >= 0.90)
        occluded = bool(passed and after.get("region_black_ratio", 0) < 0.90)
        result.update({"passed": passed, "pid": pid, "occluded": occluded,
                       "before": before.get("region_black_ratio"),
                       "after": after.get("region_black_ratio"),
                       "unoccluded_black_ratio": stats["black_ratio"] if stats else None,
                       "unoccluded_width_ratio": stats["width_ratio"] if stats else None,
                       "wda": aff_final, "app_alive": app_alive(app)})
        if passed and occluded:
            log(f"\n结论: 通过：教师端看不到（32 位目标）；整窗判据被主程序窗口遮挡，"
                f"未遮挡区黑占比 {stats['black_ratio']}")
        else:
            log(f"\n结论: {'通过：教师端看不到（32 位目标）' if passed else '未通过：隐藏无效（32 位目标）'}")
        return 0 if passed else 1
    finally:
        for p in (app, target):
            if p is None:   # 复用实例时不得结束用户手动启动的进程
                continue
            try:
                p.terminate()
            except Exception:
                pass
        out = os.path.join(SHOTS, "verify_20261231_full32.json")
        result["verdict"] = "通过" if result.get("passed") else "未通过"
        with open(out, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        log(f"结果已写入 {out}")


if __name__ == "__main__":
    sys.exit(main())
