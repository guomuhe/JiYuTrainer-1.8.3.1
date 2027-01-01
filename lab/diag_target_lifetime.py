# -*- coding: utf-8 -*-
"""诊断：注入 RemoteSetAffinity 后靶窗口/进程是否稳定，区分「注入本身」与「高频抓屏」的影响"""
import ctypes
import ctypes.wintypes as wt
import importlib.util
import os
import subprocess
import time

MOCK_DIR = r"D:\code\JiYuTrainer-mock-teacher"
RELEASE = r"D:\code\JiYuTrainer-1.8.3.1\Release"
_spec = importlib.util.spec_from_file_location("mock_teacher", os.path.join(MOCK_DIR, "mock_teacher.py"))
mt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mt)
mt.set_dpi_aware()

import mss
import psutil

u32 = mt.user32
IsWindow = u32.IsWindow
IsWindow.argtypes, IsWindow.restype = [wt.HWND], wt.BOOL
IsWindowVisible = u32.IsWindowVisible
IsWindowVisible.argtypes, IsWindowVisible.restype = [wt.HWND], wt.BOOL


def state(t, hwnd, p, extra=""):
    alive = p.poll() is None
    try:
        palive = psutil.pid_exists(p.pid)
    except Exception:
        palive = "?"
    print(f"  t={t:4.1f}s pid_alive={alive}/{palive} isWindow={bool(IsWindow(wt.HWND(hwnd)))} "
          f"visible={bool(IsWindowVisible(wt.HWND(hwnd)))} rect={mt.win_rect(hwnd)} "
          f"wda={mt.wda_get(hwnd)} {extra}")


def run(grab_enabled):
    print(f"\n=== {'带高频抓屏' if grab_enabled else '不抓屏（仅状态轮询）'} ===")
    p = subprocess.Popen([os.path.join(MOCK_DIR, "target32.exe"), "JY-DIAG"], cwd=MOCK_DIR)
    hwnd = None
    for _ in range(50):
        hwnd = mt.find_window("JY-DIAG")
        if hwnd:
            break
        time.sleep(0.2)
    if not hwnd:
        print("窗口未出现"); p.terminate(); return
    print(f"  hwnd=0x{hwnd:X} pid={p.pid}")
    r = subprocess.run([os.path.join(MOCK_DIR, "inject_test.exe"), str(mt.win_pid(hwnd)),
                        os.path.join(RELEASE, "JyuHideHook.dll"), str(hwnd), "1"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    print(f"  注入器 rc={r.returncode} out={r.stdout.strip()}")
    with mss.MSS() as sct:
        t0 = time.time()
        for i in range(16):
            time.sleep(0.5)
            extra = ""
            if grab_enabled:
                img = mt.grab(sct)
                rect = mt.win_rect(hwnd)
                if rect and rect[2] > rect[0]:
                    region = img.crop((rect[0] + 10, rect[1] + 34, rect[2] - 10, rect[3] - 10))
                    extra = f"region={region.size}"
            state(time.time() - t0, hwnd, p, extra)
    try:
        p.terminate()
    except Exception:
        pass


if __name__ == "__main__":
    run(False)
    run(True)
