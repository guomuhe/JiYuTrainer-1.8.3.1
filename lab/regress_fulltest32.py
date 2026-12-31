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


def main():
    mt.set_dpi_aware()
    os.makedirs(SHOTS, exist_ok=True)
    target = subprocess.Popen([TARGET32, TITLE])
    app = subprocess.Popen([APP], cwd=os.path.dirname(APP))
    result = {"bits": 32, "target": TARGET32, "app": APP}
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
        log(f"JiYuTrainer PID: {app.pid}，等待初始化 {WAIT} 秒…")
        time.sleep(WAIT)

        with mss.MSS() as sct:
            before = mt.capture_round(sct, hwnd, SHOTS, "full32_before")
            log(f"隐藏前: 亮度={before.get('region_mean')} 黑色占比={before.get('region_black_ratio')}"
                f" -> {before.get('verdict')}")

            after = {}
            for attempt in range(1, ATTEMPTS + 1):
                user32.SetForegroundWindow(wt.HWND(hwnd))
                time.sleep(0.4)
                mt.send_alt_h()
                time.sleep(1.5)
                aff = mt.wda_get(hwnd)
                log(f"  第 {attempt} 次 Alt+H 后 WDA={mt.WDA_NAME.get(aff, aff)}"
                    f"  进程存活={app.poll() is None}")
                if aff and aff != mt.WDA_NONE:
                    after = mt.capture_round(sct, hwnd, SHOTS, "full32_after")
                    log(f"隐藏后: 亮度={after.get('region_mean')} "
                        f"黑色占比={after.get('region_black_ratio')} -> {after.get('verdict')}")
                    break

        passed = after.get("region_black_ratio", 0) >= 0.90
        result.update({"passed": passed, "pid": pid,
                       "before": before.get("region_black_ratio"),
                       "after": after.get("region_black_ratio"),
                       "wda": mt.wda_get(hwnd), "app_alive": app.poll() is None})
        log(f"\n结论: {'通过：教师端看不到（32 位目标）' if passed else '未通过：隐藏无效（32 位目标）'}")
        return 0 if passed else 1
    finally:
        for p in (app, target):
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
