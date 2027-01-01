# -*- coding: utf-8 -*-
"""
「对极域屏蔽特定窗口」功能的选择性回归测试
================================================================
被测功能：防屏录/反监视 —— 选择指定窗口禁止截屏/录屏（SetWindowDisplayAffinity），
          实现链为：注入 JyuHideHook(64).dll -> 调用 RemoteSetAffinity(hwnd, WDA_MONITOR)
          -> 极域教师端 GDI BitBlt 抓屏时该窗口变黑。

测试目标（区别于已有 inctest/fulltest 的单窗口测试）：
          同时开启两个互不重叠的靶窗口（32 位 + 64 位），只屏蔽其中一个，
          验证「被指定窗口不可见、未指定窗口仍可见」的选择性，并做反向对照与恢复验证。

判据说明（重要）：靶窗口为纯绿色 RGB(0,255,0)。用「绿色占比」判定教师端能否看到，
          用「近黑占比」判定屏蔽是否生效；两者皆低则判为 occluded（其它窗口遮挡污染），
          该帧不计入通过/失败，单独统计并报告。避免把 WorkBuddy/TopMost 窗口遮挡
          误判为功能缺陷（与 CODE_ANALYSIS_REPORT 2.6/2.10 节污染同源）。

适配环境：Windows 10/11 x64 + Python 3.14(64 位) + mss / psutil / Pillow
          依赖 /d/code/JiYuTrainer-mock-teacher/ 下的 mock_teacher.py、target32/64.exe、
          inject_test(64).exe；依赖 Release/JyuHideHook.dll、Release/JyuHideHook64.dll
          复用 mock_teacher.py 的辅助函数（importlib 加载，不修改用户原脚本）。

用法：python test_shield_specific_window.py
输出：控制台逐帧结论 + shots/shield_<时间戳>/result.json 与逐帧截图
"""
import ctypes
import ctypes.wintypes as wt
import importlib.util
import json
import os
import subprocess
import sys
import time
from datetime import datetime

from PIL import ImageChops

MOCK_DIR = r"D:\code\JiYuTrainer-mock-teacher"
RELEASE = r"D:\code\JiYuTrainer-1.8.3.1\Release"
OUT = os.path.join(MOCK_DIR, "shots", "shield_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
os.makedirs(OUT, exist_ok=True)

_spec = importlib.util.spec_from_file_location("mock_teacher", os.path.join(MOCK_DIR, "mock_teacher.py"))
mt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mt)
mt.set_dpi_aware()  # 关键：统一 GetWindowRect 与 mss 抓屏的物理坐标系

_MoveWindow = mt.user32.MoveWindow
_MoveWindow.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.BOOL]
_MoveWindow.restype = wt.BOOL
_IsWindow = mt.user32.IsWindow
_IsWindow.argtypes, _IsWindow.restype = [wt.HWND], wt.BOOL
_SetWindowPos = mt.user32.SetWindowPos
_SetWindowPos.argtypes = [wt.HWND, ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                          ctypes.c_int, ctypes.c_int, wt.UINT]
_SetWindowPos.restype = wt.BOOL

HWND_TOPMOST = ctypes.c_void_p(-1)   # (HWND)-1，64 位下为 0xFFFFFFFFFFFFFFFF
SWP_NOSIZE, SWP_NOMOVE, SWP_SHOWWINDOW = 0x1, 0x2, 0x40

TITLE_A, TITLE_B = "JY-SHIELD-A32", "JY-SHIELD-B64"
TOOLS = {
    32: (os.path.join(MOCK_DIR, "target32.exe"), os.path.join(MOCK_DIR, "inject_test.exe"),
         os.path.join(RELEASE, "JyuHideHook.dll")),
    64: (os.path.join(MOCK_DIR, "target64.exe"), os.path.join(MOCK_DIR, "inject_test64.exe"),
         os.path.join(RELEASE, "JyuHideHook64.dll")),
}
GREEN_VISIBLE_MIN = 0.70   # 教师端能看到靶窗口：绿色占比下限
GREEN_HIDDEN_MAX = 0.05    # 教师端看不到：绿色占比上限
BLACK_HIDDEN_MIN = 0.90    # 屏蔽生效：近黑占比下限


def place(hwnd, x, y, w, h):
    return bool(_MoveWindow(wt.HWND(hwnd), x, y, w, h, True))


def raise_targets(*hwnds):
    """【已停用】实测该调用会使靶窗口矩形退化/句柄失效（OpenProcess 87），
    故改为「遮挡识别 + 多帧采样」策略，不再主动争夺 z-order。保留仅作排错记录。"""
    for hwnd in hwnds:
        _SetWindowPos(wt.HWND(hwnd), HWND_TOPMOST, 0, 0, 0, 0,
                      SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)


def wait_window(keyword, timeout=12.0):
    end = time.time() + timeout
    while time.time() < end:
        hwnd = mt.find_window(keyword)
        if hwnd:
            return hwnd
        time.sleep(0.2)
    return None


def inject_set(bits, hwnd, affinity):
    """等价 Alt+H 链：向目标进程注入 DLL 并调用 RemoteSetAffinity"""
    inj, dll = TOOLS[bits][1], TOOLS[bits][2]
    cmd = [inj, str(mt.win_pid(hwnd)), dll, str(hwnd), str(affinity)]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return {"cmd": " ".join(cmd), "rc": r.returncode,
            "stdout": (r.stdout or "").strip(), "stderr": (r.stderr or "").strip()}


def region_stats(sct, hwnd, tag):
    """截取窗口客户区并统计 绿色/近黑/近白 占比，输出分类"""
    rect = mt.win_rect(hwnd)
    # 窗口被最小化/销毁时 GetWindowRect 可能返回退化矩形，标为无效帧而非抛异常
    if not rect or rect[2] - rect[0] < 60 or rect[3] - rect[1] < 60:
        return {"green": -1, "black": -1, "white": -1, "mean": -1,
                "class": "invalid", "rect": rect, "wda": mt.wda_get(hwnd)}
    screen = mt.grab(sct)
    mon = sct.monitors[0]
    # 内缩去掉标题栏与边框，只留纯色客户区
    left, top, right, bottom = rect[0] + 10, rect[1] + 34, rect[2] - 10, rect[3] - 10
    left, top = max(left, mon["left"]), max(top, mon["top"])
    right, bottom = min(right, mon["left"] + mon["width"]), min(bottom, mon["top"] + mon["height"])
    if right <= left or bottom <= top:
        return {"green": -1, "black": -1, "white": -1, "mean": -1,
                "class": "invalid", "rect": rect, "wda": mt.wda_get(hwnd)}
    region = screen.crop((left - mon["left"], top - mon["top"],
                          right - mon["left"], bottom - mon["top"]))
    stamp = datetime.now().strftime("%H%M%S")
    region.save(os.path.join(OUT, f"{tag}_{stamp}_region.png"))

    rgb = region.convert("RGB")
    r, g, b = rgb.split()
    mask = ImageChops.multiply(ImageChops.multiply(
        r.point(lambda v: 255 if v < 80 else 0),
        g.point(lambda v: 255 if v > 180 else 0)),
        b.point(lambda v: 255 if v < 80 else 0))
    hm = mask.histogram()
    green = hm[255] / max(sum(hm), 1)

    gh = rgb.convert("L").histogram()
    total = max(sum(gh), 1)
    black = sum(gh[:16]) / total
    white = sum(gh[240:]) / total
    mean = sum(i * c for i, c in enumerate(gh)) / total

    if green >= GREEN_VISIBLE_MIN:
        cls = "visible"                       # 教师端看得到靶窗口内容
    elif green <= GREEN_HIDDEN_MAX and black >= BLACK_HIDDEN_MIN:
        cls = "hidden"                        # 屏蔽生效：抓屏变黑
    elif green <= GREEN_HIDDEN_MAX and white >= 0.60:
        cls = "occluded"                      # 被白色/浅色窗口遮挡，帧无效
    else:
        cls = "ambiguous"                     # 其它不确定状态，帧无效
    return {"green": round(green, 4), "black": round(black, 4),
            "white": round(white, 4), "mean": round(mean, 2), "class": cls,
            "rect": rect, "wda": mt.wda_get(hwnd)}


def frame(sct, ha, hb, label, frames):
    # 每帧重新固定位置：实测窗口会被外力移动，不固定会使裁剪区域漂移
    place(ha, 200, 300, 600, 400)
    place(hb, 1000, 300, 600, 400)
    time.sleep(0.12)
    a, b = region_stats(sct, ha, label + "_A"), region_stats(sct, hb, label + "_B")
    row = {"label": label,
           "wda_A": mt.wda_get(ha), "wda_B": mt.wda_get(hb),
           "window_A": bool(_IsWindow(wt.HWND(ha))), "window_B": bool(_IsWindow(wt.HWND(hb))),
           "A": a, "B": b}
    frames.append(row)
    print(f"  [{label:<18}] WDA A={mt.WDA_NAME.get(row['wda_A'], row['wda_A'])} "
          f"B={mt.WDA_NAME.get(row['wda_B'], row['wda_B'])} | "
          f"A: 绿={a['green']} 黑={a['black']} -> {a['class']:<9} | "
          f"B: 绿={b['green']} 黑={b['black']} -> {b['class']}"
          + ("" if row["window_A"] and row["window_B"] else "  [窗口句柄异常]"))
    return row


def effective(rows, side, expect):
    """返回该侧有效帧(排除污染/不确定帧)是否满足期望分类"""
    valid = [r for r in rows if r[side]["class"] in ("visible", "hidden")]
    return valid, bool(valid) and all(r[side]["class"] == expect for r in valid)


def main():
    for bits, (exe, inj, dll) in TOOLS.items():
        for f in (exe, inj, dll):
            if not os.path.exists(f):
                print(f"缺少文件({bits}位): {f}")
                return 2

    procs, frames, injects = [], [], []
    try:
        print("=== 0. 环境准备：启动两个互不重叠的靶窗口 ===")
        procs += [subprocess.Popen([TOOLS[32][0], TITLE_A], cwd=MOCK_DIR),
                  subprocess.Popen([TOOLS[64][0], TITLE_B], cwd=MOCK_DIR)]
        ha, hb = wait_window(TITLE_A), wait_window(TITLE_B)
        if not ha or not hb:
            print(f"靶窗口未出现: A={ha} B={hb}")
            return 2
        # 2880x1800 屏幕：A 放左侧，B 放右侧，各 600x400，完全不重叠
        place(ha, 200, 300, 600, 400)
        place(hb, 1000, 300, 600, 400)
        time.sleep(0.8)
        ra, rb = mt.win_rect(ha), mt.win_rect(hb)
        overlap = not (ra[2] <= rb[0] or rb[2] <= ra[0] or ra[3] <= rb[1] or rb[3] <= ra[1])
        print(f"  A: {mt.win_text(ha)} hwnd=0x{ha:X} pid={mt.win_pid(ha)} rect={ra}")
        print(f"  B: {mt.win_text(hb)} hwnd=0x{hb:X} pid={mt.win_pid(hb)} rect={rb}")
        print(f"  窗口重叠: {overlap}  (要求 False)")
        if overlap:
            print("摆位失败，无法做选择性判据")
            return 2

        import mss
        with mss.MSS() as sct:
            print("\n=== 1. 基线：两窗口均未屏蔽，教师端应都能看到 ===")
            base = frame(sct, ha, hb, "01_baseline", frames)

            print("\n=== 2. 只屏蔽 A（32 位注入链）===")
            injects.append(inject_set(32, ha, mt.WDA_MONITOR))
            print("  " + injects[-1]["stdout"].replace("\n", "\n  "))
            time.sleep(0.8)
            shield_a = []
            for i in range(10):
                shield_a.append(frame(sct, ha, hb, f"02_shield_A_{i:02d}", frames))
                time.sleep(0.35)

            print("\n=== 3. 恢复 A，验证可逆 ===")
            injects.append(inject_set(32, ha, mt.WDA_NONE))
            time.sleep(0.6)
            restore_a = [frame(sct, ha, hb, f"03_restore_A_{i}", frames) for i in range(2)]

            print("\n=== 4. 反向对照：只屏蔽 B（64 位注入链）===")
            injects.append(inject_set(64, hb, mt.WDA_MONITOR))
            print("  " + injects[-1]["stdout"].replace("\n", "\n  "))
            time.sleep(0.8)
            shield_b = []
            for i in range(10):
                shield_b.append(frame(sct, ha, hb, f"04_shield_B_{i:02d}", frames))
                time.sleep(0.35)

            print("\n=== 5. 恢复 B ===")
            injects.append(inject_set(64, hb, mt.WDA_NONE))
            time.sleep(0.6)
            restore_b = [frame(sct, ha, hb, f"05_restore_B_{i}", frames) for i in range(2)]

        va_h, ok_a_hidden = effective(shield_a, "A", "hidden")
        va_v, ok_b_visible = effective(shield_a, "B", "visible")
        vb_h, ok_b_hidden = effective(shield_b, "B", "hidden")
        vb_v, ok_a_visible = effective(shield_b, "A", "visible")
        ra_v, ok_a_restore = effective(restore_a, "A", "visible")
        rb_v, ok_b_restore = effective(restore_b, "B", "visible")
        polluted = sum(1 for r in frames for s in ("A", "B") if r[s]["class"] == "occluded")
        ambiguous = sum(1 for r in frames for s in ("A", "B") if r[s]["class"] == "ambiguous")
        invalid = sum(1 for r in frames for s in ("A", "B") if r[s]["class"] == "invalid")

        checks = {
            "基线两窗口 WDA_NONE": base["wda_A"] == 0 and base["wda_B"] == 0,
            "基线两窗口可见": base["A"]["class"] == "visible" and base["B"]["class"] == "visible",
            "屏蔽A后 A=WDA_MONITOR": all(r["wda_A"] == 1 for r in shield_a),
            "屏蔽A后 B 不受影响(WDA_NONE)": all(r["wda_B"] == 0 for r in shield_a),
            "屏蔽A后 教师端看不到A": ok_a_hidden and len(va_h) >= 1,
            "屏蔽A后 教师端仍能看到B": ok_b_visible and len(va_v) >= 3,
            "恢复A后 WDA_NONE": all(r["wda_A"] == 0 for r in restore_a),
            "恢复A后 教师端重新看到A": ok_a_restore,
            "屏蔽B后 B=WDA_MONITOR": all(r["wda_B"] == 1 for r in shield_b),
            "屏蔽B后 A 不受影响(WDA_NONE)": all(r["wda_A"] == 0 for r in shield_b),
            "屏蔽B后 教师端看不到B": ok_b_hidden and len(vb_h) >= 1,
            "屏蔽B后 教师端仍能看到A": ok_a_visible and len(vb_v) >= 3,
            "恢复B后 WDA_NONE": all(r["wda_B"] == 0 for r in restore_b),
            "恢复B后 教师端重新看到B": ok_b_restore,
            "注入器调用均成功": all(i["rc"] == 0 for i in injects),
        }
        passed = all(checks.values())
        result = {
            "passed": passed, "function": "对极域屏蔽特定窗口(防屏录/反监视)",
            "criteria": {"green_visible_min": GREEN_VISIBLE_MIN,
                         "green_hidden_max": GREEN_HIDDEN_MAX,
                         "black_hidden_min": BLACK_HIDDEN_MIN,
                         "note": "occluded/ambiguous 帧为其它窗口遮挡污染，不计入判据"},
            "windows": {"A": {"title": TITLE_A, "hwnd": ha, "pid": mt.win_pid(ha), "bits": 32},
                        "B": {"title": TITLE_B, "hwnd": hb, "pid": mt.win_pid(hb), "bits": 64}},
            "checks": checks, "frames": frames, "injects": injects,
            "polluted_frames": polluted, "ambiguous_frames": ambiguous,
            "invalid_frames": invalid,
            "valid_frame_counts": {"shield_A_hidden": len(va_h), "shield_A_B_visible": len(va_v),
                                   "shield_B_hidden": len(vb_h), "shield_B_A_visible": len(vb_v)},
            "out": OUT, "time": datetime.now().isoformat(timespec="seconds"),
        }
        with open(os.path.join(OUT, "result.json"), "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)

        print("\n=== 判据汇总 ===")
        for k, v in checks.items():
            print(f"  [{'PASS' if v else 'FAIL'}] {k}")
        print(f"\n遮挡污染帧(occluded)={polluted}  不确定帧(ambiguous)={ambiguous}  "
              f"无效帧(invalid)={invalid}  （均已从判据中排除）")
        print(f"结论: {'通过：指定窗口被屏蔽、其它窗口不受影响，功能具备选择性且可逆' if passed else '未通过：存在失败判据'}")
        print(f"截图与结果: {OUT}")
        return 0 if passed else 1
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
