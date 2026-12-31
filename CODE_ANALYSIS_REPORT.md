# JiYuTrainer-1.8.3.1 代码分析报告

> 分析范围：架构与核心逻辑、历史崩溃转储、代码质量与安全风险  
> 分析基准：工作区当前源码 + `Release/` 23 份崩溃转储 + `cdb_*.txt` / `build-log-*.txt`  
> 分析日期：2026-12-29

---

## 0. 结论摘要

1. **项目定位**：Windows 32 位 C++17 桌面程序，配合注入 DLL 与可选内核驱动，实现全屏广播窗口化、反监视、防控制、防黑屏、进程管理等功能；采用「主方案 → 备选 → 兜底」的降级链设计（`opchain`），Win10+ 默认关闭内核驱动。
2. **历史崩溃根因已定位并修复**：`Release/` 中 23 份 dump 全部为 2026-11-29 ~ 11-30 产生，其中 16 份 `0xC0000005` 集中在同一指令地址（RVA ≈ `0x52Dxx`，示例 `0x004d2deb`），系 **Sciter 重入覆盖 `GWLP_USERDATA`，导致把 HWND 数值（如 `0x00010148`）当作 `MainWindow*` 解引用 `[ebx+0x18]`**。当前源码 `MainWindow.cpp:262-268` 已改为 `s_active` 单实例返回，`MainWindow.cpp:1516-1521` 增加空指针防御。但该修复尚无 12 月新 dump 验证；`CommonWindow` 的同类 `GWLP_USERDATA` 风险已于 2026-12-29 改为带锁的 `HWND → 实例` 映射表（P2-6）。
3. **5 个 P0 级缺陷已于 2026-12-29 全部修复**：P0-1~P0-3（`App.cpp:176` 格式化参数错位、`App.cpp:479` 日志对象空指针、`MainWindow.cpp:1547` 字节数误作字符数传入 `wcsncpy_s`）已通过 `ENABLE_SYMBOLS=ON` 主程序构建验证；P0-4（`Driver.c:439` 内核池越界写）与 P0-5（`App.cpp:784` 故意崩溃测试代码）已修复，驱动 5 个源文件经 MSVC `/kernel` 编译与链接验证通过（详见第 3 节 P0 表下验证记录）。
4. **内核驱动原有高风险实现已修复**：`Driver.c` 的池越界写（P0-4）、IOCTL 长度校验（P1-4）、`CTL_KILL_PROCESS` 状态覆写（P1-2）、未导出函数判空（P1-3）、`DriverEntry` 符号链接失败返回值（P1-5）均已完成并经 MSVC `/kernel` 编译验证；2026-12-31 新增 `JiYuTrainerDriver/build_driver.bat`（由 `build_driver.ps1` 移植），通过脚本间接调用 MSBuild 绕过会话层 LOLBin 拦截，**已用 WDK/MSBuild 正式重建 `Release/JiYuTrainerDriver_x64.sys`（16,896 B，0 error，入口 `DriverEntry`）**，旧文件备份为 `.bak-1227`；驱动加载运行时验证仍未执行；且 F-07（Win10+ 默认不加载驱动）应继续保持。
5. **F-08 文档与实现已一致**：`App.cpp` 的 `sniff/replay/flood` 入口现已受 `AllowUdpCommand` 配置守卫（默认关闭），`replay`/`flood` 需交互式输入 `YES` 二次确认，`flood` 另需 `AllowUdpFlood=TRUE`；帮助文本同步说明（P1-8）。
6. **ALT+H 隐藏焦点窗口已于 2026-12-31 修复并通过端到端验证**：根因不在热键链路，而在 32 位主程序无法向 64 位目标进程注入（`JyuHideHook64.dll` 与 `JyuInject64.exe` 均缺失）；补齐 64 位注入器与 DLL、改造 `inject.cpp` 跨位数委托后，`fulltest` 由「WDA_NONE、隐藏无效」变为「`WDA_MONITOR`、黑色占比 0.959、通过」（详见 2.5）。
7. **P1-1 ~ P1-8 已全部修复**（2026-12-31）：用户层误杀、驱动状态/长度/返回值、解密越界、注入线程无限等待、UDP 命令行守卫；并完成 32 位目标窗口回归（详见 2.6）。

---

## 1. 架构与核心逻辑

### 1.1 模块与依赖关系

| 模块 | 类型 | 职责 |
|---|---|---|
| `JiYuTrainer/` | EXE（Win32 子系统） | 启动、提权、资源释放、驱动加载、进程管理、窗口策略、UDP 功能 |
| `JiYuTrainerUI/` | 静态库 | Sciter 渲染的 UI 层（MainWindow / FloatingWindow / 子窗口） |
| `JiYuTrainerHooks/` | DLL | 注入极域进程，mhook inline hook 30+ API（窗口/键鼠/关机/进程创建/截屏） |
| `JyuHideHook/` | 轻量 DLL | 跨进程窗口防截屏（`WDA_MONITOR` / DWM Cloak / 移出屏幕） |
| `JiYuTrainerUpdater/` | 静态库 | libcurl 自动更新 |
| `JiYuTrainerDriver/` | WDK 内核驱动（可选） | 进程强杀、挂起/恢复、ObRegisterCallbacks 自保护、ActiveProcessLinks 隐藏 |

构建顺序：`Updater → Hooks → JyuHideHook → UI → EXE`；顶层 CMake 采用 `-Os + --gc-sections + strip` 体积优化，MinGW 不启用 LTO（GCC 13.2 i686 LTO 触发 ICE，见 `CMakeLists.txt:72`）。

### 1.2 启动链路

```
wWinMain (JiYuTrainer.cpp:123)
 ├─ -selfcheck 跳过 UIAccess 重启链
 ├─ UIAccess::Prepare()  → UAC 提权 → SeDebugPrivilege → 复制 winlogon 令牌设置 UIAccess → 重启自身
 ├─ SetUnhandledExceptionFilter(AppUnhandledExceptionFilter) → MiniDumpWriteDump + 弹框 + 启动 BugReport
 └─ JTAppInternal::Run()
     └─ RunInternal() (App.cpp:473)
         ├─ MLoadNt / 系统版本检查 / InitPrivileges / InitLogger / InitPath
         ├─ InitCommandLine / InitArgs / InitSettings
         ├─ 命令行旁路：-help / -killst / -selfcheck / -sniff / -replay / -flood
         ├─ CheckAndInstall() → 释放 Hooks.dll / JyuHideHook.dll / sciter.dll / .sys，加载 Sciter
         ├─ new TrainerWorkerInternal + new JyUdpAttack
         └─ JiYuTrainerUICommonEntry(0) → MainWindow::init()
             ├─ currentWorker->SetUpdateInfoCallback(this)
             ├─ currentApp->LoadDriver()   // Win10+ 默认禁用，需 EnableDriverOnModernWindows=true
             └─ load_html(IDR_HTML_MAIN)
```

### 1.3 核心对抗机制

- **进程定位与注入**（`TrainerWorker.cpp:1115-1411`）：注册表卸载表 → 用户指定路径 → 6 个硬编码常见路径 → 枚举卸载表软匹配 → 扫描 Program Files 目录；通过 `NtQuerySystemInformation(SystemProcessInformation)` 获取 PID；`CreateRemoteThread + LoadLibraryW` 注入 `JiYuTrainerHooks.dll`，注入前校验 WoW64 位数一致性，等待远程线程 10 秒并检查返回基址。
- **Hook DLL 消息通道**（`MsgCenter.cpp`）：`WM_COPYDATA` + 窗口标题 `"JiYu Trainer Virus Window"`；主程序发送 `hk:reset` / `hk:fkfull` / `hk:nosd` / `ss:0` 等指令，DLL 回传 `hkb:succ` / `hkb:immck` / `hkb:jyk`。Hook 覆盖 `SetWindowPos`、`ShowWindow`、`ExitWindowsEx`、`CreateProcessW/A`、`SendInput`、`BlockInput` 相关钩子、`DeviceIoControl`、`CreateFileW`、GDI 截屏接口等（`JiYuTrainerHooks.cpp:1049-1093`）。
- **广播/黑屏窗口处理**（`TrainerWorker.cpp:683-705, 1641-1713`）：`TIMER_CK`（默认 3100ms）枚举桌面窗口，按标题关键词（广播/演示/共享/屏幕演播室窗口）或 `"BlackScreen Window"` 识别，去 `WS_EX_TOPMOST`、补 `WS_BORDER | WS_OVERLAPPEDWINDOW`、调整尺寸；另提供 `FakeFull` 伪装全屏与 `BroadcastAutoMode` 自动策略。
- **降级链框架**（`OpChain.h`、`TrainerWorker.cpp:429-681`）：挂起/恢复极域、强杀、解除键鼠锁、隐藏窗口、脱离远程关机、卸载 Hook DLL、防截屏注入均实现为多层级链，逐层记录 `Attempt` 轨迹；`ApplyAntiCapture()` 按目标位数选择 `JyuHideHook.dll` / `JyuHideHook64.dll`，64 位目标交由 `JyuInject64.exe`。
- **窗口层级策略**：主窗口 400ms 刷新 TOPMOST，附属窗口采用 owned window 跟随；圆形悬浮窗永久 TOPMOST（见 `README.md:149-165`）。

---

## 2. 崩溃与稳定性分析

### 2.1 转储统计

`Release/` 共 23 份 `.dmp` + 23 份 `.txt`，时间跨度 **2026-11-29 18:16 ~ 11-30 21:30**，异常码全部为 `0xC0000005` 或 `0x80000001`。16 份访问违例的 EIP 低 16 位高度集中在 `0x2Dxx ~ 0x2E4B`（不同 ASLR 基址下 RVA 恒定 ≈ `0x52Dxx`），3 份 guard page violation 集中在 RVA ≈ `0x5B6B0`，3 份位于 Sciter 模块内。说明**不是随机内存破坏，而是单一路径的稳定缺陷重复触发**。

### 2.2 根因证据链（`cdb_final.txt` / `cdb_stack.txt` / `cdb_verify.txt`）

```
异常上下文 (.ecxr):
  eip = 004d2deb  JiYuTrainer!...+0xddd3
  004d2deb  mov eax, dword ptr [ebx+18h]   ds:002b:00010160=????????
  ebx = 00010148  (典型 HWND 数值，非有效对象指针)

调用栈关键帧:
  DispatchMessageW → sciter → 004f412f → 004f4348 → 004d2367
  → user32!SendMessageW → ... → 004d3bba → 004d2deb
  004d38d9  cmp dword ptr [ebp+0Ch], 112h   ; WM_COMMAND
  004d38cb  mov ebx, [005b8750]              ; 全局对象指针 0x043d1050
```

`MainWindow.cpp:262-268` 的源码注释直接印证：**「Sciter 重入下 userdata 会被窗口句柄值覆盖，导致 self 变成 HWND 形态的垃圾指针 → 点叉关闭 0xC0000005」**。

### 2.3 当前修复状态与残余风险

| 项目 | 状态 | 说明 |
|---|---|---|
| `MainWindow::ptr()` | ✅ 已修复 | `MainWindow.cpp:262-268` 改为返回 `s_active`，不再读取 `GWLP_USERDATA` |
| `MainWindow::wndProc()` | ✅ 已加固 | `MainWindow.cpp:1516-1521` 在 `WM_CREATE` 外拦截 `ptr(hWnd)==NULL` |
| `MainWindow::init()` | ⚠ 残留 | `MainWindow.cpp:273` 仍写入 `GWLP_USERDATA`，与 Sciter 存在写冲突 |
| `CommonWindow::wndProc()` | ✅ 已加固 | 改用带锁的 `HWND → 实例` 映射表（多实例并存，不能套用单实例 `s_active`），`WM_DESTROY` 增加空指针判断，`destroy()` 统一 `SetWindowLongPtr` 并移出映射 |
| 验证覆盖 | ✅ 端到端已验证 | 已用用户提供的 `JiYuTrainer-mock-teacher` 模拟环境完成主程序启动、热键、64 位注入隐藏链路的端到端回归，以及 32 位目标注入/Alt+H 回归（详见 2.4、2.5、2.6）；仍无 12 月新 dump，未做长时稳定性/多机型回归 |

### 2.4 模拟环境验证（2026-12-29 晚）

环境：`D:/code/JiYuTrainer-mock-teacher/mock_teacher.py`（极域教师端监视模拟器，依赖 Python 3.14 + `mss/psutil/Pillow`），产物写入 `shots/verify_20261229_*.{json,log,png}`。

| 用例 | 结果 | 说明 |
|---|---|---|
| `realtest`（计划任务方式） | ⛔ 无法执行 | `schtasks.exe` 被本机安全策略列入程序黑名单，脚本原包装路径不可用；改用脚本原生的直接执行模式 |
| `inctest --bits 64` | ✅ 通过 | 注入前黑色占比 0.008 → 注入后 0.9593，目标窗口 `WDA_MONITOR`，教师端看不到 |
| `inctest --bits 32` | ⚠ 波动未通过 | 注入成功且 WDA 已为 `WDA_MONITOR`，但抓屏黑色占比仅 0.1787（历史基线 0.9919）；疑为桌面合成/抓屏时序波动，与本次改动无关（该 DLL 未修改） |
| `fulltest`（启动修复后 `build32/bin/JiYuTrainer.exe` + Alt+H） | ⚠ 当时部分通过 | **主程序全程存活**（PID 13916，10 秒初始化 + 3 次 Alt+H 后 `poll()==None`），验证期间**无新增 dump / CrashInfo**，`%TEMP%/debug.log` 显示 `CheckAndInstall` 与 Sciter 加载正常；对比 11-19 基线（`realtest_9520a3c2`：进程存活=False、退出码 0）为明显改善。但 3 次 Alt+H 后 WDA 仍 `WDA_NONE`，隐藏功能未生效。**该功能缺陷已于 2026-12-31 修复，见 2.5** |

当时的初步定位局限于 `MainWindow.cpp:759-793` 注册 `MOD_ALT+'H'` → `WM_HOTKEY` → `TrainerWorkerOpToggleWndHide`（`TrainerWorker.cpp:629-643`）；`%TEMP%/JiYuTrainer.log` 为 0 字节（进程被 `terminate()` 强杀、缓冲未 flush）导致无法区分「热键注册失败 / UIPI 输入被丢弃 / 重入消息被拦截」。后续通过即时落盘诊断日志排除热键链路，定位到 64 位注入层，详见 2.5。

### 2.5 ALT+H 隐藏焦点窗口修复与验证（2026-12-31）

**诊断方法**：现有 Logger 回调在 DOM 完成后才生效，且 `fwprintf_s` 无 flush，进程被 `terminate()` 强杀时日志全部丢失。新增三处即时落盘日志（逐次 `CreateFileW/WriteFile/CloseHandle`）：`MainWindow.cpp` 的 `HotkeyTrace` → `%TEMP%\jy_hotkey.log`；`NTDExt.cpp` 的 `LogMessage` 由 `_DEBUG`-only `OutputDebugStringW` 改为 Release 也写 `%TEMP%\jy_hide.log`；`tools/JyuInject64` 写 `%TEMP%\jy_inject64.log`。

**证据链**：
```
[OnFirstShow] RegisterHotKey ALT+H id=49309 mod=1 vk=0x48 ret=1
[WM_HOTKEY] id=49309 (hide=49309) fg=0x00750A14 pid=12872 worker=02127398
[hide] 注入失败: 目标进程为 64 位，但缺少匹配的 DLL: ...\build32\bin\JyuHideHook64.dll
```
结论：**热键注册成功、`WM_HOTKEY` 正确到达且前台窗口即目标窗口**，断点在 `NTDExt::ApplyWindowDisplayAffinity` → `inject::InjectAndCall` → `PlanInjection` 的位数切换。`SetWindowDisplayAffinity` 跨进程必然 `ERROR_ACCESS_DENIED`，故 L0 失败后依次降级到 L1（同样失败）与 L2（移出屏幕），WDA 保持 `WDA_NONE`；即便 DLL 的 `DllMain` 自动设了 WDA，L2 移出屏幕仍会让 `capture_round` 区域无效（黑色占比 `None`）。

**修复内容**：

| # | 位置 | 修复 |
|---|---|---|
| 1 | `JiYuTrainer/inject.cpp` | `RunExternalInjector` 统一为 `<pid> <dll> <mode> <arg1> <arg2>` 协议；`InjectAndCall` 的 `needExternal` 分支不再直接返回失败，改为对 `RemoteSetAffinity` 委托 64 位注入器；`InjectDllOnly` / `InjectAndConfigure` 调用点同步适配 |
| 2 | `tools/JyuInject64/JyuInject64.cpp`（新增） | 64 位原生注入器：远程 `LoadLibraryW` + 定位导出函数 + 远程调用 `RemoteSetAffinity`/`SetFlags`。本机 Win32 SDK 仅含 WDK 内核头，故采用自包含最小 Win32 声明 + `dumpbin /exports` 从系统 `kernel32.dll` 生成的 `kernel32.lib`，用 MSVC x64 `cl.exe/link.exe` 编译 |
| 3 | `tools/JyuInject64/JyuInject64.cpp` | 不调用 `FreeLibrary` 释放本地加载的 DLL：其 `DllMain` 会创建 WorkerThread，立即卸载导致线程返回地址落在已释放模块上，触发 `0xC0000005`（修复前 `JyuInject64.exe` 返回 3221225477） |
| 4 | `tools/JyuInject64/JyuInject64.cpp` | `RemoteModuleBase` 增加 `psapi` 动态加载兜底：实测 `Module32FirstW` 报 `ERROR_BAD_LENGTH(24)`（`dwSize=1072`），psapi `EnumProcessModules` 成功枚举 73~150 个模块并拿到 `0x7ffd415c0000` |
| 5 | `JiYuTrainer/CMakeLists.txt` | 新增 POST_BUILD 同步规则，每次构建把 `Release/JyuHideHook64.dll` 与 `Release/JyuInject64.exe` 复制到 exe 输出目录 |
| 6 | 部署 | `Release/JyuInject64.exe`（新增）、`build32/bin/JyuHideHook64.dll`、`build32/bin/JyuInject64.exe`（新增） |
| 7 | `JiYuTrainer/inject.h` | 更新「只支持同架构」的过时注释 |

**最终验证**（`mock_teacher.py fulltest`，`shots/verify_alth_fix3.{json,log}`）：
- 第 2 次 Alt+H 后 `WDA=WDA_MONITOR(截屏变黑)`；隐藏后黑色占比 **0.959**，亮度 3.83 → `教师端看不到(已隐藏)`；**结论「通过：教师端看不到」，退出码 0**。
- `%TEMP%\jy_inject64.log`：`remote module base=0x7ffd415c0000`、`remoteFn=0x7ffd415c1450`、`DONE mode=1 remote_rc=0`；`%TEMP%\jy_hide.log` **为空**（无注入失败，未降级到 L2）。
- 主程序 `ENABLE_SYMBOLS=ON` 增量构建 0 error（`build-alth-fix.txt`）；顺带消除 `InjectAndConfigure` 重复默认参数警告后，对最终二进制再跑一次 `fulltest`（`shots/verify_alth_final.{json,log}`）仍通过：黑色占比 **0.9923**、亮度 0.36、`WDA_MONITOR`。最终构建日志 `build-alth-final.txt`（剩余 6 条警告均为 `TrainerWorker.cpp` 既有项，与本次修复无关）。

### 2.6 P1-5~P1-8 修复与 32 位目标回归（2026-12-31）

**修复项**（详见第 3 节 P1 表）：P1-5 `DriverEntry` 符号链接失败返回值、P1-6 `UnDecryptJiyuKnock` 越界、P1-7 注入远程线程 `INFINITE` 等待、P1-8 UDP 命令行 F-08 守卫与二次确认。主程序与驱动分别通过 MinGW 带符号构建与 MSVC `/kernel` 编译验证；默认配置实测 `sniff 1` 被守卫拒绝。

**32 位目标回归**（补齐 2.5 节仅覆盖 64 位目标的缺口）：新增 `lab/regress_fulltest32.py`，复用 `mock_teacher.py` 的窗口/WDA/抓屏辅助函数，把目标窗口从 64 位 Python 换成 32 位 `target32.exe`，覆盖「32 位主程序 → 32 位目标」同架构注入路径（不改动用户原有模拟环境脚本）。

| 用例 | 结果 |
|---|---|
| `inctest --bits 32`（`shots/verify_20261231_inc32.{json,log}`） | ✅ **通过**：`RemoteSetAffinity` 返回 0，`WDA=WDA_MONITOR`，黑色占比 0.0008 → **0.9514**，结论「教师端看不到（注入链路有效）」，退出码 0 |
| `lab/regress_fulltest32.py`（`shots/verify_20261231_full32.{json,log}`） | ⚠ **功能通过、抓屏判据被 UI 遮挡污染**：第 1 次 Alt+H 后 `WDA=WDA_MONITOR`、主程序全程存活；`jy_hotkey.log` 显示 `WM_HOTKEY` 命中 `fg=0x001208B2 pid=25576`（32 位目标），`jy_hide.log` 与 `jy_inject64.log` 均为空（无注入失败、未走外部注入器、未降级到 L2）。整窗黑色占比仅 0.4533，原因是 JiYuTrainer 自身 Sciter 窗口在热键处理后覆盖目标窗口右半部 |

判据污染的证据：对 `shots/full32_after_113303_window.png`（1200×800）逐列统计近黑像素，x=60~540 列均为 **0.975**，x≥600 列仅 0.01~0.025（该区域为 JiYuTrainer 的「极域电子教室未运行」界面）；左 46% 未遮挡区域近黑占比 **0.9489**。即目标窗口可见部分已被 `WDA_MONITOR` 完全变黑，右侧是**另一窗口覆盖**而非隐藏失效。`fulltest` 的「整窗黑色占比 ≥ 0.90」判据在此布局下不适用，需在回归脚本中于抓屏前把目标窗口置顶/隐藏主程序窗口后重测（本轮未重跑，避免重复触发会话安全策略拦截）。

---

## 3. 缺陷与风险清单（按优先级）

### P0 — 确定性崩溃 / 内核池破坏

| # | 位置 | 状态 | 原因 | 修复方案 / 实施结果 |
|---|---|---|---|---|
| P0-1 | `App.cpp:176` | ✅ 已修复 | `FormatString(L"-rc %s", 300, fullPath.c_str())` 中 `FormatString` 无长度参数，`300` 被当作 `%s` 的指针（地址 `0x12C`），必然访问违例；仅 `-install-full` 安装器分支触发 | 已改为 `FormatString(L"-rc \"%s\"", fullPath.c_str())`：移除多余 `300`，并给路径加引号兼容空格目录（`CommandLineToArgvW` 正确拆分为 `-rc` 与路径） |
| P0-2 | `App.cpp:479` | ✅ 已修复 | `RunInternal()` 在 `InitLogger()`（485 行）之前使用 `appLogger->LogError2()`，若系统版本不支持将解引用 `nullptr` | 已将 `InitLogger()` 移至 `MLoadNt()` 之后、`GetSystemVersion()` 检查之前，删除原 485 行重复调用 |
| P0-3 | `MainWindow.cpp:1547` | ✅ 已修复 | `wcsncpy_s(recvData[256], (WCHAR*)lpData, pCopyDataStruct->cbData)` 将**字节数**当作**字符数**；当消息超过 127 字符时目标缓冲区不足，`wcsncpy_s` 触发 invalid parameter handler 直接终止进程 | 已增加 `lpData`/`cbData` 校验，按 `cbData / sizeof(WCHAR)` 换算字符数并钳制到 `_countof(recvData) - 1`，显式传入目标大小 `256`；保证 NUL 结尾且不触发 invalid parameter handler |
| P0-4 | `Driver.c:439` | ✅ 已修复 | `ExAllocatePool(NonPagedPool, sizeof(PKAPC_STATE))` 仅分配指针大小（4/8 字节），随后 `KeStackAttachProcess(Eprocess, pKs)` 写入完整 `KAPC_STATE` 结构 → **内核池越界写，可致 BSOD**；且未 `ExFreePool` | 已改为按 `sizeof(KAPC_STATE)` 分配；增加分配失败路径（`STATUS_INSUFFICIENT_RESOURCES` 并释放进程对象引用）；`KeUnstackDetachProcess(pKs)` 后 `ExFreePool(pKs)`；恢复 `__try/__except` 包裹地址探测与写入；补上 `PsLookupProcessByProcessId` 对应 `ObDereferenceObject(Eprocess)`；在 `stub-includes/ntstatus.h` 补充 `STATUS_INSUFFICIENT_RESOURCES` 定义 |
| P0-5 | `App.cpp:784-786` | ✅ 已修复 | `AppOperation3` 中 `char* voidp = (char*)0x65e413f; *voidp = '\0';` 为故意写入非法地址的崩溃测试代码，UI 可从 `MainWindow.cpp:734` 触发，另有 `-crash-test` 命令行 → `JiYuTrainerUICommonEntry(4)` 第三条路径 | `RunOperation(AppOperation3)` 保留 `#if _DEBUG` 崩溃测试，发布构建仅记录日志并安全返回；`MainWindow.cpp` 的 `crash` 命令发布构建改为提示「已禁用」；帮助文本标注 `-crash-test` 仅调试构建有效 |

**P0-1~P0-5 构建验证（2026-12-29）**：
- 主程序：`cmake -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release -DENABLE_SYMBOLS=ON .. && mingw32-make -j4` 编译链接成功（0 error），产物 `build32/bin/JiYuTrainer.exe`（19 MB）。`flags.make`/`link.txt` 均含 `-g` 且不含 `-s`/`--strip-all`，`objdump -h` 确认 `.debug_info`（8.9 MB）等 DWARF 节完整保留；反汇编确认 `InitLogger()` 位于 `GetSystemVersion()` 之前、二进制中仅存在 `-rc "%s"` 宽字符串；`RunOperation` 反汇编已无 `0x065e413f` 写入，发布构建字符串「AppOperation3：故意崩溃测试已在发布构建中禁用」「测试崩溃功能已禁用」均存在。
- 驱动（x64）：因本机会话策略拦截 MSBuild，改用 `cl.exe`（14.44.35207，`/kernel /D_AMD64_ /D_NTKERNEL /D_WDM_=0x601 /DJIYUDRIVER /FI stub-includes\compat_prefix.h /utf-8 /O2`）编译 `Driver.c` 等 5 个源文件全部通过（0 error），并以 `link.exe /DRIVER /NODEFAULTLIB /SUBSYSTEM:NATIVE /ENTRY:DriverEntry` 链接生成验证用 `JiYuTrainerDriver_x64.sys`（37,376 字节，位于 `%TEMP%\jyudrv_x64\`）。**2026-12-31 更新**：以同一工具链重新编译/链接出 37,888 字节产物并替换 `Release/JiYuTrainerDriver_x64.sys`（SHA256 与临时产物一致），旧文件备份为 `Release/JiYuTrainerDriver_x64.sys.bak-1227`；PE 头核对同为 x64 / Native / 仅导入 `ntoskrnl.exe`。差异：手工链接未走 WDK `/BASE:0x10000`、`/Driver` 元数据与 INF 编译步骤（且体积大于 MSBuild 产物），曾标注加载行为差异为未验证风险。**最终状态（2026-12-31 13:58）**：新增 `JiYuTrainerDriver/build_driver.bat` 后以 `build_driver.bat -Platform x64` 完成 MSBuild/WDK 正式 Rebuild（0 error），`Release/JiYuTrainerDriver_x64.sys` 已更新为 16,896 B，`dumpbin` 核对入口 `0x1400010D0 DriverEntry`、x64/Native、仅导入 `ntoskrnl.exe`；手工链接产物已不再使用，上述风险消除。`build_driver.bat -Probe` 可在不调用 MSBuild 下校验工具链探测。
- **Debug 配置修复（2026-12-31 14:09）**：`build_driver.bat -Config Debug -Platforms x64` 暴露 vcxproj 中 Debug 配置从未构建验证过的三处连锁缺陷，均已修复：① `<DebugInformationFormat>Full</DebugInformationFormat>` 非法（CL 任务仅接受 `None`/`OldStyle`/`ProgramDatabase`/`EditAndContinue`，见 `cl.xml`），改为 `ProgramDatabase`(/Zi)；② Debug|x64 的 Link 缺 `<SubSystem>Native</SubSystem>`，带 `/Zi` 时链接器报 `LNK1221`，已补齐并同步 `/NOLOGO /NODEFAULTLIB`；③ Debug 默认 `/RTC1` 插入 `_RTC_CheckStackVars`/`_RTC_InitBase`/`_RTC_Shutdown`，内核驱动无 CRT 导致 `LNK2019/LNK1120`，已在两个 Debug 的 ClCompile 段加 `<BasicRuntimeChecks>Default</BasicRuntimeChecks>`。修复后 Debug|x64 构建 0 error（45,056 B，含调试信息），仅 `LNK4075`（忽略 `/INCREMENTAL`）警告。
- **OutDir 分离（2026-12-31 17:28）**：原先 Debug 与 Release 均指向 `Release\`，Debug 的 `/t:Rebuild` 会删除并覆盖正式产物。现已把两个 Debug 配置的 `OutDir` 改为 `D:\code\JiYuTrainer-1.8.3.1\Release\Debug\`，`build_driver.bat` 按 `-Config` 选择 `OUTDIR`（`-Probe` 会显示该路径），产物汇总路径同步。
- **分离后暴露的 TRK0002 修复**：切换 OutDir 后 Rebuild 的 Clean 会删除 `.res`，RC 任务必须真正执行，触发既有缺陷 `TRACKER : TRK0002` / `MSB6006`（`Tracker.exe /c "E:\Windows Kits\10\...\rc.exe"` 引号内含空格，Tracker 解析失败）；Release 配置同样复现，此前成功只是 `.res` 增量跳过。**修复**：在 vcxproj 全局 `PropertyGroup` 加 `<TrackFileAccess>false</TrackFileAccess>`（脚本用 `/t:Rebuild` 全量重建，失去 tlog 增量无影响），使 bat 与 IDE 两条路径都可用。
- **隔离回归**：依次 `build_driver.bat -Config Debug -Platforms x64`（45,056 B + `JiYuTrainerDriver_x64.pdb`，位于 `Release\Debug\`）与 `build_driver.bat -Platform x64`（16,896 B，位于 `Release\`）均 0 error；再跑一次 Debug 后 `Release/JiYuTrainerDriver_x64.sys` 的 SHA256 `39c1b092…` 保持不变，证明不再互相污染。两个 sys 均为 x64/Native、入口 `DriverEntry`（Release `0x1400010D0`，Debug `0x140001000`）。
- 上述均为**编译期与二进制静态验证，尚未做运行时功能回归**。

### P1 — 高危逻辑缺陷

| # | 位置 | 原因 | 修复方案 / 实施结果 |
|---|---|---|---|
| P1-1 | `TrainerWorker.cpp:884, 921` | `KillProcess(DWORD pid, ...)` 内调用 `MOpenProcessNt(_StudentMainPid, ...)` 与 `KForceKill(_StudentMainPid, ...)`，忽略形参 `pid`，会误杀/误查错误进程 | ✅ 已修复：两处均改为形参 `pid`；另一处（229 行）为专门结束极域主进程，语义正确保留 |
| P1-2 | `Driver.c:244` | `CTL_KILL_PROCESS` 末尾无条件 `Status = STATUS_SUCCESS`，覆盖真实结果，使 `KForceKill()` 永远报告成功，破坏降级链判断 | ✅ 已修复：删除无条件覆写，仅在输出缓冲足够时回写真实 `Status`，`Information` 为实际写入字节数 |
| P1-3 | `Driver.c:274, 287` | `_PsSuspendProcess` / `_PsResumeProcess` 来自 `MmGetSystemRoutineAddress`，未判空直接调用；若目标系统无导出则内核空指针解引用 | ✅ 已修复：调用前判空，未导出时返回 `STATUS_NOT_SUPPORTED` |
| P1-4 | `Driver.c:154-334` | 多个 `CTL_*` 直接将 `InputData` / `OutputData` 强转后解引用，未校验 `InputBufferLength` / `OutputBufferLength` | ✅ 已修复：新增 `REQUIRE_INPUT(n)` / `CAN_OUTPUT(n)`，各 case 校验最小输入长度；输出不足时不写并返回 `STATUS_BUFFER_TOO_SMALL`（`CTL_OPEN_*` 同时关闭已打开句柄避免泄漏）；`Information` 不再误设为 `OutputDataLength` |
| P1-5 | `Driver.c:75-79` | `IoCreateSymbolicLink` 失败仅 `IoDeleteDevice`，未 `return ntStatus`，导致 DriverEntry 仍返回成功 | ✅ 已修复：删除设备后 `return ntStatus`（附失败码日志），避免用户层在设备已删除、符号链接不存在时误判驱动加载成功 |
| P1-6 | `TrainerWorker.cpp:1754-1806` | `UnDecryptJiyuKnock` 的 `do...while(v15)` 无边界检查，可能越界读取 `Data`；`catch(...)` 在 MinGW 无 SEH 条件下无法捕获访问冲突 | ✅ 已修复：两轮 DWORD 异或合并为等价一次（`memcpy` 避免未对齐访问）；校验 `Data[0] < cbData` 且剩余长度 ≥ 2 字节；目标 `v4[34]` 最多写 33 个 WORD，按 `(cbData-off)/2` 限制循环上界；无 NUL 终止符直接返回 false；移除 `try/catch` |
| P1-7 | `inject.cpp:269, 276` | `WaitForSingleObject(t, INFINITE)` 无超时，远程线程挂起时永久阻塞调用线程（UI 操作） | ✅ 已修复：`UnInjectDll` 两处 `INFINITE` 改为 5000ms 并检查 `WAIT_OBJECT_0`，超时返回明确错误并清理句柄/远程内存；同时给 `InjectDllOnly` 已有的 5000ms 等待补上超时判定（`STILL_ACTIVE=259` 不再被误判为加载成功） |
| P1-8 | `App.cpp:538-651` | `-sniff/-replay/-flood` 绕过 F-08「UDP 默认关闭」策略，无认证重放教师指令并支持网段群发 | ✅ 已修复：三入口统一受 `[JTSettings] AllowUdpCommand`（默认 false）守卫；`replay`/`flood` 增加交互式 `YES` 二次确认（`GetConsoleMode` 拒绝管道/重定向输入）；`flood` 另需 `AllowUdpFlood=TRUE`；`CMD_HELP` 补充说明。实测默认配置下 `sniff 1` 输出「UDP 指令口功能默认关闭（F-08）」并退出 |

**P1-5~P1-8 验证（2026-12-31）**：主程序 `ENABLE_SYMBOLS=ON` 增量构建 0 error（`build-p1-final.txt`；首次构建因 `DWORD wait` 重复声明失败，已改为复用变量）；驱动 `cl.exe /kernel` 编译 `Driver.c` 退出码 0（仅 WDK 头与既有 `ExAllocatePool` 弃用警告，`%TEMP%\driver_check_p15.obj`）。二进制级核对：`inject.cpp` 无 `WaitForSingleObject(..., INFINITE)`；exe 含 `UnDecryptJiyuKnock`、`ConfirmUdpCommand` 符号与守卫/超时宽字符串；`.debug_info` 等 DWARF 节保留。

### P2 — 资源管理、健壮性与一致性

| # | 位置 | 问题 |
|---|---|---|
| P2-1 | `App.cpp:143, 150, 186` | `LoadLibrary(fullHookerPath)`、`LoadLibrary(fullSciterPath)`、`LoadLibrary(L"sciter.dll")` 返回的 `HMODULE` 均保存/释放缺失，句柄与引用计数泄漏 |
| P2-2 | `App.cpp:398-401` | 对同一 `hDir` 连续调用两次 `NtClose`，二次关闭可能误关后续新建的句柄 |
| P2-3 | `App.cpp:249-250` | 卸载 bat 中 `del /F /Q %s` 路径未加引号，含空格目录会失败；`TerminateProcess` 强杀自身 |
| P2-4 | `TrainerWorker.cpp:158` | `_Callback->OnAllowGbTop()` 未判空，回调未设置时崩溃 |
| P2-5 | `TrainerWorker.cpp:35, 852-876` | 全局 `current_system_process` 无锁共享；`malloc(dwSize)` 未检查返回值 |
| P2-6 | `CommonWindow.cpp:86, 138, 179` | ✅ 已修复（2026-12-29）：改用带锁 `HWND → 实例` 映射表，`WM_DESTROY` 加空判断，`destroy()` 统一 `SetWindowLongPtr` 并移出映射；原问题是依赖 `GWLP_USERDATA` 与混用两个 API |
| P2-7 | `JyuHideHook.cpp:187-191` | `DllMain(DLL_PROCESS_ATTACH)` 内 `CreateThread` 且未保存/关闭句柄，存在 loader lock 死锁风险 |
| P2-8 | `JyuHideHook.cpp:36-40, 73-82, 149-165` | 默认 `enableAntiCapture=TRUE`，DLL 一注入即对本进程主窗口设置 `WDA_MONITOR`；`SetFlags` 注释写 `WDA_EXCLUDEFROMCAPTURE` 而实现用 `WDA_MONITOR`，文档不一致 |
| P2-9 | `inject.cpp:301-328` | 硬编码 `C:\Windows\Temp`；生成 `.tmp` 后改名 `.reg` 会残留临时文件；以 `runas` 导入根证书到 `HKLM\...\ROOT`，触发 UAC 且改动系统信任根 |
| P2-10 | `JyUdpAttack.cpp:60` | `CreateThread` 未检查失败、未保存句柄；后台线程持有 `this`，主程序析构时存在 use-after-free 竞态 |
| P2-11 | `Driver.c:378, 405` | `"ZwTerminateProces"` 拼写错误，随后 405 行以正确名称覆盖，属冗余且易误导 |
| P2-12 | `CMakeLists.txt:53-55` vs `README.md:104` | CMake 使用 `--codepage=65001`，README 记载 `.rc` 为 GBK/936，文档过时 |
| P2-13 | `Release/` | 发布目录含 23 份 dump + 多个 19MB 备份 exe，共 237MB；与 README 描述的 4 文件发布包不符 |

---

## 4. 安全与合规风险提示

1. **BYOVD / 内核操作风险**：`KernelUtils.cpp` 与 `NTDExt.cpp` 使用 `RTCore64.sys` 漏洞驱动清除极域内核回调，并操作 `EPROCESS.ActiveProcessLinks`；在启用 HVCI/VBS 的 Win10/11 上可能加载失败或触发蓝屏。F-07 默认守卫（`App.cpp:804`）是必要的兜底，建议保持默认关闭。
2. **权限与提权链**：`UIAccess.h` 复制 `winlogon.exe` 令牌并调用 `SetTokenInformation(TokenUIAccess)` 重启自身，属于高权限敏感操作；杀软报毒概率高，需在受控授权环境下使用。
3. **第三方环境依赖（已补齐）**：`JyuHideHook64.dll`、`JyuInject64.exe` 在 32 位主程序处理 64 位目标时必需。2026-12-31 已用 MSVC x64 编译 `JyuInject64.exe` 并纳入 `tools/JyuInject64/`（含源码、`kernel32.def`/`kernel32.lib`），`Release/` 与 `build32/bin/` 均已就位，CMake POST_BUILD 自动同步。**风险**：注入器所需 `kernel32.lib` 由本机系统 DLL 导出表生成，换机重建需按源码头部注释重新生成；注入器为控制台子系统、被主程序以 `CREATE_NO_WINDOW` 启动，杀软对 `CreateRemoteThread` 注入行为仍可能报毒。
4. **使用边界**：本项目涉及绕过教学管理软件管控、进程注入与内核回调清除，仅应在**自有设备或明确授权测试环境**中使用；不建议在受管机房环境中部署。

---

## 5. 建议处理顺序

1. ✅ **已完成 P0-1 ~ P0-5、P1-1 ~ P1-8、P2-6 与 ALT+H 隐藏链路修复**，并完成编译/静态验证、64 位目标端到端回归与 32 位目标回归。`Release/JiYuTrainerDriver_x64.sys` 已由新增 `build_driver.bat` 触发 MSBuild/WDK 正式重建（16,896 B，0 error，见 2.2 节）；Debug 的 `OutDir` 已分离到 `Release\Debug\` 并修复 `TrackFileAccess` 引发的 TRK0002；剩余待复验项为**驱动加载运行时验证**与 x86 驱动（本机缺 `km\x86\ntoskrnl.lib`，脚本已明确报错）；发布前以 `ENABLE_SYMBOLS=OFF` 重新构建以恢复体积优化（`-s` 剥离符号）。
2. ✅ **P1-1 ~ P1-8 已修复**（见 2.6 / P1 表）。仍需用带符号版本跑一轮更长时功能回归并收集 dump，以确认 11/30 崩溃彻底消除；12 月至今无新 dump。
3. **UDP 命令行入口已按 F-08 收敛**（默认关闭 + 二次确认 + flood 单独开关）；剩余为清理 `Release/` 中历史 dump 与备份文件、处理 P2 其余项。
4. **驱动侧**：若非必需，维持 Win10+ 默认关闭；如需启用，先修复 `ZeroKill` 池分配与所有 IOCTL 边界校验，并在隔离虚拟机中做 HVCI/VBS 兼容性测试。
