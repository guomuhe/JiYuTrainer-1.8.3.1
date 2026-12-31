# JiYuTrainer v1.8.3.6 产物说明

本文件说明本次发布的产物构成、构建方式与验证结论。发布分支：`1.8.3.6-86位`（x86 主程序 + x64 驱动）与 `1.8.3.6-64位`。

## 一、产物清单（`Release/`）

| 文件 | 架构 | 大小 (B) | 说明 |
|---|---|---|---|
| `JiYuTrainer.exe` | x86 (32-bit) | 7,613,440 | 主程序，`ENABLE_SYMBOLS=OFF` 发布构建（`-Os` + `--gc-sections` + `-s`），已剥离 DWARF |
| `JiYuTrainerHooks.dll` | x86 | 812,032 | 注入钩子 DLL，随主程序同批构建 |
| `JyuHideHook.dll` | x86 | 15,872 | 32 位窗口隐蔽 DLL |
| `JyuHideHook64.dll` | x64 | 94,720 | 64 位窗口隐蔽 DLL（供 64 位目标进程注入） |
| `JyuInject64.exe` | x64 | 146,944 | 64 位原生注入器，处理 32→64 位进程的 `RemoteSetAffinity` |
| `JiYuTrainerDriver_x64.sys` | x64 | 16,896 | 内核驱动，MSBuild/WDK 正式构建，入口 `DriverEntry` |
| `JiYuTrainerDriver_x86.sys` | x86 | 11,264 | 32 位内核驱动（历史产物，本次未重建） |
| `sciter.dll` | x86 | 5,955,632 | 第三方 Sciter 运行时（2021 版，未改动） |

> `Release/Debug/` 为 Debug 配置产物（45,056 B 的 `.sys` 与 `.pdb`），用于调试，不作为发布内容。
> 本机缺 `E:\Windows Kits\10\Lib\10.0.26100.0\km\x86\ntoskrnl.lib`，因此本次未重建 x86 驱动。

## 二、编译工具与构建方式

### 主程序（MinGW32 / CMake）

```bat
set PATH=D:\code\cmake\bin;D:\code\mingw32\bin;%PATH%
cmake -S . -B build32 -DENABLE_SYMBOLS=OFF
cmake --build build32 --parallel 4
```

产物在 `build32/bin/`，由 CMake POST_BUILD 同步 `JyuHideHook64.dll` 与 `JyuInject64.exe`；发布时再复制到 `Release/`。
`ENABLE_SYMBOLS=ON` 用于崩溃分析（保留 DWARF），发布前必须关闭以恢复 `-s` 剥离。

### 内核驱动（MSVC / WDK）

```bat
cd /d D:\code\JiYuTrainer-1.8.3.1\JiYuTrainerDriver
build_driver.bat -Platform x64            :: Release，产物 Release\
build_driver.bat -Config Debug -Platforms x64   :: Debug，产物 Release\Debug\
build_driver.bat -Probe                  :: 仅探测 MSBuild / WDK，不编译
```

`build_driver.bat` 由 `build_driver.ps1` 移植而来（PowerShell 5.1 对 UTF-8 无 BOM 脚本存在解析问题），负责定位 MSBuild 与最高版本 WDK、校验 `km` 库、设置 `DDK_INC_PATH`/`DDK_LIB_PATH`，再逐平台调用 `MSBuild /t:Rebuild /v:minimal`。

**工程配置要点**：
- 两个 Debug 配置的 `OutDir` 已分离到 `Release\Debug\`，避免 Rebuild 的 Clean 覆盖发布产物。
- 全局 `<TrackFileAccess>false</TrackFileAccess>`：规避 `Tracker.exe /c "E:\Windows Kits\10\...\rc.exe"`（引号内含空格）导致的 `TRK0002` / `MSB6006`。脚本使用 `/t:Rebuild` 全量重建，失去 tlog 增量无影响。
- Debug 配置使用 `ProgramDatabase`(/Zi)、显式 `SubSystem=Native`、`BasicRuntimeChecks=Default`（内核驱动无 CRT）。

### 64 位注入器源码

`tools/JyuInject64/JyuInject64.cpp` + `kernel32.def`（由 `dumpbin /exports` 生成），MSVC x64 编译；本机 WDK 无 `um/x64` 导入库，故采用自包含最小 Win32 声明。

## 三、本轮修复摘要

- **P0**：安装器格式化参数错位、日志对象空指针、`WM_COPYDATA` 字节数误作字符数、驱动内核池越界写、发布构建故意崩溃测试代码。
- **P1**：驱动 IOCTL 长度校验与状态回写、未导出函数判空、`CommonWindow` 的 `GWLP_USERDATA` 映射表、`DriverEntry` 符号链接失败返回值、`UnDecryptJiyuKnock` 边界安全重写、注入等待 5000ms + `WAIT_OBJECT_0` 判定、UDP 指令口 `AllowUdpCommand` 守卫与二次确认。
- **ALT+H 隐藏焦点窗口**：新增 64 位注入链与 `JyuInject64.exe`，修复 64 位目标窗口 `SetWindowDisplayAffinity` 降级失败。

## 四、验证结论

| 项目 | 结果 |
|---|---|
| 主程序 `ENABLE_SYMBOLS=OFF` 构建 | 0 error，7,613,440 B，无 `.debug_info` 等 DWARF 节 |
| 驱动 Release / Debug 构建 | 均 0 error，产物分别落在 `Release\` 与 `Release\Debug\` |
| 产物隔离回归 | 再跑一次 Debug 后 Release 产物 SHA256 不变 |
| 64 位目标 ALT+H | `fulltest` 通过，`WDA_MONITOR`，隐藏后黑色占比 0.9923 |
| 32 位目标回归 | `inctest --bits 32` 通过，`WDA_MONITOR`，黑色占比 0.9514 |

## 五、已知限制

- **驱动加载运行时验证尚未执行**；F-07（Win10+ 默认不加载驱动）继续保持。
- `fulltest32` 整窗判据受 JiYuTrainer 自身 Sciter 窗口遮挡污染，需在抓屏前把目标窗口置顶后重测。
- `<TrackFileAccess>false</TrackFileAccess>` 会使 IDE 普通 Build（非 Rebuild）失去 tlog 增量判断。
- 未做长时稳定性 / 多机型回归；P2 其余项未修。
