# Herpaderping 检测器（防守方安全研究工具）

> 定位：**检测**映像混淆攻击（Herpaderping / Process Doppelganging），不是攻击实现。
> 原理：比对进程内存中已映射映像与磁盘文件的 PE 关键标识，不一致即为强信号。
> 理论依据见 `docs/herpaderping-research.md`。

---

## 1. 检测原理

Herpaderping 的核心是：进程内存映像是原始程序 A，但磁盘文件被改写为 B（或无效数据）。
利用这一点，检测器对每个进程执行：

1. `NtQueryInformationProcess(ProcessBasicInformation)` → 获取 PEB → 读取 `ImageBaseAddress`
2. `ReadProcessMemory` 读取进程映像头部，解析 PE 标识：
   - `TimeDateStamp`
   - `AddressOfEntryPoint`
   - `SizeOfImage`
   - `NumberOfSections`
3. 打开磁盘文件读取同样的 PE 标识
4. 比对：
   - **内存合法 PE + 磁盘非 PE** → 高危（典型覆盖特征）
   - **两边都合法但标识不一致** → 可疑
   - 一致 → 正常

---

## 2. 编译

项目自带 CMakeLists.txt，独立编译（不依赖 JiYuTrainer 主工程）：

```powershell
$env:PATH = "D:\code\mingw32\bin;D:\code\cmake\bin;" + $env:PATH
cmake -S . -B build -G "MinGW Makefiles" `
    -DCMAKE_CXX_COMPILER="i686-w64-mingw32-g++.exe" -DCMAKE_BUILD_TYPE=Release
mingw32-make -C build -j4
```

产物：`build/herpaderp-detector.exe`

---

## 3. 使用

### 双击运行（推荐）

直接双击 `run_detector.bat`：它会在扫描完成后暂停，窗口不会一闪而过。

> **为什么直接双击 `herpaderp-detector.exe` 会"闪退"？**
> 检测器是**控制台程序**，没有图形界面。双击时 Windows 打开一个控制台窗口，
> 程序扫描完成后立即退出，窗口随之关闭——这是正常行为，不是崩溃。
> 用 `run_detector.bat` 启动即可看到完整输出。

### 命令行运行

```powershell
# 扫描全部进程
.\herpaderp-detector.exe
# 输出示例：扫描进程数: 95 / 可疑进程数: 0

# 检测指定进程
.\herpaderp-detector.exe 1234
```

退出码：`0` = 无异常，`1` = 参数/权限错误，`2` = 发现可疑进程。

---

## 4. 与 JiYuTrainer 能力自检融合（实例代码）

检测器设计为标准 C++ 接口，可直接融入 `mythware_ext::BuildCapabilityReport()`。示例：

```cpp
// 在 MythwareExt.cpp 中引入检测器
#include "../../tools/herpaderp-detector/herpaderp_detect.h"

std::wstring BuildCapabilityReport() {
    std::wstring report;

    // ... 现有能力探测代码 ...

    // 新增：映像混淆检测
    auto detections = herpaderp_detect::ScanAllProcesses();
    auto suspicious = herpaderp_detect::FilterSuspicious(detections);
    if (suspicious.empty()) {
        report += L"[映像一致性] 正常，未发现 Herpaderping 迹象\r\n";
    } else {
        report += L"[映像一致性] 发现 " + std::to_wstring(suspicious.size()) + L" 个可疑进程：\r\n";
        for (const auto& d : suspicious) {
            report += L"  PID " + std::to_wstring(d.pid) + L" " + d.imagePath + L"\r\n";
            report += L"    " + d.reason + L"\r\n";
        }
    }
    return report;
}
```

CMake 集成（在 `JiYuTrainer/CMakeLists.txt` 中添加源文件）：

```cmake
# 添加检测器源文件（相对路径指向 tools 目录）
target_sources(JiYuTrainer PRIVATE
    ../tools/herpaderp-detector/herpaderp_detect.cpp
)
target_include_directories(JiYuTrainer PRIVATE
    ../tools/herpaderp-detector
)
```

---

## 5. 误报说明

以下合法情况可能导致误报，需人工确认：

| 场景 | 原因 |
|---|---|
| 加壳/加密程序 | 磁盘文件为压缩数据，内存为解压后代码，PE 标识必然不同 |
| 自我更新程序 | 磁盘文件被更新替换，而旧映像仍在内存运行 |
| 杀软/EDR 的沙箱进程 | 采用类似的映像映射技术进行分析 |

因此本工具定位为**威胁狩猎线索生成器**，而非自动处置工具。检出后应结合进程行为、父进程、网络连接等上下文综合判断。

---

## 6. 检测局限性

1. **进程位数**：当前 `PEB32` 布局适用于 32 位进程。检测 64 位进程需使用 64 位 PEB 布局（`ImageBaseAddress` 偏移 `0x10`）。
2. **权限**：读取高完整性级别进程内存需管理员权限。
3. **时序**：静态快照检测，若攻击者在检测后覆盖文件，可能无法捕获。生产环境应结合 ETW 行为监控。
4. **磁盘文件被删除**：若目标文件已被删除，`ReadDiskIdentity` 返回无效，会误判为高危——这是 Herpaderping 的常见后续动作，属于可接受的检测偏向。
