# 检测器核心逻辑自测

## 目的

验证检测器（`herpaderp_detect.cpp`）的 PE 解析与比对逻辑是否可靠，确保：
- 正常场景**不误报**
- 差异场景**能检出**

## 重要边界

本测试是**纯数据层单元测试**：
- 使用本机两个**合法文件**作为输入
- **不启动进程、不修改进程、不覆盖任何可执行文件**
- **不涉及进程伪装、映像混淆或规避检测**
- 不制作、不编译任何攻击载荷

它验证的是检测算法的正确性，而非真实攻击场景的端到端复现。如需真实对抗验证，应在隔离的靶场环境中由专业安全团队使用合规流程进行。

## 编译运行

```powershell
$env:PATH = "D:\code\mingw32\bin;" + $env:PATH
cd D:\code\JiYuTrainer-1.8.3.1\tools\herpaderp-detector\tests
g++ detect_self_test.cpp -o detect_self_test.exe -static -Os
.\detect_self_test.exe
```

也可传入两个自定义 PE 文件：

```powershell
.\detect_self_test.exe <文件A> <文件B>
```

## 测试项

| 编号 | 内容 | 预期 |
|---|---|---|
| T1 | 两个合法 PE 能被正确解析 | `valid=true`，关键字段非空 |
| T2 | 同一文件自身比对 | 无差异（正常场景不误报） |
| T3 | 两个不同 PE 比对 | 检出差异（异常信号能捕获） |
| T4 | 非 PE 文件（README.md） | 识别为无效 PE（高危信号能识别） |

## 当前结果

```
6 PASS / 0 FAIL
```

退出码：`0` = 全部通过，`1` = 存在失败项。
