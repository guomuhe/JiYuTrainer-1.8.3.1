# 防守验证靶场（Defensive Validation Lab）

> **目的**：在一个受控、可回滚的环境中验证 `herpaderp-detector` 检测器的可靠性（检出能力 + 误报率）。
> **定位**：纯防守方安全研究。本靶场**不制备、不运行、不分发任何攻击载荷**，不进行进程伪装或规避检测实践。
> **适配环境**：Windows 10/11（本机为 Windows 11 家庭版，无 Hyper-V）。

---

## 1. 靶场边界（必须遵守）

### 允许
- 使用本机合法文件作为测试样本（PE 与文本）
- 在**数据层**验证 PE 解析与比对算法
- 运行检测器对**现有进程**做只读扫描
- 记录与归档测试结果

### 禁止
- 编写/编译任何用于进程伪装、映像混淆、规避检测的攻击载荷
- 修改运行中进程的内存映像或磁盘文件
- 覆盖系统目录中的可执行文件
- 对非本机、非授权系统执行扫描

> 如需真实攻击样本对抗验证，应在隔离靶场由具备资质的团队按合规流程独立进行，本靶场不提供该能力。

---

## 2. 技术路线

本机为 Windows 11 家庭版，无 Hyper-V，因此采用**轻量隔离**而非虚拟机：

| 隔离维度 | 措施 |
|---|---|
| 文件系统 | 专用目录 `lab/`，测试样本与产物全部限定在此 |
| 网络 | 靶场测试**全程离线**；脚本不发起任何网络连接 |
| 权限 | 检测器只读扫描，不请求管理员权限（跨完整性级别进程会跳过） |
| 状态回滚 | 测试前后对 `lab/fixtures/` 做哈希快照，脚本自动校验 |
| 生命周期 | 测试完成后可一键清理 `lab/work/` |

---

## 3. 目录结构

```
lab/
├── README.md                    本文件
├── LAB_DESIGN.md                靶场架构与隔离方案
├── VALIDATION_PLAN.md           验证流程与测试用例
├── setup_lab.ps1                环境准备脚本（创建目录/夹具/自检）
├── run_validation.ps1           验证执行脚本（调用检测器与自测）
├── fixtures/                    测试样本（合法文件副本）
│   ├── pe_valid_a.exe           合法 PE 样本 A
│   ├── pe_valid_b.dll           合法 PE 样本 B
│   └── non_pe.txt               非 PE 样本
├── work/                        运行时产物与日志（可清理）
└── reports/                     验证报告归档
```

---

## 4. 快速开始

```powershell
# 1) 准备环境（在普通 PowerShell 即可，无需管理员）
cd D:\code\JiYuTrainer-1.8.3.1\lab
powershell -ExecutionPolicy Bypass -File .\setup_lab.ps1

# 2) 执行验证
powershell -ExecutionPolicy Bypass -File .\run_validation.ps1

# 3) 查看报告
Get-Content .\reports\validation-latest.txt
```

---

## 5. 交付物清单

| 文件 | 说明 |
|---|---|
| `LAB_DESIGN.md` | 架构、隔离措施、合规边界、风险分析 |
| `VALIDATION_PLAN.md` | 测试用例、判定标准、执行步骤、报告模板 |
| `setup_lab.ps1` | 环境准备（目录、夹具、哈希快照、自检） |
| `run_validation.ps1` | 验证执行（自测 + 检测器扫描 + 报告生成） |

所有脚本均为 UTF-8 BOM 编码，兼容 Windows PowerShell 5.1。
