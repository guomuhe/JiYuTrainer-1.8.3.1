# 杀毒软件白名单配置指南

> 目的：解决杀毒软件对 JiYuTrainer 的**误报**（进程注入、驱动加载、Hook 等行为常被启发式规则标记），避免影响正常使用。
> 前提：**仅对你自己拥有并信任的二进制添加排除**。添加白名单会降低对该目录下所有文件的防护，请确认文件来源可信、未被篡改。

---

## 1. Microsoft Defender（已提供自动化脚本）

项目自带脚本 `tools/defender-exclusions.ps1`，以管理员身份运行：

```powershell
# 右键 PowerShell → 以管理员身份运行
cd D:\code\JiYuTrainer-1.8.3.1\tools

# 添加排除（目录 + 进程）
.\defender-exclusions.ps1 -Action Add

# 查看排除项
.\defender-exclusions.ps1 -Action List

# 如需撤销
.\defender-exclusions.ps1 -Action Remove
```

若执行策略拦截，临时允许：

```powershell
powershell -ExecutionPolicy Bypass -File .\defender-exclusions.ps1 -Action Add
```

**手动等价操作**（Windows 安全中心）：
1. 打开「Windows 安全中心」→「病毒和威胁防护」→「管理设置」
2. 找到「排除项」→「添加或删除排除项」
3. 添加文件夹：`D:\code\JiYuTrainer-1.8.3.1\Release`
4. （可选）添加进程：`JiYuTrainer.exe`

> 最小权限原则：脚本仅排除 `Release` 目录和 3 个具体进程名，不使用 `C:\` 或 `*.exe` 这类大范围排除。

---

## 2. 第三方杀软白名单（手动配置）

不同产品界面不同，但原理一致：**添加目录排除或文件信任**。以下为主流产品路径，按你实际安装的软件操作。

### 2.1 火绒安全软件
1. 主界面右上角「≡」→「设置」→「病毒防护」→「白名单」
2. 点击「添加目录」，选择 `...\JiYuTrainer-1.8.3.1\Release`

### 2.2 360 安全卫士
1. 「设置」→「安全设置」→「文件白名单」
2. 添加目录：`...\JiYuTrainer-1.8.3.1\Release`

### 2.3 腾讯电脑管家
1. 「设置中心」→「安全防护」→「信任与阻止」
2. 添加信任目录：`...\JiYuTrainer-1.8.3.1\Release`

### 2.4 卡巴斯基（Kaspersky）
1. 设置 → 保护 → 受信任区域
2. 「指定受信任的应用程序」→ 添加 `JiYuTrainer.exe`
3. 或「排除的文件夹」→ 添加 `Release` 目录

### 2.5 ESET / Bitdefender / Avast
- ESET：高级设置 → 引擎 → 排除 → 添加目录
- Bitdefender：保护 → 防病毒 → 设置 → 排除项
- Avast：设置 → 常规 → 排除项

---

## 3. 比白名单更优的方案：代码签名

白名单是**本机、临时**的解决方式；代码签名能从根源上建立信任：

| 方案 | 信任范围 | 效果 | 成本 |
|---|---|---|---|
| Defender 白名单 | 仅本机 | 立即生效，但重装系统后失效 | 免费 |
| **OV 证书签名** | 全球 | SmartScreen 逐步建立信誉，误报减少 | 约 ¥1000~3000/年 |
| **EV 证书签名** | 全球 | **立即通过 SmartScreen**，误报最少 | 约 ¥3000~8000/年 |

详见 `docs/code-signing-guide.md` 与 `tools/sign-binaries.ps1`。

---

## 4. 风险提示

1. **白名单等于放弃对该目录的防护**。若该目录被其他恶意软件写入，杀软将不再拦截。
2. 添加排除后，建议定期校验文件哈希，确认二进制未被替换。
3. 内置驱动 `JiYuTrainerDriver.sys` 与 `RTCore64.sys`（BYOVD）会被多数杀软直接标记，这是预期行为；如非必要，可考虑不加载驱动、仅使用用户层功能（项目已支持 `EnableDriverOnModernWindows=false` 默认关闭）。
