# 代码签名证书申请与签名指南

> 目的：通过数字签名建立二进制可信度，减少杀毒软件误报与 Windows SmartScreen 拦截。
> 工具：`tools/sign-binaries.ps1`（项目自带，自动定位 signtool 并批量签名 + 时间戳）。

---

## 1. OV 与 EV 证书对比

| 维度 | OV（组织验证） | EV（扩展验证） |
|---|---|---|
| 验证强度 | 验证企业身份 | 验证企业身份 + 硬件令牌 + 更严格审核 |
| SmartScreen | 需逐步积累信誉，初期仍可能拦截 | **签名后立即获得信誉，无警告** |
| 私钥存储 | 文件/软件存储 | **必须存于硬件令牌（USB Key）** |
| 价格（年） | 约 ¥1000~3000 | 约 ¥3000~8000 |
| 适用场景 | 个人/小团队分发 | 商业软件、驱动、快速建立信任 |
| 本工具支持 | ✅ `-PfxPath` 或 `-Thumbprint` | ✅ `-Thumbprint`（令牌插入后） |

**结论**：如果目标是彻底消除 SmartScreen 拦截，选 EV；若预算有限且可接受初期提示，选 OV。

---

## 2. 证书申请流程

### 2.1 选择证书颁发机构（CA）

主流 OV/EV 代码签名证书提供商：

| CA | 特点 |
|---|---|
| DigiCert | 行业标准，EV 支持好，价格较高 |
| Sectigo（原 Comodo） | 性价比高，OV 常见选择 |
| GlobalSign | 企业客户多，中规中矩 |
| Certum | 价格较低，欧洲 CA，OV 可用 |

国内代理商可开具人民币发票，流程类似。

### 2.2 申请步骤（通用）

1. **准备材料**（企业）
   - 营业执照扫描件
   - 法人身份证
   - 联系人信息、电话、邮箱
   - 邓白氏编码（D-U-N-S，EV 通常需要，可免费申请）

2. **提交申请**
   - 在 CA 官网选择「Code Signing Certificate」→ OV 或 EV
   - 填写企业信息，上传材料
   - 完成电话验证 / 邮件验证

3. **获取证书**
   - **OV**：下载 PFX 文件（含私钥），设置导入密码
   - **EV**：CA 邮寄硬件令牌（USB Key），需安装驱动和客户端

4. **导入证书**
   - OV：双击 PFX 按向导导入「个人」证书存储
   - EV：插入 USB Key，安装 CA 提供的客户端，证书会自动出现在证书存储

### 2.3 查询证书指纹

导入后，用以下命令查看指纹（SHA-1）：

```powershell
Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.3' } |
    Select-Object Subject, NotAfter, Thumbprint | Format-Table -AutoSize
```

复制目标证书的 `Thumbprint` 值备用。

---

## 3. 使用签名脚本

### 3.1 使用证书存储中的证书（推荐，OV/EV 通用）

```powershell
cd D:\code\JiYuTrainer-1.8.3.1\tools
.\sign-binaries.ps1 -Thumbprint "A1B2C3D4E5F6..."
```

EV 证书需先插入 USB Key 并输入令牌 PIN（签名时 CA 客户端会弹窗）。

### 3.2 使用 PFX 文件（仅 OV）

```powershell
.\sign-binaries.ps1 -PfxPath "D:\certs\jiyu-code-sign.pfx" -Password "yourpassword"
```

### 3.3 验证签名

```powershell
.\sign-binaries.ps1 -VerifyOnly
```

### 3.4 签名哪些文件

脚本默认签名以下 5 个 PE 文件：
- `JiYuTrainer.exe`（主程序）
- `JiYuTrainerHooks.dll`（Hook 模块）
- `JyuHideHook.dll` / `JyuHideHook64.dll`（窗口隐藏模块）
- `KernelCallbackCleaner.exe`（内核清理工具）

**不签名** `sciter.dll`（第三方库，签名会破坏其原有校验逻辑）。

---

## 4. 关键技术点

1. **SHA256 摘要算法**：`/fd SHA256`，这是当前标准，SHA1 已被淘汰。
2. **RFC3161 时间戳**：`/tr http://timestamp.digicert.com /td SHA256`。
   时间戳让签名在证书过期后仍然有效——没有时间戳，证书一过期签名就失效。
3. **EV 的即时信誉**：EV 签名后 SmartScreen 立即信任，无需等待下载量积累。
4. **签名后哈希变化**：签名会附加数据到 PE 文件，文件哈希会改变，需在签名后再计算发布哈希。

---

## 5. 与构建流程集成（可选）

若希望在 CMake 构建后自动签名，可添加自定义命令。由于证书私钥不宜硬编码，**建议手动签名**或在 CI 中用环境变量传入：

```cmake
# 示例（不启用，仅供按需集成）
# add_custom_command(TARGET JiYuTrainer POST_BUILD
#     COMMAND powershell -ExecutionPolicy Bypass
#             -File ${CMAKE_SOURCE_DIR}/tools/sign-binaries.ps1 -Thumbprint $ENV{SIGN_THUMBPRINT}
# )
```

---

## 6. 风险提示

1. **PFX 文件包含私钥**，泄露后他人可冒充你的身份签名。务必加密存储，不要提交到 Git。
2. **EV 令牌丢失**需重新申请，成本较高，妥善保管。
3. 代码签名**不能保证**所有杀软都不误报——启发式检测仍可能标记注入/驱动行为。签名主要解决 SmartScreen 和基于信誉的误报。
4. 项目 `.gitignore` 已忽略 `*.pfx`？**请确认**：若未忽略，手动添加 `*.pfx`、`*.p12` 到 `.gitignore` 再存放证书。
