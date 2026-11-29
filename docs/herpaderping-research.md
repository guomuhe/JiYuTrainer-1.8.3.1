# Process Herpaderping 技术研究报告（防守方视角）

> 目的：从**检测与防御**角度理解 Process Herpaderping 的行为特征，用于安全产品研究、EDR 规则设计与威胁狩猎。
> 资料来源：公开项目 [jxy-s/herpaderping](https://github.com/jxy-s/herpaderping) 的 README 与 `res/DivingDeeper.md`（WinDbg 内核调试实证）。
> 立场：本文仅用于 defensive security research，**不提供攻击实现或武器化集成**。

---

## 1. 技术本质

Herpaderping 是一种**进程映像混淆**技术，利用 Windows 内核对映像节（Image Section）的缓存机制，使"磁盘上的文件内容"与"内存中实际执行的代码"不一致。

**执行时序**：

```
write → map → modify → execute → close
```

| 步骤 | 操作 | 内核/安全产品视角 |
|---|---|---|
| 1 | 打开文件句柄并写入目标二进制 | 常规写操作 |
| 2 | `NtCreateSection(SEC_IMAGE)` 创建映像节 | **映像内容在此时被缓存到 FILE_OBJECT** |
| 3 | `NtCreateProcessEx` 用该节创建进程对象 | 进程对象持有对缓存节的引用 |
| 4 | 通过**同一文件句柄**改写磁盘文件 | 文件内容变化，但已缓存的节不受影响 |
| 5 | `NtCreateThreadEx` 创建初始线程 | **进程创建回调在此刻触发**，此时读磁盘会得到改写后的内容 |
| 6 | 关闭文件句柄 | 触发 `IRP_MJ_CLEANUP`，延迟扫描型杀软在此刻检查文件，同样看到错误内容 |

---

## 2. 为什么能绕过检测

### 2.1 映像节缓存机制（关键根因）

`DivingDeeper.md` 的 WinDbg 实证显示：

- 进程的 `EPROCESS.SectionObject` 指向一个 `Section` 对象，其名称是目标文件路径（如 `\Users\jxy\Desktop\lol.exe`）。
- 该节对象在 **`NtCreateSection`** 调用时就被缓存到 `FILE_OBJECT` 中，而非在 `NtCreateProcess` 时。
- 多个进程共享同一个"引用映像节"，这解释了为何磁盘内容已变仍能重复执行。

### 2.2 进程创建回调的盲点

`PspCallProcessNotifyRoutines` 通过 `PsReferenceProcessFilePointer` 从 `EPROCESS.SectionObject` 取 `FileObject`：

```cpp
controlArea = MiSectionControlArea(Process->SectionObject);
*FileObject = MiReferenceControlAreaFile(controlArea);
```

问题在于：
- 回调拿到的 `FileObject` 关联的是**缓存的映像节**，其 `FileName` 指向磁盘路径。
- 安全产品若按路径去读文件内容，读到的是**步骤 4 改写后的内容**，与实际执行的代码无关。
- `PS_CREATE_NOTIFY_INFO` 中**没有** `AllocationAttributes`（即不含 `SEC_IMAGE` 标志），回调无法从数据中直接识别这是映像节。

### 2.3 IRP_MJ_CLEANUP 延迟扫描的盲点

采用"写时记录、句柄关闭时扫描"优化的杀软，在步骤 6（关闭句柄）才真正检查文件，此时磁盘内容已被改写，同样得到错误归属。

微软后续新增的 `PsSetCreateCreateProcessNotifyRoutineEx2` 存在相同问题；`PsSetCreateThreadNotifyRoutineEx` 在**初始线程插入时**触发（而非执行前），是相对更可靠的观测点，但检测仍需依赖行为指标而非文件内容。

---

## 3. 可检测的行为指标（IOC/IOC2）

单一文件内容检查无法识别 Herpaderping，必须转向**行为检测**。可用于 EDR 规则的指标：

### 3.1 句柄与节操作序列
1. 进程以**写权限**打开一个文件（CreateFile with GENERIC_WRITE）
2. 在句柄保持打开期间，对该文件调用 **`NtCreateSection` 且 `AllocationAttributes = SEC_IMAGE`**
3. 在节创建后、**初始线程创建前**，通过同一句柄对文件执行写入
4. 随后调用 `NtCreateProcessEx` + `NtCreateThreadEx`

这个"打开可写句柄 → 创建 SEC_IMAGE 节 → 写入 → 创建进程"的时序是强特征。

### 3.2 ETW / 内核回调可观测点
- **ETW Kernel-Process provider**：进程创建事件中的映像文件信息
- **注册表/文件系统 minifilter**：监控 `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` 与后续 `IRP_MJ_WRITE` 的组合
- **PsSetCreateThreadNotifyRoutineEx**（`PsCreateThreadNotifyNonSystem`）：在初始线程插入时捕获，比对进程映像路径与磁盘文件哈希

### 3.3 内存与磁盘不一致检测
- 从进程 `SectionObject` 重建已映射映像的哈希，与磁盘文件哈希比对
- 若两者不一致，则是强信号（但需从内核读取节对象，普通用户态工具无法做到）

### 3.4 辅助特征
- `--exclusive` 模式下，目标文件以独占方式创建并长期持有句柄
- 磁盘文件被改写为模式字节或另一个可执行文件（原始项目支持指定替换文件，甚至保留原签名）
- 进程路径与实际映像内容对应的产品名不符

---

## 4. 检测规则设计建议

| 层次 | 方法 | 可行性 | 说明 |
|---|---|---|---|
| 用户态文件扫描 | 按路径读文件查哈希 | ❌ 无效 | 磁盘内容与执行内容不一致 |
| 进程创建回调 | 检查 `PS_CREATE_NOTIFY_INFO` | ⚠️ 有限 | 数据不含 `SEC_IMAGE`，需结合其他信息 |
| 文件系统 minifilter | 监控节映射 + 写入时序 | ✅ 推荐 | 捕获行为序列 |
| ETW 行为关联 | 关联 CreateFile/Section/Write/Process 事件 | ✅ 推荐 | SIEM 规则可实现 |
| 内存取证 | 比对已映射节与磁盘文件 | ✅ 高置信 | 需内核或内存采集权限 |
| 引擎动态分析 | 在沙箱中观察进程树的映像一致性 | ✅ 有效 | 适合自动化样本分析 |

---

## 5. 缓解建议

1. **行为检测优先**：不要仅依赖文件内容扫描，建立基于"句柄 + 节 + 写入 + 进程创建"时序的行为规则。
2. **利用 `PsCreateThreadNotifyNonSystem`**：在初始线程插入时采集，配合内存映像哈希校验。
3. **监控异常的 SEC_IMAGE 映射**：普通应用很少对可写文件创建映像节，可作为高价值告警条件。
4. **定期校验关键系统文件**：`svchost.exe`、`cmd.exe` 等被用作目标时，磁盘内容与签名应保持一致。
5. **最小权限与白名单**：限制不可信进程对系统目录的写权限，可从根本上阻断该时序的第一步。

---

## 6. 已知受影响平台（源自原项目，2020-08 数据）

| 平台 | 版本 | 是否受影响 |
|---|---|---|
| Windows 7 Enterprise x86 | 6.1.7601 | 是 |
| Windows 10 Pro x64 | 10.0.18363.900 | 是 |
| Windows 10 Pro Insider x64 | 10.0.20170 / 20201 | 是 |
| Windows Defender（多个 4.18.x 引擎版本） | — | 是 |

> 注：该数据为原作者 2020 年测试结论，不代表当前版本状态。微软已从 MSRC 层面确认问题有效，但未立即修复，标记为未来评审。

---

## 7. 与合规防护方案的关系

本研究结论用于改进防御，与本项目 `docs/antivirus-whitelist-guide.md` 和 `docs/code-signing-guide.md` 中所述的**合规误报解决方案**互补：

- **白名单/签名**解决的是"合法软件被误报"的问题；
- **本研究**解决的是"如何识别真正的映像混淆攻击"的问题。

两者目标一致：降低误报的同时，不放弃对真实威胁的检测能力。
