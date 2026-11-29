// herpaderp_detect.h - Herpaderping 行为检测器（防守方视角）
// 原理：比对进程「已映射的内存映像」与「磁盘文件」的关键 PE 标识，
//       不一致则是映像混淆（Herpaderping / Doppelganging）的强信号。
// 适配环境：Windows 10/11，32/64 位均可编译（需与 target 位数匹配）。
#pragma once
#include <windows.h>
#include <string>
#include <vector>

namespace herpaderp_detect {

// 单个进程的检测结果
struct Detection {
    DWORD pid = 0;
    std::wstring imagePath;          // 进程映像路径
    bool peSignatureValid = false;   // 内存映像是否具有合法 PE 签名
    bool diskPeValid = false;        // 磁盘文件是否具有合法 PE 签名
    bool identityMismatch = false;   // PE 关键标识是否不一致
    std::wstring reason;             // 可读原因
};

// 进程总体风险等级
enum class RiskLevel {
    None,       // 未发现可疑
    Suspicious, // 发现不一致，需人工确认
    High        // 高度可疑（磁盘非 PE 或关键标识严重不符）
};

// 扫描全部进程，返回所有检测结果（含正常进程）
std::vector<Detection> ScanAllProcesses();

// 检测单个进程
Detection DetectProcess(DWORD pid);

// 根据检测结果计算风险等级
RiskLevel AssessRisk(const Detection& d);

// 生成可读报告
std::wstring FormatReport(const std::vector<Detection>& detections);

// 仅返回可疑进程
std::vector<Detection> FilterSuspicious(const std::vector<Detection>& detections);

} // namespace herpaderp_detect
