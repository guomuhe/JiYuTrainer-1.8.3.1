// main.cpp - Herpaderping 检测器命令行入口
// 用法：
//   herpaderp-detector.exe           扫描全部进程并输出报告
//   herpaderp-detector.exe <PID>     检测指定进程
#include "herpaderp_detect.h"

#include <shellapi.h>
#include <cstdlib>
#include <cwchar>
#include <cstdio>
#include <clocale>

int main()
{
    using namespace herpaderp_detect;

    // 设置宽字符输出 locale（MinGW 下需显式设置，否则中文乱码）
    std::setlocale(LC_ALL, "");

    // 用宽字符命令行解析（兼容 MinGW，避免 wmain 入口问题）
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    std::vector<Detection> detections;

    if (argc >= 2) {
        DWORD pid = static_cast<DWORD>(wcstoul(argv[1], nullptr, 10));
        if (pid == 0) {
            wprintf(L"无效的 PID: %ls\n", argv[1]);
            wprintf(L"用法: herpaderp-detector.exe [PID]\n");
            LocalFree(argv);
            return 1;
        }
        Detection d = DetectProcess(pid);
        if (d.imagePath.empty()) {
            wprintf(L"无法访问进程 PID=%lu（可能已退出或权限不足）\n", pid);
            LocalFree(argv);
            return 1;
        }
        detections.push_back(d);
    }
    else {
        detections = ScanAllProcesses();
    }

    LocalFree(argv);

    std::wstring report = FormatReport(detections);
    wprintf(L"%ls\n", report.c_str());
    fflush(stdout);

    auto suspicious = FilterSuspicious(detections);
    return suspicious.empty() ? 0 : 2;   // 0=无异常, 2=发现可疑
}
