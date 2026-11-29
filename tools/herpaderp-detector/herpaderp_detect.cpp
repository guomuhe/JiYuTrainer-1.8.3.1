// herpaderp_detect.cpp - Herpaderping 行为检测器实现
// 防守方检测思路：
//   1. 从进程内存映像读取 PE 标识（TimeDateStamp / EntryPoint / SizeOfImage / SectionCount）
//   2. 从磁盘文件读取同样的标识
//   3. 比对，不一致则是映像混淆的强信号
#include "herpaderp_detect.h"

#include <tlhelp32.h>
#include <winnt.h>
#include <cstdio>
#include <cstring>

namespace herpaderp_detect {

// PE 关键标识（用于比对内存映像与磁盘文件）
struct PeIdentity {
    bool valid = false;
    DWORD timeDateStamp = 0;
    DWORD addressOfEntryPoint = 0;
    DWORD sizeOfImage = 0;
    WORD numberOfSections = 0;
};

// ntdll 未文档化 API
typedef LONG (NTAPI* NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
#define ProcessBasicInformation 0

#pragma pack(push, 1)
struct PEB32 {
    BYTE  InheritedAddressSpace;
    BYTE  ReadImageFileExecOptions;
    BYTE  BeingDebugged;
    BYTE  SpareBool;
    DWORD Mutant;
    DWORD ImageBaseAddress;   // 偏移 0x08
};
#pragma pack(pop)

// 从内存映像头部缓冲区解析 PE 标识
static PeIdentity ParsePeIdentity(const BYTE* buf, size_t len)
{
    PeIdentity id;
    if (len < sizeof(IMAGE_DOS_HEADER)) return id;

    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return id;

    LONG ntOffset = dos->e_lfanew;
    if (ntOffset < 0 || static_cast<size_t>(ntOffset) + sizeof(IMAGE_NT_HEADERS32) > len)
        return id;

    const BYTE* nt = buf + ntOffset;
    const IMAGE_NT_HEADERS32* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(nt);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) return id;

    id.valid = true;
    id.timeDateStamp = nt32->FileHeader.TimeDateStamp;
    id.numberOfSections = nt32->FileHeader.NumberOfSections;
    id.addressOfEntryPoint = nt32->OptionalHeader.AddressOfEntryPoint;
    id.sizeOfImage = nt32->OptionalHeader.SizeOfImage;
    return id;
}

// 从磁盘文件读取前 4KB 并解析 PE 标识
static PeIdentity ReadDiskIdentity(const std::wstring& path)
{
    BYTE buf[4096] = { 0 };
    FILE* fp = _wfopen(path.c_str(), L"rb");
    if (!fp) return PeIdentity();

    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    return ParsePeIdentity(buf, n);
}

// 获取进程主映像基址（32 位进程 PEB 布局）
static LPVOID GetProcessImageBase(HANDLE hProcess)
{
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return nullptr;

    auto pNtQuery = reinterpret_cast<NtQueryInformationProcess_t>(
        GetProcAddress(hNtdll, "NtQueryInformationProcess"));
    if (!pNtQuery) return nullptr;

    struct {
        PVOID Reserved1[2];
        PVOID PebBaseAddress;
        PVOID Reserved2[4];
        ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    } pbi = {};

    ULONG retLen = 0;
    if (pNtQuery(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) != 0)
        return nullptr;
    if (!pbi.PebBaseAddress) return nullptr;

    PEB32 peb = {};
    SIZE_T read = 0;
    if (!ReadProcessMemory(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &read))
        return nullptr;

    return reinterpret_cast<LPVOID>(peb.ImageBaseAddress);
}

// 从进程内存读取映像头并解析 PE 标识
static PeIdentity ReadMemoryIdentity(HANDLE hProcess, LPVOID imageBase)
{
    if (!imageBase) return PeIdentity();

    BYTE buf[4096] = { 0 };
    SIZE_T read = 0;
    if (!ReadProcessMemory(hProcess, imageBase, buf, sizeof(buf), &read))
        return PeIdentity();

    return ParsePeIdentity(buf, read);
}

Detection DetectProcess(DWORD pid)
{
    Detection d;
    d.pid = pid;

    // 跳过系统空闲进程与自身
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId())
        return d;

    HANDLE hProcess = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProcess)
        return d;

    // 获取映像路径（QueryFullProcessImageName 兼容 Vista+）
    WCHAR path[MAX_PATH] = { 0 };
    DWORD pathLen = MAX_PATH;
    if (QueryFullProcessImageNameW(hProcess, 0, path, &pathLen))
        d.imagePath = path;

    LPVOID imageBase = GetProcessImageBase(hProcess);
    PeIdentity mem = ReadMemoryIdentity(hProcess, imageBase);
    CloseHandle(hProcess);

    d.peSignatureValid = mem.valid;

    if (d.imagePath.empty())
        return d;

    PeIdentity disk = ReadDiskIdentity(d.imagePath);
    d.diskPeValid = disk.valid;

    if (mem.valid && disk.valid) {
        d.identityMismatch =
            (mem.timeDateStamp != disk.timeDateStamp) ||
            (mem.addressOfEntryPoint != disk.addressOfEntryPoint) ||
            (mem.sizeOfImage != disk.sizeOfImage) ||
            (mem.numberOfSections != disk.numberOfSections);

        if (d.identityMismatch) {
            d.reason = L"内存映像与磁盘文件的 PE 标识不一致（TimeDateStamp/EntryPoint/SizeOfImage/SectionCount）";
        }
    }
    else if (mem.valid && !disk.valid) {
        d.identityMismatch = true;
        d.reason = L"内存映像为合法 PE，但磁盘文件已非 PE（典型 Herpaderping 覆盖特征）";
    }

    return d;
}

std::vector<Detection> ScanAllProcesses()
{
    std::vector<Detection> results;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return results;

    PROCESSENTRY32W pe = { sizeof(pe) };
    if (Process32FirstW(hSnap, &pe)) {
        do {
            Detection d = DetectProcess(pe.th32ProcessID);
            if (!d.imagePath.empty())
                results.push_back(d);
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return results;
}

RiskLevel AssessRisk(const Detection& d)
{
    if (!d.identityMismatch) return RiskLevel::None;
    if (d.peSignatureValid && !d.diskPeValid) return RiskLevel::High;
    return RiskLevel::Suspicious;
}

std::vector<Detection> FilterSuspicious(const std::vector<Detection>& detections)
{
    std::vector<Detection> out;
    for (const auto& d : detections) {
        if (AssessRisk(d) != RiskLevel::None)
            out.push_back(d);
    }
    return out;
}

std::wstring FormatReport(const std::vector<Detection>& detections)
{
    std::wstring report;
    wchar_t line[512] = { 0 };

    swprintf_s(line, L"扫描进程数: %zu\n", detections.size());
    report += line;

    auto suspicious = FilterSuspicious(detections);
    swprintf_s(line, L"可疑进程数: %zu\n\n", suspicious.size());
    report += line;
    (void)line;

    for (const auto& d : suspicious) {
        const wchar_t* level = (AssessRisk(d) == RiskLevel::High) ? L"[高危]" : L"[可疑]";
        swprintf_s(line, L"%ls PID=%lu  %ls\n", level, d.pid, d.imagePath.c_str());
        report += line;
        swprintf_s(line, L"    原因: %ls\n\n", d.reason.c_str());
        report += line;
    }

    if (suspicious.empty())
        report += L"未发现映像混淆迹象。\n";

    return report;
}

} // namespace herpaderp_detect
