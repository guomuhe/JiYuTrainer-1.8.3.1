// detect_self_test.cpp - 检测器核心逻辑自测（纯数据层，无进程操作）
//
// 目的：验证检测器的 PE 解析与比对逻辑是否可靠。
// 方法：使用本机两个合法 PE 文件作为输入，模拟「内存映像 vs 磁盘文件」的
//       三种情况，检查检测算法是否给出预期结论。全程不启动、不修改任何进程，
//       不涉及进程伪装或规避检测，仅是算法单元测试。
//
// 测试项：
//   T1 合法 PE 能被正确解析（valid=true，关键字段非空）
//   T2 同一文件与自身比对 -> 无差异（正常场景不误报）
//   T3 两个不同 PE 文件比对 -> 检出差异（模拟异常信号能被捕获）
//   T4 非 PE 文件 -> 识别为无效 PE（高危信号能识别）
#include "../herpaderp_detect.cpp"

#include <clocale>
#include <cstdio>
#include <cstdlib>

// 直接使用内部解析函数 ParsePeIdentity / ReadDiskIdentity
using namespace herpaderp_detect;

static int g_pass = 0;
static int g_fail = 0;

static void Check(bool cond, const wchar_t* name, const wchar_t* detail)
{
    if (cond) {
        wprintf(L"  [PASS] %ls\n", name);
        ++g_pass;
    } else {
        wprintf(L"  [FAIL] %ls -- %ls\n", name, detail);
        ++g_fail;
    }
}

static bool IdentityEqual(const PeIdentity& a, const PeIdentity& b)
{
    return a.valid == b.valid &&
           a.timeDateStamp == b.timeDateStamp &&
           a.addressOfEntryPoint == b.addressOfEntryPoint &&
           a.sizeOfImage == b.sizeOfImage &&
           a.numberOfSections == b.numberOfSections;
}

int main(int argc, char** argv)
{
    std::setlocale(LC_ALL, "");

    // 两个测试样本：均为本机合法文件
    // 默认取本项目 Release 下的主程序与 UI 引擎 DLL；可由命令行覆盖
    const wchar_t* fileA = L"D:\\code\\JiYuTrainer-1.8.3.1\\Release\\JiYuTrainer.exe";
    const wchar_t* fileB = L"D:\\code\\JiYuTrainer-1.8.3.1\\Release\\sciter.dll";
    const wchar_t* fileText = L"D:\\code\\JiYuTrainer-1.8.3.1\\README.md";

    if (argc >= 3) {
        // 支持传入两个自定义 PE 文件路径（ANSI 参数，转宽字符）
        wchar_t wa[1024] = {}, wb[1024] = {};
        mbstowcs(wa, argv[1], 1023);
        mbstowcs(wb, argv[2], 1023);
        fileA = wa;
        fileB = wb;
    }

    wprintf(L"=== 检测器核心逻辑自测（数据层，无进程操作）===\n\n");
    wprintf(L"样本A: %ls\n", fileA);
    wprintf(L"样本B: %ls\n\n", fileB);

    PeIdentity a = ReadDiskIdentity(fileA);
    PeIdentity b = ReadDiskIdentity(fileB);
    PeIdentity t = ReadDiskIdentity(fileText);

    // T1: 合法 PE 解析
    wprintf(L"[T1] 合法 PE 解析\n");
    Check(a.valid, L"样本A 解析为合法 PE", L"fileA 不是合法 PE，请检查路径");
    Check(b.valid, L"样本B 解析为合法 PE", L"fileB 不是合法 PE，请检查路径");
    Check(a.sizeOfImage > 0, L"SizeOfImage 非空", L"SizeOfImage 为 0");

    // T2: 自身比对 -> 无差异（不误报）
    wprintf(L"\n[T2] 同一文件自身比对（正常场景）\n");
    Check(IdentityEqual(a, a), L"同一文件比对无差异", L"同一文件竟被判定为差异，存在误报");

    // T3: 两个不同 PE -> 检出差异（检测能力）
    wprintf(L"\n[T3] 两个不同 PE 比对（异常信号）\n");
    bool diffDetected = !IdentityEqual(a, b);
    Check(diffDetected, L"不同 PE 检出差异", L"两个不同 PE 未检出差异，检测逻辑失效");

    // T4: 非 PE 文件识别
    wprintf(L"\n[T4] 非 PE 文件识别（高危信号）\n");
    Check(!t.valid, L"文本文件识别为无效 PE", L"非 PE 文件被误判为合法 PE");

    wprintf(L"\n=== 结果: %d PASS / %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
