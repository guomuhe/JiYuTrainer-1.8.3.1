// OpChain.h - 统一降级链框架（L0 最优 → L3 最后手段）
// 用法：
//   opchain::OpResult r = opchain::RunChain(L"解除键鼠锁定", {
//       { 0, L"结束锁键鼠进程", [] { return NTDExt::ClearKeyboardAndMouseLock(); } },
//       { 1, L"低级钩子转发",   [] { mythware_ext::StartInputUnlock(); return mythware_ext::IsInputUnlockRunning(); } },
//   });
//   r.ok / r.level / r.detail
#pragma once
#include <string>
#include <vector>
#include <functional>

namespace opchain {

struct OpResult {
	bool ok = false;
	int level = -1;          // 成功时的层级；失败为 -1
	std::wstring detail;     // 可读描述
	std::vector<std::wstring> trace;  // 每层尝试记录：L0 xxx=OK / L1 xxx=FAIL
};

struct Attempt {
	int level = 0;
	const wchar_t* name = L"";
	std::function<bool()> run;
};

inline OpResult RunChain(const std::wstring& opName, const std::vector<Attempt>& chain)
{
	OpResult result;
	for (size_t i = 0; i < chain.size(); ++i) {
		const Attempt& a = chain[i];
		bool ok = false;
		try {
			ok = a.run ? a.run() : false;
		} catch (...) {
			ok = false;
		}
		// 记录本层结果，便于失败时定位是哪一层出问题
		result.trace.push_back(
			L"L" + std::to_wstring(a.level) + L" " + a.name + (ok ? L"=OK" : L"=FAIL"));
		if (ok) {
			result.ok = true;
			result.level = a.level;
			result.detail = L"L" + std::to_wstring(a.level) + L" " + a.name;
			return result;
		}
	}
	result.ok = false;
	result.level = -1;
	result.detail = opName + L"：全部降级层级均失败";
	return result;
}

// 把 trace 拼成单行日志，供统一日志入口使用
inline std::wstring FormatTrace(const OpResult& r)
{
	std::wstring s;
	for (size_t i = 0; i < r.trace.size(); ++i) {
		if (i) s += L" | ";
		s += r.trace[i];
	}
	return s;
}

} // namespace opchain
