#pragma once
// UdpSniffer.h —— 极域指令口(UDP 4704/4705)旁路嗅探与重放
//
// 原理：SIO_RCVALL 原始套接字旁路接收本机入站 IP 包，
//       过滤 UDP 目的端口 4704/4705（极域指令口），不与学生端抢占端口。
// 重放：将捕获的 UDP payload 原样 sendto 目标 IP:4705（极域私有协议
//       无认证无校验，重放即“复制教师指令”）。
// 权限：SIO_RCVALL 需要管理员令牌。
//
// ⚠ 仅限授权测试环境使用，与 JyUdpAttack 的 F-08 约束一致。

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <string>
#include <vector>

namespace udp_sniffer {

struct SniffedPacket {
	SYSTEMTIME time = {};
	std::wstring srcIp;
	WORD srcPort = 0;
	WORD dstPort = 0;
	std::vector<BYTE> payload;	// UDP payload（极域指令原文）
	std::wstring type;			// 指令类型（COMD 头启发式识别：关机/重启/远程命令/消息…）
};

// COMD 指令包启发式分类（特征码取自 4 个已知教师端模板，V6 2022 可能存在差异）
std::wstring ClassifyPacket(const std::vector<BYTE>& payload);

class Sniffer {
public:
	~Sniffer();
	// 启动旁路嗅探；失败（典型：非管理员）返回 false 并给出原因
	bool Start(std::wstring* err = nullptr);
	void Stop();
	bool Running() const { return running_; }
	// 当前捕获列表快照（按捕获顺序）
	std::vector<SniffedPacket> Snapshot() const;
	size_t Count() const;
	// 把捕获列表中第 index 包原样发送到 dstIp:port
	bool Replay(size_t index, const std::wstring& dstIp, WORD port,
		std::wstring* err = nullptr) const;
	// 直接发送一段 payload（replay 路径复用）
	static bool SendPayload(const std::vector<BYTE>& payload,
		const std::wstring& dstIp, WORD port,
		std::wstring* err = nullptr);
	// 捕获结果落盘：%TEMP%\JiYuTrainer-sniff.log（人读，含类型标注与教师端点汇总）+ .bin
	static std::wstring DumpFiles(const std::vector<SniffedPacket>& packs);
	// 读取上次嗅探落盘的捕获包
	static std::vector<SniffedPacket> LoadBin();
	// 网段群发：把 payload 发往本机所在子网（默认 /24）—— 广播地址 + 逐 IP 单播
	static int FloodSubnet(const std::vector<BYTE>& payload, WORD port,
		int prefixLen = 24, std::wstring* report = nullptr);

private:
	static DWORD WINAPI ThreadProc(void* self);
	void Loop();
	SOCKET sock_ = INVALID_SOCKET;
	volatile LONG running_ = 0;
	HANDLE thread_ = nullptr;
	mutable CRITICAL_SECTION lock_;
	std::vector<SniffedPacket> packs_;
	bool lockInit_ = false;
};

} // namespace udp_sniffer
