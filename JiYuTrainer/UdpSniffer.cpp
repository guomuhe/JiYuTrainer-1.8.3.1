#include "UdpSniffer.h"
#include <mstcpip.h>
#include <iphlpapi.h>
#include <map>
#include <cstdio>
#include <cstdarg>

namespace udp_sniffer {

// 极域指令口：4705 核心（学生端监听、无认证私有协议），4704 部分版本使用
static bool IsCommandPort(WORD port) { return port == 4705 || port == 4704; }

// ---- COMD 指令包启发式分类 ----
// 特征码取自教师端 4 个已知模板（JyUdpAttack basePack）：
//   偏移 0-3  魔数，字节序列 44 4D 4F 43 即 ASCII "DMOC"（小端 u32 = 0x434F4D44，协议助记符 COMD 的反序）；
//   偏移 52-55 指令类型码（小端 DWORD）
//   0x05=消息  0x0F=远程命令  0x10000013=重启  0x10000014=关机
std::wstring ClassifyPacket(const std::vector<BYTE>& p) {
	if (p.size() < 8) return L"过短";
	if (!(p[0] == 0x44 && p[1] == 0x4D && p[2] == 0x4F && p[3] == 0x43))
		return L"非COMD数据";
	if (p.size() < 56) return L"COMD短包";
	DWORD typeCode = (DWORD)p[52] | ((DWORD)p[53] << 8) | ((DWORD)p[54] << 16) | ((DWORD)p[55] << 24);
	switch (typeCode) {
	case 0x00000005:	return L"消息";
	case 0x0000000F:	return L"远程命令";
	case 0x10000013:	return L"重启指令";
	case 0x10000014:	return L"关机指令";
	default:			return L"COMD指令(未知码)";
	}
}

// ---- 内部工具：直接按偏移解析，避免结构体对齐差异 ----
static UINT Rd16(const BYTE* p) { return (UINT)p[0] << 8 | p[1]; }

static std::wstring IpToStr(UINT beAddr) {
	IN_ADDR a; a.S_un.S_addr = beAddr;
	wchar_t buf[64] = {};
	InetNtopW(AF_INET, &a, buf, 64);
	return buf;
}

Sniffer::~Sniffer() { Stop(); if (lockInit_) DeleteCriticalSection(&lock_); }

bool Sniffer::Start(std::wstring* err) {
	if (running_) return true;
	if (!lockInit_) { InitializeCriticalSection(&lock_); lockInit_ = true; }

	WSADATA wsa = {};
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		if (err) *err = L"WSAStartup 失败";
		return false;
	}
	sock_ = WSASocket(AF_INET, SOCK_RAW, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
	if (sock_ == INVALID_SOCKET) {
		if (err) *err = L"创建原始套接字失败（错误 " + std::to_wstring(WSAGetLastError()) + L"）";
		WSACleanup();
		return false;
	}
	// ★ Windows 要求：SIO_RCVALL 前必须 bind 到具体接口地址（INADDR_ANY 会返回 WSAEINVAL 10022）
	sockaddr_in ba = {};
	ba.sin_family = AF_INET;
	{
		char host[256] = {};
		bool bound = false;
		if (gethostname(host, 256) == 0) {
			hostent* he = gethostbyname(host);
			if (he && he->h_addr_list[0]) {
				for (int i = 0; he->h_addr_list[i]; i++) {
					IN_ADDR a = *(IN_ADDR*)he->h_addr_list[i];
					if (a.S_un.S_addr == htonl(INADDR_LOOPBACK)) continue;	// 跳过环回
					ba.sin_addr = a;
					bound = true;
					break;
				}
			}
		}
		if (!bound) ba.sin_addr.s_addr = htonl(INADDR_ANY);	// 兜底（预期失败路径不变）
	}
	if (bind(sock_, (sockaddr*)&ba, sizeof(ba)) == SOCKET_ERROR) {
		int e = WSAGetLastError();
		closesocket(sock_); sock_ = INVALID_SOCKET; WSACleanup();
		if (err) *err = L"bind 本机接口失败（错误 " + std::to_wstring(e) + L"）";
		return false;
	}
	// 旁路接收所有入站 IP 包（需要管理员令牌）
	BOOL on = TRUE;
	DWORD retBytes = 0;
	if (WSAIoctl(sock_, SIO_RCVALL, &on, sizeof(on), nullptr, 0, &retBytes, nullptr, nullptr) == SOCKET_ERROR) {
		int e = WSAGetLastError();
		closesocket(sock_); sock_ = INVALID_SOCKET; WSACleanup();
		if (err) *err = L"SIO_RCVALL 失败（错误 " + std::to_wstring(e) +
			L"）。需要以管理员身份运行";
		return false;
	}
	EnterCriticalSection(&lock_);
	packs_.clear();
	LeaveCriticalSection(&lock_);
	running_ = 1;
	thread_ = CreateThread(nullptr, 0, ThreadProc, this, 0, nullptr);
	if (!thread_) { Stop(); if (err) *err = L"创建嗅探线程失败"; return false; }
	return true;
}

void Sniffer::Stop() {
	if (InterlockedExchange(&running_, 0)) {
		if (sock_ != INVALID_SOCKET) { closesocket(sock_); sock_ = INVALID_SOCKET; }
		if (thread_) { WaitForSingleObject(thread_, 3000); CloseHandle(thread_); thread_ = nullptr; }
		WSACleanup();
	}
}

DWORD WINAPI Sniffer::ThreadProc(void* self) {
	((Sniffer*)self)->Loop();
	return 0;
}

void Sniffer::Loop() {
	std::vector<BYTE> buf(65536);
	while (running_) {
		int n = recv(sock_, (char*)buf.data(), (int)buf.size(), 0);
		if (n <= 0) break;					// socket 已关闭
		if (n < 28) continue;				// 最小 IP20+UDP8
		const BYTE* p = buf.data();
		BYTE ver = p[0] >> 4;
		if (ver != 4) continue;				// 只处理 IPv4
		BYTE ihl = (p[0] & 0x0f) * 4;
		if (ihl < 20 || ihl + 8 > n) continue;
		if (p[9] != 17) continue;			// proto != UDP
		const BYTE* u = p + ihl;
		WORD sport = (WORD)Rd16(u + 0);
		WORD dport = (WORD)Rd16(u + 2);
		WORD ulen = (WORD)Rd16(u + 4);
		if (!IsCommandPort(dport)) continue;	// 只关注极域指令口
		int plen = (ulen >= 8 && ihl + ulen <= n) ? (ulen - 8) : (n - ihl - 8);
		if (plen <= 0) continue;

		SniffedPacket pk;
		GetLocalTime(&pk.time);
		pk.srcIp = IpToStr(*(UINT*)(p + 12));
		pk.srcPort = sport;
		pk.dstPort = dport;
		pk.payload.assign(u + 8, u + 8 + plen);
		pk.type = ClassifyPacket(pk.payload);
		EnterCriticalSection(&lock_);
		packs_.push_back(std::move(pk));
		if (packs_.size() > 512) packs_.erase(packs_.begin(), packs_.begin() + 256);	// 环形上限
		LeaveCriticalSection(&lock_);
	}
}

std::vector<SniffedPacket> Sniffer::Snapshot() const {
	if (!lockInit_) return {};
	EnterCriticalSection(const_cast<CRITICAL_SECTION*>(&lock_));
	std::vector<SniffedPacket> out = packs_;
	LeaveCriticalSection(const_cast<CRITICAL_SECTION*>(&lock_));
	return out;
}

size_t Sniffer::Count() const {
	if (!lockInit_) return 0;
	EnterCriticalSection(const_cast<CRITICAL_SECTION*>(&lock_));
	size_t n = packs_.size();
	LeaveCriticalSection(const_cast<CRITICAL_SECTION*>(&lock_));
	return n;
}

bool Sniffer::SendPayload(const std::vector<BYTE>& payload,
	const std::wstring& dstIp, WORD port, std::wstring* err) {
	WSADATA wsa = {};
	bool weInit = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
	bool ok = false;
	SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (s == INVALID_SOCKET) {
		if (err) *err = L"创建 UDP 套接字失败";
	} else {
		// 广播地址（末段 .255 或 255.255.255.255）需要显式开启 SO_BROADCAST
		if (dstIp.size() > 4 && dstIp.compare(dstIp.size() - 4, 4, L".255") == 0) {
			BOOL bc = TRUE;
			setsockopt(s, SOL_SOCKET, SO_BROADCAST, (char*)&bc, sizeof(bc));
		}
		sockaddr_in da = {};
		da.sin_family = AF_INET;
		da.sin_port = htons(port);
		InetPtonW(AF_INET, dstIp.c_str(), &da.sin_addr);
		int r = sendto(s, (const char*)payload.data(), (int)payload.size(), 0,
			(sockaddr*)&da, sizeof(da));
		if (r == SOCKET_ERROR) {
			if (err) *err = L"sendto 失败（错误 " + std::to_wstring(WSAGetLastError()) + L"）";
		} else ok = true;
		closesocket(s);
	}
	if (weInit) WSACleanup();
	return ok;
}

int Sniffer::FloodSubnet(const std::vector<BYTE>& payload, WORD port,
	int prefixLen, std::wstring* report) {
	// ★ Winsock 必须先初始化（gethostname 依赖；SendPayload 内部的
	//   WSAStartup 时机晚于本函数的地址枚举）
	WSADATA wsaF = {};
	bool weInitF = (WSAStartup(MAKEWORD(2, 2), &wsaF) == 0);
	// 取本机首个非环回 IPv4
	char host[256] = {};
	if (gethostname(host, 256) != 0) {
		if (weInitF) WSACleanup();
		if (report) *report = L"gethostname 失败";
		return 0;
	}
	hostent* he = gethostbyname(host);
	if (!he || !he->h_addr_list[0]) {
		if (weInitF) WSACleanup();
		if (report) *report = L"未获取本机 IP";
		return 0;
	}
	IN_ADDR self = *(IN_ADDR*)he->h_addr_list[0];
	// 掩码（机房常态 /24；可传其它前缀）
	if (prefixLen <= 0 || prefixLen > 32) prefixLen = 24;
	ULONG mask = (prefixLen == 0) ? 0 : (prefixLen >= 32 ? 0xFFFFFFFFul : ~((1ul << (32 - prefixLen)) - 1));
	mask = htonl(mask);
	ULONG net = self.S_un.S_addr & mask;

	std::wstring rep;
	int sent = 0;
	// 1) 子网定向广播（一包全达；交换机未过滤广播时最有效）
	{
		IN_ADDR bc;
		bc.S_un.S_addr = net | (~mask);
		if (bc.S_un.S_addr != self.S_un.S_addr) {
			wchar_t ip[64];
			InetNtopW(AF_INET, &bc, ip, 64);
			if (SendPayload(payload, ip, port)) { sent++; rep += std::wstring(L"广播 ") + ip + L" OK; "; }
		}
	}
	// 2) 逐 IP 单播（广播被过滤时的双保险，跳过自己与网络地址）
	for (ULONG host = 1; host <= (ntohl(~mask) - 1) && host < 1024; host++) {
		IN_ADDR a;
		a.S_un.S_addr = net | htonl(host);
		if (a.S_un.S_addr == self.S_un.S_addr) continue;
		wchar_t ip[64];
		InetNtopW(AF_INET, &a, ip, 64);
		if (SendPayload(payload, ip, port)) sent++;
	}
	rep += std::to_wstring(sent) + L" 目标已发送";
	if (report) *report = rep;
	if (weInitF) WSACleanup();
	return sent;
}

bool Sniffer::Replay(size_t index, const std::wstring& dstIp, WORD port,
	std::wstring* err) const {
	if (!lockInit_) { if (err) *err = L"嗅探器未启动"; return false; }
	EnterCriticalSection(const_cast<CRITICAL_SECTION*>(&lock_));
	bool have = index < packs_.size();
	std::vector<BYTE> payload = have ? packs_[index].payload : std::vector<BYTE>();
	LeaveCriticalSection(const_cast<CRITICAL_SECTION*>(&lock_));
	if (!have) { if (err) *err = L"包序号越界"; return false; }
	return SendPayload(payload, dstIp, port, err);
}

// ---- 落盘 / 读取 ----

static std::wstring TempPath(const wchar_t* name) {
	wchar_t t[MAX_PATH] = {};
	GetTempPathW(MAX_PATH, t);
	return std::wstring(t) + name;
}

static std::wstring HexOf(const std::vector<BYTE>& v) {
	wchar_t one[8];
	std::wstring s;
	for (size_t i = 0; i < v.size(); i++) {
		swprintf_s(one, L"%02X ", v[i]);
		s += one;
		if ((i & 31) == 31) s += L"\r\n      ";
	}
	return s;
}

std::wstring Sniffer::DumpFiles(const std::vector<SniffedPacket>& packs) {
	// 机器可读 .bin：'JYSN' + u16 count + { u32 len + bytes }*
	std::wstring binPath = TempPath(L"JiYuTrainer-sniff.bin");
	FILE* fb = nullptr;
	_wfopen_s(&fb, binPath.c_str(), L"wb");
	if (fb) {
		const BYTE magic[4] = { 'J','Y','S','N' };
		fwrite(magic, 1, 4, fb);
		WORD cnt = (WORD)packs.size();
		fwrite(&cnt, 1, 2, fb);
		for (auto& p : packs) {
			DWORD len = (DWORD)p.payload.size();
			fwrite(&len, 1, 4, fb);
			fwrite(p.payload.data(), 1, len, fb);
		}
		fclose(fb);
	}
	// 教师端点汇总（源IP:源端口 → 包数，即"老师端口"）
	std::map<std::wstring, int, std::less<>> endpoints;
	for (auto& p : packs) {
		wchar_t ep[128];
		swprintf_s(ep, L"%s:%u", p.srcIp.c_str(), p.srcPort);
		endpoints[ep]++;
	}
	// 人读 .log（UTF-8 BOM）
	std::wstring logPath = TempPath(L"JiYuTrainer-sniff.log");
	FILE* f = nullptr;
	_wfopen_s(&f, logPath.c_str(), L"wb");
	if (f) {
		const BYTE bom[] = { 0xEF, 0xBB, 0xBF };
		fwrite(bom, 1, 3, f);
		fprintf(f, "JiYuTrainer UDP 4704/4705 指令口嗅探日志\r\n");
		fprintf(f, "捕获包数: %zu\r\n", packs.size());
		if (!endpoints.empty()) {
			fprintf(f, "教师端点（源IP:源端口 = 包数，可用于反向回发）:\r\n");
			for (auto& kv : endpoints) {
				char ep[256];
				WideCharToMultiByte(CP_UTF8, 0, kv.first.c_str(), -1, ep, sizeof(ep), nullptr, nullptr);
				fprintf(f, "  %s x%d\r\n", ep, kv.second);
			}
		}
		fprintf(f, "\r\n");
		char line[4096];
		char src[64], ts[32], type[64];
		for (size_t i = 0; i < packs.size(); i++) {
			auto& p = packs[i];
			sprintf_s(ts, "%02u:%02u:%02u.%03u", p.time.wHour, p.time.wMinute, p.time.wSecond, p.time.wMilliseconds);
			{
				std::wstring ipw = p.srcIp;
				WideCharToMultiByte(CP_UTF8, 0, ipw.c_str(), -1, src, sizeof(src), nullptr, nullptr);
			}
			{
				WideCharToMultiByte(CP_UTF8, 0, p.type.c_str(), -1, type, sizeof(type), nullptr, nullptr);
			}
			snprintf(line, sizeof(line), "#%03zu [%s] %s src=%s:%u -> :%u len=%zu\r\n",
				i + 1, type, ts, src, p.srcPort, p.dstPort, p.payload.size());
			fwrite(line, 1, strlen(line), f);
			// hex（复用宽字符转换，简单起见逐字节写）
			fprintf(f, "  hex: ");
			for (size_t j = 0; j < p.payload.size(); j++) {
				fprintf(f, "%02X ", p.payload[j]);
				if ((j & 31) == 31) fprintf(f, "\r\n       ");
			}
			fprintf(f, "\r\n\r\n");
		}
		fclose(f);
	}
	return logPath;
}

std::vector<SniffedPacket> Sniffer::LoadBin() {
	std::vector<SniffedPacket> out;
	FILE* fb = nullptr;
	_wfopen_s(&fb, TempPath(L"JiYuTrainer-sniff.bin").c_str(), L"rb");
	if (!fb) return out;
	BYTE magic[4] = {};
	if (fread(magic, 1, 4, fb) == 4 && memcmp(magic, "JYSN", 4) == 0) {
		WORD cnt = 0;
		if (fread(&cnt, 1, 2, fb) == 2) {
			for (int i = 0; i < cnt; i++) {
				DWORD len = 0;
				if (fread(&len, 1, 4, fb) != 4 || len > 65536) break;
				SniffedPacket p;
				p.payload.resize(len);
				if (len && fread(p.payload.data(), 1, len, fb) != len) break;
				p.dstPort = 4705;
				out.push_back(std::move(p));
			}
		}
	}
	fclose(fb);
	return out;
}

} // namespace udp_sniffer
