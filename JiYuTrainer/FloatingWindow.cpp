// FloatingWindow.cpp - 圆形悬浮窗 + 拾取覆盖模式
// 正常模式：圆形图标，拖拽、左键切换主窗口、右键菜单
// 拾取模式：全屏透明覆盖，用户点击目标窗口 → SetWindowDisplayAffinity
#include "FloatingWindow.h"
#include "MythwareExt.h"
#include "NTDExt.h"
#include "Resource.h"
#include <tlhelp32.h>
#include <cstdio>
#include <cwchar>
#include <vector>
#include <string>
#include <algorithm>

#define FLOAT_SIZE 33

// 主窗口菜单命令 ID（在 JiYuTrainerUI/resource.h 定义为 32776）
#ifndef IDM_SHOWMAIN
#define IDM_SHOWMAIN 32776
#endif

// ── 从图标掩码生成窗口形状区域 ────────────────────────
static HRGN CreateRgnFromIconMask(HBITMAP hbmMask, int w, int h) {
	if (!hbmMask) return nullptr;
	HDC hdc = ::GetDC(NULL);
	HDC memDC = ::CreateCompatibleDC(hdc);
	::ReleaseDC(NULL, hdc);
	if (!memDC) return nullptr;
	::SelectObject(memDC, hbmMask);

	BITMAPINFOHEADER bih = {};
	bih.biSize = sizeof(BITMAPINFOHEADER);
	bih.biWidth = w;
	bih.biHeight = h;
	bih.biPlanes = 1;
	bih.biBitCount = 1;
	bih.biCompression = BI_RGB;

	BYTE* bits = new BYTE[w * h];
	if (!bits) { ::DeleteDC(memDC); return nullptr; }
	::GetDIBits(memDC, hbmMask, 0, h, bits, (BITMAPINFO*)&bih, DIB_RGB_COLORS);

	HRGN hRgn = ::CreateRectRgn(0, 0, 0, 0);
	for (int y = 0; y < h; y++) {
		int row = h - 1 - y;
		BYTE* rowBits = bits + row * ((w + 7) / 8);
		int xStart = -1;
		for (int x = 0; x <= w; x++) {
			bool opaque = (x < w) && !(rowBits[x >> 3] & (0x80 >> (x & 7)));
			if (opaque && xStart < 0) xStart = x;
			if (!opaque && xStart >= 0) {
				HRGN hLine = ::CreateRectRgn(xStart, y, x, y + 1);
				::CombineRgn(hRgn, hRgn, hLine, RGN_OR);
				::DeleteObject(hLine);
				xStart = -1;
			}
		}
	}
	delete[] bits;
	::DeleteDC(memDC);
	return hRgn;
}

// ── 前置声明（文件后面定义） ──────────────────────────
static void DrawGradientBg(HDC hdc, const RECT& rc, COLORREF topColor, COLORREF bottomColor);

// ── 构造 / 析构 ──────────────────────────────────────
FloatingWindow::FloatingWindow(HWND hMainWnd, HINSTANCE hInst)
	: m_hMainWnd(hMainWnd), m_hInst(hInst) {
}

FloatingWindow::~FloatingWindow() {
	Destroy();
}

// ── 防屏录 ───────────────────────────────────────────
// 对指定窗口设置防屏录，返回是否「实际生效」。
// ★ 关键：SetWindowDisplayAffinity 只允许操作本进程窗口，跨进程直接调用
//   会返回 ERROR_ACCESS_DENIED(5)。必须走 NTDExt 的注入链：对其它进程
//   注入 JyuHideHook.dll 并在其进程内调用 RemoteSetAffinity（见 NTDExt.cpp）。
// 极域 GDI BitBlt 抓屏只尊重 WDA_MONITOR，故优先 1；失败再试 0x11（WGC/OBS 现代录屏）。
// 跨进程 GetWindowDisplayAffinity 查询不可靠，因此以注入链返回值为成功判据。
static bool SetAntiCapture(HWND hWnd) {
	if (!hWnd || !::IsWindow(hWnd)) return false;
	if (NTDExt::ApplyWindowDisplayAffinityTo(hWnd, WDA_MONITOR)) return true;
	if (NTDExt::ApplyWindowDisplayAffinityTo(hWnd, WDA_EXCLUDEFROMCAPTURE)) return true;
	return false;
}

// ── 防屏录成功提示：无焦点、自动淡出的轻量 Toast ──────
static const wchar_t* const kJyuToastClass = L"JyuAntiCaptureToast";

struct ToastCtx {
	std::wstring text;
	int alpha = 0;
	int stage = 0;   // 0=淡入 1=停留 2=淡出
};

static LRESULT CALLBACK ToastWndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
	ToastCtx* c = (ToastCtx*)::GetWindowLongPtrW(h, GWLP_USERDATA);
	switch (m) {
	case WM_TIMER:
		if (w != 1 || !c) break;
		if (c->stage == 0) {
			c->alpha += 40;
			if (c->alpha >= 235) { c->alpha = 235; c->stage = 1; ::SetTimer(h, 1, 1400, NULL); }
			::SetLayeredWindowAttributes(h, 0, (BYTE)c->alpha, LWA_ALPHA);
		} else if (c->stage == 1) {
			c->stage = 2;
			::SetTimer(h, 1, 35, NULL);
		} else {
			c->alpha -= 32;
			if (c->alpha <= 0) { ::DestroyWindow(h); return 0; }
			::SetLayeredWindowAttributes(h, 0, (BYTE)c->alpha, LWA_ALPHA);
		}
		return 0;
	case WM_PAINT: {
		PAINTSTRUCT ps;
		HDC hdc = ::BeginPaint(h, &ps);
		RECT rc; ::GetClientRect(h, &rc);
		HDC mem = ::CreateCompatibleDC(hdc);
		HBITMAP bm = ::CreateCompatibleBitmap(hdc, rc.right, rc.bottom);
		HGDIOBJ oldBm = ::SelectObject(mem, bm);
		HBRUSH brBg = ::CreateSolidBrush(RGB(30, 36, 46));
		HPEN pen = ::CreatePen(PS_SOLID, 1, RGB(70, 82, 100));
		HGDIOBJ oldBr = ::SelectObject(mem, brBg);
		HGDIOBJ oldPen = ::SelectObject(mem, pen);
		::RoundRect(mem, 0, 0, rc.right - 1, rc.bottom - 1, 18, 18);
		// 绿色圆形底
		HBRUSH brOk = ::CreateSolidBrush(RGB(46, 204, 113));
		HGDIOBJ oldOk = ::SelectObject(mem, brOk);
		::SelectObject(mem, ::GetStockObject(NULL_PEN));
		::Ellipse(mem, 18, 20, 46, 48);
		::SelectObject(mem, oldOk);
		::DeleteObject(brOk);
		// 白色对勾
		HPEN penTick = ::CreatePen(PS_SOLID, 3, RGB(255, 255, 255));
		HGDIOBJ oldTick = ::SelectObject(mem, penTick);
		::MoveToEx(mem, 25, 34, NULL);
		::LineTo(mem, 30, 39);
		::LineTo(mem, 39, 28);
		::SelectObject(mem, oldTick);
		::DeleteObject(penTick);
		// 文字
		HFONT font = ::CreateFontW(-20, 0, 0, 0, FW_MEDIUM, 0, 0, 0,
			DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
			CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei");
		HGDIOBJ oldFont = ::SelectObject(mem, font);
		::SetBkMode(mem, TRANSPARENT);
		::SetTextColor(mem, RGB(245, 248, 252));
		RECT tr = { 56, 0, rc.right - 8, rc.bottom };
		::DrawTextW(mem, c ? c->text.c_str() : L"防屏录成功", -1, &tr,
			DT_LEFT | DT_VCENTER | DT_SINGLELINE);
		::SelectObject(mem, oldFont);
		::DeleteObject(font);
		::BitBlt(hdc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
		::SelectObject(mem, oldPen); ::DeleteObject(pen);
		::SelectObject(mem, oldBr); ::DeleteObject(brBg);
		::SelectObject(mem, oldBm); ::DeleteObject(bm);
		::DeleteDC(mem);
		::EndPaint(h, &ps);
		return 0;
	}
	case WM_DESTROY:
		::KillTimer(h, 1);
		if (c) { ::SetWindowLongPtrW(h, GWLP_USERDATA, 0); delete c; }
		return 0;
	}
	return ::DefWindowProcW(h, m, w, l);
}

static void ShowAntiCaptureToast(const wchar_t* text = L"防屏录成功") {
	static bool s_reg = false;
	HINSTANCE inst = ::GetModuleHandleW(NULL);
	if (!s_reg) {
		WNDCLASSEXW wc = {};
		wc.cbSize = sizeof(wc);
		wc.lpfnWndProc = ToastWndProc;
		wc.hInstance = inst;
		wc.hCursor = ::LoadCursorW(NULL, IDC_ARROW);
		wc.hbrBackground = nullptr;
		wc.lpszClassName = kJyuToastClass;
		if (!::RegisterClassExW(&wc)) return;
		s_reg = true;
	}
	// 旧 Toast 未消失时先销毁，避免叠层
	HWND old = ::FindWindowW(kJyuToastClass, NULL);
	if (old) ::DestroyWindow(old);

	const int w = 260, h = 68;
	int sw = ::GetSystemMetrics(SM_CXSCREEN);
	int sh = ::GetSystemMetrics(SM_CYSCREEN);
	int x = (sw - w) / 2;
	int y = sh - h - 120;
	if (y < 0) y = (sh - h) / 2;

	ToastCtx* c = new ToastCtx();
	c->text = text ? text : L"防屏录成功";
	HWND hToast = ::CreateWindowExW(
		WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
		kJyuToastClass, L"", WS_POPUP,
		x, y, w, h, NULL, NULL, inst, NULL);
	if (!hToast) { delete c; return; }
	::SetWindowLongPtrW(hToast, GWLP_USERDATA, (LONG_PTR)c);
	HRGN rgn = ::CreateRoundRectRgn(0, 0, w + 1, h + 1, 18, 18);
	if (rgn) ::SetWindowRgn(hToast, rgn, TRUE);  // 系统接管 rgn，勿 DeleteObject
	::SetLayeredWindowAttributes(hToast, 0, 0, LWA_ALPHA);
	::SetWindowPos(hToast, HWND_TOPMOST, 0, 0, 0, 0,
		SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
	::SetTimer(hToast, 1, 30, NULL);
	::InvalidateRect(hToast, NULL, TRUE);
}

bool FloatingWindow::ApplyAntiCapture(HWND hWnd) {
	return SetAntiCapture(hWnd);
}

// ── 是否本进程窗口 ───────────────────────────────────
bool FloatingWindow::IsOwnWindow(HWND h) {
	if (!h) return true;
	DWORD pid = 0;
	::GetWindowThreadProcessId(h, &pid);
	return pid == ::GetCurrentProcessId();
}

// ── 跟踪外部前台窗口 ─────────────────────────────────
void FloatingWindow::TrackExternalForeground() {
	HWND fg = ::GetForegroundWindow();
	if (fg && !IsOwnWindow(fg)) m_hLastExternal = fg;
}

// ── 最小化焦点窗口 ───────────────────────────────────
void FloatingWindow::MinimizeFocusWindow() {
	HWND hFg = ::GetForegroundWindow();
	if (hFg && !IsOwnWindow(hFg)) {
		::ShowWindow(hFg, SW_MINIMIZE);
		return;
	}
	if (m_hLastExternal && ::IsWindow(m_hLastExternal) &&
		::IsWindowVisible(m_hLastExternal) && !::IsIconic(m_hLastExternal) &&
		!IsOwnWindow(m_hLastExternal)) {
		::ShowWindow(m_hLastExternal, SW_MINIMIZE);
	}
}

// ── 绘制悬浮窗内容 ──────────────────────────────────
void FloatingWindow::DrawContent(HDC hdc, int sz) {
	if (m_hIcon) {
		::DrawIconEx(hdc, 0, 0, m_hIcon, sz, sz, 0, NULL, DI_NORMAL);
	} else {
		HBRUSH hBg = ::CreateSolidBrush(RGB(60, 60, 70));
		HBRUSH hOld = (HBRUSH)::SelectObject(hdc, hBg);
		::Ellipse(hdc, 0, 0, sz + 1, sz + 1);
		::SelectObject(hdc, hOld);
		::DeleteObject(hBg);
	}

	if (m_hovered) {
		HBRUSH hOldBr = (HBRUSH)::SelectObject(hdc, ::GetStockObject(NULL_BRUSH));
		HPEN hPen, hOldPen;
		hPen = ::CreatePen(PS_SOLID, 1, RGB(60, 120, 200));
		hOldPen = (HPEN)::SelectObject(hdc, hPen);
		::Ellipse(hdc, 0, 0, sz, sz);
		::SelectObject(hdc, hOldPen); ::DeleteObject(hPen);
		hPen = ::CreatePen(PS_SOLID, 2, RGB(100, 160, 230));
		hOldPen = (HPEN)::SelectObject(hdc, hPen);
		::Ellipse(hdc, 1, 1, sz - 1, sz - 1);
		::SelectObject(hdc, hOldPen); ::DeleteObject(hPen);
		hPen = ::CreatePen(PS_SOLID, 2, RGB(160, 200, 255));
		hOldPen = (HPEN)::SelectObject(hdc, hPen);
		::Ellipse(hdc, 2, 2, sz - 2, sz - 2);
		::SelectObject(hdc, hOldPen); ::DeleteObject(hPen);
		::SelectObject(hdc, hOldBr);
	}
}

// ── 创建悬浮窗 ───────────────────────────────────────
bool FloatingWindow::Create() {
	// 0. 创建隐形 owner 窗口
	static bool s_ownerClass = false;
	if (!s_ownerClass) {
		WNDCLASSEXW oc = {};
		oc.cbSize = sizeof(WNDCLASSEX);
		oc.lpfnWndProc = ::DefWindowProcW;
		oc.hInstance = m_hInst;
		oc.lpszClassName = L"JyuHiddenOwner";
		::RegisterClassExW(&oc);
		s_ownerClass = true;
	}
	// ★ hidden owner owned 于主窗口 → Windows owned 规则自动保证 z-order 在主窗口之上
	m_hOwnerHidden = ::CreateWindowExW(
		WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
		L"JyuHiddenOwner", L"",
		WS_POPUP, -10000, -10000, 1, 1,
		m_hMainWnd, NULL, m_hInst, NULL);
	if (m_hOwnerHidden) {
		::SetWindowPos(m_hOwnerHidden, HWND_TOPMOST, -10000, -10000, 1, 1,
			SWP_NOACTIVATE | SWP_SHOWWINDOW);
	}

	// 1. 加载图标
	m_hIcon = ::LoadIconW(m_hInst, MAKEINTRESOURCEW(IDI_APP_MAIN));
	if (!m_hIcon) m_hIcon = ::LoadIcon(NULL, IDI_APPLICATION);
	if (!m_hIcon) return false;

	// 2. 获取图标尺寸 + 掩码
	int iconW = FLOAT_SIZE, iconH = FLOAT_SIZE;
	HBITMAP hbmMask = nullptr;
	ICONINFO ii = {};
	if (::GetIconInfo(m_hIcon, &ii)) {
		iconW = ii.xHotspot * 2;
		iconH = ii.yHotspot * 2;
		hbmMask = ii.hbmMask;
		if (ii.hbmColor) ::DeleteObject(ii.hbmColor);
	}

	// 3. 注册悬浮窗类
	static bool s_classRegistered = false;
	if (!s_classRegistered) {
		WNDCLASSEXW wc = {};
		wc.cbSize = sizeof(WNDCLASSEX);
		wc.lpfnWndProc = WndProc;
		wc.hInstance = m_hInst;
		wc.hCursor = ::LoadCursor(NULL, IDC_ARROW);
		wc.hbrBackground = (HBRUSH)::GetStockObject(BLACK_BRUSH);
		wc.lpszClassName = L"JyuFloatingWnd";
		ATOM atom = ::RegisterClassExW(&wc);
		DWORD err1 = ::GetLastError();
		if (!atom && err1 != ERROR_CLASS_ALREADY_EXISTS) {
			if (hbmMask) ::DeleteObject(hbmMask);
			return false;
		}
		s_classRegistered = true;
	}

	// ★ 4. 注册拾取覆盖窗口类
	static bool s_pickClassRegistered = false;
	if (!s_pickClassRegistered) {
		WNDCLASSEXW pc = {};
		pc.cbSize = sizeof(WNDCLASSEX);
		pc.lpfnWndProc = PickOverlayWndProc;
		pc.hInstance = m_hInst;
		pc.hCursor = ::LoadCursor(NULL, IDC_CROSS);  // 十字光标
		pc.hbrBackground = (HBRUSH)::GetStockObject(BLACK_BRUSH);
		pc.lpszClassName = L"JyuPickOverlay";
		ATOM atom = ::RegisterClassExW(&pc);
		DWORD err = ::GetLastError();
		if (!atom && err != ERROR_CLASS_ALREADY_EXISTS) {
			if (hbmMask) ::DeleteObject(hbmMask);
			return false;
		}
		s_pickClassRegistered = true;
	}

	// 5. 创建悬浮窗
	m_hWnd = ::CreateWindowExW(
		WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
		L"JyuFloatingWnd", L"",
		WS_POPUP, 0, 0, iconW, iconH,
		m_hOwnerHidden, NULL, m_hInst, this);

	if (!m_hWnd) {
		if (hbmMask) ::DeleteObject(hbmMask);
		return false;
	}

	// 6. 从图标掩码生成贴合形状的窗口区域
	HRGN hRgn = nullptr;
	if (hbmMask) {
		hRgn = CreateRgnFromIconMask(hbmMask, iconW, iconH);
		::DeleteObject(hbmMask);
	}
	if (hRgn) {
		::SetWindowRgn(m_hWnd, hRgn, TRUE);
	} else {
		hRgn = ::CreateEllipticRgn(0, 0, iconW + 1, iconH + 1);
		::SetWindowRgn(m_hWnd, hRgn, TRUE);
	}

	// 7. 初始位置 + 显示
	int sw = ::GetSystemMetrics(SM_CXSCREEN);
	::SetWindowPos(m_hWnd, HWND_TOPMOST, (sw - iconW) / 2, 2,
		iconW, iconH, SWP_NOACTIVATE);

	::ShowWindow(m_hWnd, SW_SHOW);
	ApplyAntiCapture(m_hWnd);
	::SetTimer(m_hWnd, 1, 400, NULL);

	return true;
}

// ── 销毁悬浮窗 ───────────────────────────────────────
void FloatingWindow::Destroy() {
	ExitPickMode();

	if (m_hWnd && ::IsWindow(m_hWnd)) {
		::KillTimer(m_hWnd, 1);
		::DestroyWindow(m_hWnd);
	}
	if (m_hOwnerHidden && ::IsWindow(m_hOwnerHidden)) {
		::DestroyWindow(m_hOwnerHidden);
	}
	if (m_hIcon) { ::DestroyIcon(m_hIcon); m_hIcon = nullptr; }
	m_hWnd = nullptr;
	m_hOwnerHidden = nullptr;
}

// ── 显示/隐藏切换 ─────────────────────────────────────
void FloatingWindow::Toggle() {
	if (!m_hWnd) return;
	if (::IsWindowVisible(m_hWnd))
		::ShowWindow(m_hWnd, SW_HIDE);
	else
		::ShowWindow(m_hWnd, SW_SHOW);
}

// ── 复位位置 ─────────────────────────────────────────
void FloatingWindow::ResetPos() {
	if (!m_hWnd) return;
	RECT rc; ::GetWindowRect(m_hWnd, &rc);
	int w = rc.right - rc.left, h = rc.bottom - rc.top;
	int sw = ::GetSystemMetrics(SM_CXSCREEN);
	::SetWindowPos(m_hWnd, HWND_TOPMOST, (sw - w) / 2, 2, w, h, SWP_NOACTIVATE);
}

// ═════════════════════════════════════════════════════
// ★ 拾取模式：全屏透明覆盖窗口
// ═════════════════════════════════════════════════════

void FloatingWindow::EnterPickMode() {
	if (m_pickMode) return;
	m_pickMode = true;

	// 隐藏圆形悬浮窗（让目标窗口暴露出来）
	if (m_hWnd) ::ShowWindow(m_hWnd, SW_HIDE);

	int sw = ::GetSystemMetrics(SM_CXSCREEN);
	int sh = ::GetSystemMetrics(SM_CYSCREEN);

	// 创建全屏透明覆盖窗口
	m_hPickOverlay = ::CreateWindowExW(
		WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_LAYERED,
		L"JyuPickOverlay", L"",
		WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
		0, 0, sw, sh,
		m_hOwnerHidden, NULL, m_hInst, this);

	if (!m_hPickOverlay) {
		m_pickMode = false;
		if (m_hWnd) ::ShowWindow(m_hWnd, SW_SHOW);
		return;
	}

	// 设为几乎全透明（alpha=1），完全不透明时鼠标穿透，必须 >= 1
	::SetLayeredWindowAttributes(m_hPickOverlay, 0, 1, LWA_ALPHA);

	::SetWindowPos(m_hPickOverlay, HWND_TOPMOST, 0, 0, sw, sh,
		SWP_NOACTIVATE | SWP_SHOWWINDOW);

	// 提示：让主窗口显示一个气泡
	if (m_hMainWnd && ::IsWindow(m_hMainWnd) && !::IsWindowVisible(m_hMainWnd)) {
		::ShowWindow(m_hMainWnd, SW_SHOWNOACTIVATE);
	}
}

void FloatingWindow::ExitPickMode() {
	if (!m_pickMode) return;
	m_pickMode = false;

	if (m_hPickOverlay && ::IsWindow(m_hPickOverlay)) {
		::DestroyWindow(m_hPickOverlay);
	}
	m_hPickOverlay = nullptr;

	// 恢复圆形悬浮窗
	if (m_hWnd && ::IsWindow(m_hWnd)) {
		::ShowWindow(m_hWnd, SW_SHOW);
	}
}

// ── 覆盖窗口过程（静态转发） ──────────────────────────
LRESULT CALLBACK FloatingWindow::PickOverlayWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
	FloatingWindow* self = nullptr;
	if (msg == WM_NCCREATE) {
		CREATESTRUCT* cs = (CREATESTRUCT*)lParam;
		self = (FloatingWindow*)cs->lpCreateParams;
		if (self) ::SetWindowLongPtr(hWnd, GWLP_USERDATA, (LONG_PTR)self);
	} else {
		self = (FloatingWindow*)::GetWindowLongPtr(hWnd, GWLP_USERDATA);
	}
	if (self) return self->OnPickOverlayMessage(hWnd, msg, wParam, lParam);
	return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}

LRESULT FloatingWindow::OnPickOverlayMessage(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
	switch (msg) {

	case WM_PAINT: {
		// ★ 全屏渐变遮罩（加深版 + 艺术渐变）
		PAINTSTRUCT ps;
		HDC hdc = ::BeginPaint(hWnd, &ps);
		if (hdc) {
			int sw = ::GetSystemMetrics(SM_CXSCREEN);
			int sh = ::GetSystemMetrics(SM_CYSCREEN);
			RECT rc = { 0, 0, sw, sh };

			// ★ 垂直渐变：顶部深夜蓝 → 底部暗紫蓝
			DrawGradientBg(hdc, rc, RGB(18, 32, 72), RGB(8, 16, 42));

			// ★ 中心光晕（径向渐变感：中心区域稍亮）
			HBRUSH hGlow = ::CreateSolidBrush(RGB(30, 55, 130));
			// 用多圈半透明椭圆模拟中心光效
			for (int i = 0; i < 5; i++) {
				int size = 300 - i * 40;
				RECT rcG = { sw / 2 - size, sh / 2 - size - 20, sw / 2 + size, sh / 2 + size - 20 };
				::FillRect(hdc, &rcG, hGlow);
			}
			::DeleteObject(hGlow);

			// ★ 画中心提示文字（加大字号 + 阴影）
			::SetBkMode(hdc, TRANSPARENT);
			HFONT hFont = ::CreateFontW(42, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
				DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
				DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei");
			HFONT hOld = (HFONT)::SelectObject(hdc, hFont);
			RECT rcText = { sw / 2 - 400, sh / 2 - 60, sw / 2 + 400, sh / 2 - 10 };

			// 文字阴影
			::SetTextColor(hdc, RGB(0, 0, 0));
			::SetTextCharacterExtra(hdc, 0);
			RECT rcShadow = { rcText.left + 2, rcText.top + 2, rcText.right + 2, rcText.bottom + 2 };
			::DrawTextW(hdc, L"点击要防屏录的窗口", -1, &rcShadow, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
			// 主文字
			::SetTextColor(hdc, RGB(255, 255, 255));
			::DrawTextW(hdc, L"点击要防屏录的窗口", -1, &rcText, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

			// 副文字提示
			HFONT hFont2 = ::CreateFontW(22, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
				DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
				DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei");
			HFONT hOld2 = (HFONT)::SelectObject(hdc, hFont2);
			RECT rcSub = { sw / 2 - 400, sh / 2 + 10, sw / 2 + 400, sh / 2 + 50 };
			::SetTextColor(hdc, RGB(200, 210, 240));
			::DrawTextW(hdc, L"右键取消  |  ESC 退出", -1, &rcSub, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
			::SelectObject(hdc, hOld2);
			::DeleteObject(hFont2);

			::SelectObject(hdc, hOld);
			::DeleteObject(hFont);
		}
		::EndPaint(hWnd, &ps);
		break;
	}

	case WM_LBUTTONDOWN: {
		::SetLayeredWindowAttributes(hWnd, 0, 0, LWA_ALPHA);  // 先变透明让 WindowFromPoint 穿透
		POINT pt; ::GetCursorPos(&pt);
		::SetLayeredWindowAttributes(hWnd, 0, 1, LWA_ALPHA);  // 恢复

		// 多窗口穿透：一直找到最底层的非自己窗口
		HWND hwnd = ::WindowFromPoint(pt);
		HWND prev = nullptr;
		while (hwnd && hwnd != prev) {
			// 如果是自己的窗口或子窗口，跳过
			if (hwnd == hWnd || ::IsChild(hWnd, hwnd)) {
				prev = hwnd;
				hwnd = ::WindowFromPoint(pt);
				continue;
			}
			// 如果是 JiYuTrainer 自己的窗口，也跳过
			if (IsOwnWindow(hwnd)) {
				prev = hwnd;
				hwnd = ::GetWindow(hwnd, GW_HWNDPREV);
				continue;
			}
			break;
		}

		ExitPickMode();

		if (hwnd && !IsOwnWindow(hwnd)) {
			// 拾取模式：用户主动点击目标窗口，成功才显示「防屏录成功」
			if (ApplyAntiCapture(hwnd)) ShowAntiCaptureToast();
			// 恢复主窗口（如果之前被最小化了）
			if (m_hMainWnd && ::IsWindow(m_hMainWnd)) {
				if (::IsIconic(m_hMainWnd)) {
					::ShowWindow(m_hMainWnd, SW_RESTORE);
				}
			}
		}
		return 0;
	}

	case WM_RBUTTONDOWN: {
		ExitPickMode();
		return 0;
	}

	case WM_KEYDOWN: {
		if (wParam == VK_ESCAPE) {
			ExitPickMode();
			return 0;
		}
		break;
	}

	case WM_DESTROY:
		m_hPickOverlay = nullptr;
		break;
	}
	return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}

// ═════════════════════════════════════════════════════
// 正常圆形悬浮窗消息处理
// ═════════════════════════════════════════════════════

LRESULT CALLBACK FloatingWindow::WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
	FloatingWindow* self = nullptr;
	if (msg == WM_NCCREATE) {
		CREATESTRUCT* cs = (CREATESTRUCT*)lParam;
		self = (FloatingWindow*)cs->lpCreateParams;
		if (self) self->m_hWnd = hWnd;
		::SetWindowLongPtr(hWnd, GWLP_USERDATA, (LONG_PTR)self);
	} else {
		self = (FloatingWindow*)::GetWindowLongPtr(hWnd, GWLP_USERDATA);
	}
	if (self) return self->OnMessage(hWnd, msg, wParam, lParam);
	return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}

LRESULT FloatingWindow::OnMessage(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
	switch (msg) {

	case WM_SIZE:
		if (wParam == SIZE_MINIMIZED) ::ShowWindow(hWnd, SW_RESTORE);
		break;

	case WM_TIMER:
		ApplyAntiCapture(hWnd);
		// ★ hidden owner 已 owned 于主窗口，MainWindow 的 EnumOwnedTopMost 自动处理层级
		//    这里只处理主窗口不可见的场景（主窗口 SW_HIDE 后不再刷 TIMER_AOP）
		if (m_hOwnerHidden && ::IsWindow(m_hOwnerHidden)) {
			bool mainVisible = m_hMainWnd && ::IsWindow(m_hMainWnd) &&
				::IsWindowVisible(m_hMainWnd) && !::IsIconic(m_hMainWnd);
			if (!mainVisible) {
				::SetWindowPos(m_hOwnerHidden, HWND_TOPMOST, 0, 0, 0, 0,
					SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
			}
		}
		TrackExternalForeground();
		break;

	case WM_PAINT: {
		PAINTSTRUCT ps;
		HDC hdc = ::BeginPaint(hWnd, &ps);
		if (hdc) {
			RECT rc; ::GetClientRect(hWnd, &rc);
			int sz = rc.right - rc.left;
			HDC memDC = ::CreateCompatibleDC(hdc);
			if (memDC) {
				HBITMAP memBmp = ::CreateCompatibleBitmap(hdc, sz, sz);
				if (memBmp) {
					HBITMAP hOldBmp = (HBITMAP)::SelectObject(memDC, memBmp);
					DrawContent(memDC, sz);
					::BitBlt(hdc, 0, 0, sz, sz, memDC, 0, 0, SRCCOPY);
					::SelectObject(memDC, hOldBmp);
					::DeleteObject(memBmp);
				}
				::DeleteDC(memDC);
			}
		}
		::EndPaint(hWnd, &ps);
		break;
	}

	case WM_MOUSEMOVE: {
		if (::GetCapture() == hWnd) {
			POINT ptNow; ::GetCursorPos(&ptNow);
			int dx = ptNow.x - m_dragBase.x;
			int dy = ptNow.y - m_dragBase.y;
			if (abs(dx) > 3 || abs(dy) > 3) m_dragging = true;
			if (m_dragging) {
				::SetWindowPos(hWnd, HWND_TOPMOST,
					m_dragStartRect.left + dx, m_dragStartRect.top + dy,
					0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
			}
		}
		if (!m_hovered) {
			m_hovered = true;
			::InvalidateRect(hWnd, NULL, FALSE);
			TRACKMOUSEEVENT tme = { sizeof(TRACKMOUSEEVENT) };
			tme.dwFlags = TME_LEAVE; tme.hwndTrack = hWnd;
			::TrackMouseEvent(&tme);
		}
		break;
	}

	case WM_MOUSELEAVE:
		m_hovered = false;
		::InvalidateRect(hWnd, NULL, FALSE);
		break;

	case WM_LBUTTONDOWN:
		m_dragging = false;
		::GetCursorPos(&m_dragBase);
		::GetWindowRect(hWnd, &m_dragStartRect);
		::SetCapture(hWnd);
		break;

	case WM_LBUTTONUP:
		::ReleaseCapture();
		if (!m_dragging && m_hMainWnd && ::IsWindow(m_hMainWnd)) {
			// ★ 发 WM_COMMAND / IDM_SHOWMAIN 走 MainWindow 统一联动逻辑
			// （隐藏主窗口的同时 → 自动隐藏所有附属窗口；恢复时 → 自动恢复）
			::PostMessage(m_hMainWnd, WM_COMMAND, IDM_SHOWMAIN, 0);
		}
		break;

	case WM_MBUTTONDOWN:
		mythware_ext::ToggleBroadcastWindow();
		break;

	case WM_RBUTTONDOWN:
		ShowContextMenu(hWnd);
		break;

	case WM_DESTROY:
		::KillTimer(hWnd, 1);
		if (m_hIcon) { ::DestroyIcon(m_hIcon); m_hIcon = nullptr; }
		break;

	}
	return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}

// ── 右键菜单 ─────────────────────────────────────────
void FloatingWindow::ShowContextMenu(HWND hWnd) {
	TrackExternalForeground();

	POINT pt; ::GetCursorPos(&pt);
	HMENU hMenu = ::CreatePopupMenu();

	::AppendMenuW(hMenu, MF_STRING, 1,
		(m_hMainWnd && ::IsWindowVisible(m_hMainWnd)) ? L"隐藏面板" : L"打开面板");
	::AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
	::AppendMenuW(hMenu, MF_STRING, 8, L"防屏录拾取...");
	::AppendMenuW(hMenu, MF_STRING, 7, L"退出黑屏");
	::AppendMenuW(hMenu, MF_STRING, 6, L"最小化焦点窗口");
	::AppendMenuW(hMenu, MF_STRING, 2, L"杀掉极域");
	::AppendMenuW(hMenu, MF_STRING, 3, L"解除USB限制");
	::AppendMenuW(hMenu, MF_STRING, 4, L"解除网络限制");
	::AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
	::AppendMenuW(hMenu, MF_STRING, 5, L"退出");

	int cmd = ::TrackPopupMenu(hMenu, TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD,
		pt.x, pt.y, 0, hWnd, NULL);
	::DestroyMenu(hMenu);

	switch (cmd) {
	case 1:
		if (m_hMainWnd && ::IsWindow(m_hMainWnd)) {
			// ★ 统一走 IDM_SHOWMAIN（隐藏→联动隐藏附属；恢复→联动恢复）
			::PostMessage(m_hMainWnd, WM_COMMAND, IDM_SHOWMAIN, 0);
		}
		break;
	case 8:  ShowWindowListDialog(); break;
	case 7:  mythware_ext::ExitBlackScreen(); break;
	case 6:  MinimizeFocusWindow(); break;
	case 2:  mythware_ext::KillMythwareProcess(); break;
	case 3:  mythware_ext::RemoveUSBRestrictions(); break;
	case 4:  mythware_ext::RemoveNetworkRestrictions(); break;
	case 5:  ::PostQuitMessage(0); break;
	}
}

// ═════════════════════════════════════════════════════
// ★ 可前台窗口选择器（任务视图式缩略图卡片）
//    只列出「可成为前台窗口」的候选（等价 Alt+Tab 列表），
//    以并排缩略图卡片展示，蓝色圆角框高亮，点击即屏蔽。
// ═════════════════════════════════════════════════════

// 渐变背景绘制：前半段「全屏透明覆盖拾取模式」仍在使用，定义随旧列表对话框一并迁移至此
static void DrawGradientBg(HDC hdc, const RECT& rc,
	COLORREF topColor, COLORREF bottomColor) {
	TRIVERTEX tv[2] = {
		{ rc.left,  rc.top,
			(USHORT)(GetRValue(topColor) * 256),
			(USHORT)(GetGValue(topColor) * 256),
			(USHORT)(GetBValue(topColor) * 256),
			0xFF00 },
		{ rc.right, rc.bottom,
			(USHORT)(GetRValue(bottomColor) * 256),
			(USHORT)(GetGValue(bottomColor) * 256),
			(USHORT)(GetBValue(bottomColor) * 256),
			0xFF00 },
	};
	GRADIENT_RECT gr = { 0, 1 };
	::GradientFill(hdc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_V);
}

// DWM 缩略图 API 自包含声明：动态加载 dwmapi.dll，避免新增链接依赖
typedef ULONG_PTR JY_HTHUMBNAIL;
struct JY_DWM_THUMBNAIL_PROPERTIES {
	DWORD dwFlags;
	RECT  rcDestination;
	RECT  rcSource;
	BYTE  opacity;
	BOOL  fVisible;
	BOOL  fSourceClientAreaOnly;
};
#define JY_DWM_TNP_RECTDESTINATION       0x00000001
#define JY_DWM_TNP_OPACITY               0x00000004
#define JY_DWM_TNP_VISIBLE               0x00000008
#define JY_DWM_TNP_SOURCECLIENTAREAONLY  0x00000010
#define JY_DWMWA_CLOAKED                 14

typedef HRESULT(WINAPI* PFN_DwmRegisterThumbnail)(HWND, HWND, JY_HTHUMBNAIL*);
typedef HRESULT(WINAPI* PFN_DwmUpdateThumbnailProperties)(JY_HTHUMBNAIL, const JY_DWM_THUMBNAIL_PROPERTIES*);
typedef HRESULT(WINAPI* PFN_DwmUnregisterThumbnail)(JY_HTHUMBNAIL);
typedef HRESULT(WINAPI* PFN_DwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD);

static PFN_DwmRegisterThumbnail         g_fnDwmRegister   = nullptr;
static PFN_DwmUpdateThumbnailProperties g_fnDwmUpdate     = nullptr;
static PFN_DwmUnregisterThumbnail       g_fnDwmUnregister = nullptr;
static PFN_DwmGetWindowAttribute        g_fnDwmGetAttr    = nullptr;

static void EnsureDwmFuncs() {
	static bool s_tried = false;
	if (s_tried) return;
	s_tried = true;
	HMODULE h = ::LoadLibraryW(L"dwmapi.dll");
	if (!h) return;
	g_fnDwmRegister = (PFN_DwmRegisterThumbnail)::GetProcAddress(h, "DwmRegisterThumbnail");
	g_fnDwmUpdate = (PFN_DwmUpdateThumbnailProperties)::GetProcAddress(h, "DwmUpdateThumbnailProperties");
	g_fnDwmUnregister = (PFN_DwmUnregisterThumbnail)::GetProcAddress(h, "DwmUnregisterThumbnail");
	g_fnDwmGetAttr = (PFN_DwmGetWindowAttribute)::GetProcAddress(h, "DwmGetWindowAttribute");
	// 有意不 FreeLibrary：函数指针生命周期与进程一致
}

struct PickItem {
	HWND hwnd = nullptr;
	std::wstring title;
	std::wstring proc;
	JY_HTHUMBNAIL thumb = 0;
	HBITMAP bmpFallback = nullptr;
	RECT card = {};
	RECT preview = {};
};

struct PickerCtx {
	HWND hWnd = nullptr;
	HINSTANCE hInst = nullptr;
	std::vector<PickItem> items;
	int hover = 0;
	int chosen = -1;
	bool applied = false;   // 目标窗口是否已成功设置防屏录
};

static std::wstring GetProcNameByPid(DWORD pid) {
	std::wstring name;
	HANDLE hSnap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (hSnap != INVALID_HANDLE_VALUE) {
		PROCESSENTRY32W pe = { sizeof(pe) };
		if (::Process32FirstW(hSnap, &pe)) {
			do {
				if (pe.th32ProcessID == pid) { name = pe.szExeFile; break; }
			} while (::Process32NextW(hSnap, &pe));
		}
		::CloseHandle(hSnap);
	}
	return name;
}

// 只保留「可成为前台」的窗口：可见、未最小化、顶层、无属主(或 APPWINDOW)、
// 非 TOOLWINDOW / NOACTIVATE、非 DWM cloaked、有标题、尺寸合理、非本进程、非本工具覆盖窗。
static BOOL CALLBACK EnumForegroundCandidates(HWND hwnd, LPARAM lParam) {
	auto* items = (std::vector<PickItem>*)lParam;
	if (!::IsWindowVisible(hwnd) || ::IsIconic(hwnd)) return TRUE;
	if (::GetAncestor(hwnd, GA_ROOT) != hwnd) return TRUE;

	DWORD pid = 0;
	::GetWindowThreadProcessId(hwnd, &pid);
	if (pid == ::GetCurrentProcessId()) return TRUE;

	LONG_PTR ex = ::GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
	if (ex & WS_EX_NOACTIVATE) return TRUE;
	if ((ex & WS_EX_TOOLWINDOW) && !(ex & WS_EX_APPWINDOW)) return TRUE;
	if (::GetWindow(hwnd, GW_OWNER) != NULL && !(ex & WS_EX_APPWINDOW)) return TRUE;

	// UWP / 虚拟桌面后台窗口：DWMWA_CLOAKED 非 0 表示不可前台显示
	if (g_fnDwmGetAttr) {
		DWORD cloaked = 0;
		if (SUCCEEDED(g_fnDwmGetAttr(hwnd, JY_DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked)
			return TRUE;
	}

	wchar_t cls[64] = {};
	::GetClassNameW(hwnd, cls, 64);
	if (!wcscmp(cls, L"JyuPickOverlay") || !wcscmp(cls, L"JyuWndPicker") ||
		!wcscmp(cls, L"JyuWndListPopup") || !wcscmp(cls, L"JyuFloatingWnd"))
		return TRUE;

	wchar_t title[256] = {};
	::GetWindowTextW(hwnd, title, 256);
	if (!title[0]) return TRUE;

	RECT rc = {};
	::GetWindowRect(hwnd, &rc);
	if (rc.right - rc.left < 120 || rc.bottom - rc.top < 80) return TRUE;

	PickItem it;
	it.hwnd = hwnd;
	it.title = title;
	it.proc = GetProcNameByPid(pid);
	items->push_back(it);
	return TRUE;
}

// DWM 缩略图不可用或注册失败时，用 PrintWindow 抓一张图作为卡片预览
static bool IsBitmapMostlyBlank(HBITMAP bm, int w, int h) {
	HDC hdc = ::GetDC(NULL);
	HDC mem = ::CreateCompatibleDC(hdc);
	::ReleaseDC(NULL, hdc);
	if (!mem) return true;
	HGDIOBJ old = ::SelectObject(mem, bm);
	int samples = 0, dark = 0;
	for (int y = 1; y < 8; ++y) {
		for (int x = 1; x < 8; ++x) {
			COLORREF c = ::GetPixel(mem, w * x / 8, h * y / 8);
			++samples;
			if (GetRValue(c) < 12 && GetGValue(c) < 12 && GetBValue(c) < 12) ++dark;
		}
	}
	::SelectObject(mem, old);
	::DeleteDC(mem);
	return samples > 0 && dark * 100 / samples >= 90;
}

static HBITMAP CaptureWindowBitmap(HWND hwnd) {
	RECT rc = {};
	::GetWindowRect(hwnd, &rc);
	int w = rc.right - rc.left, h = rc.bottom - rc.top;
	if (w <= 0 || h <= 0 || w > 4096 || h > 4096) return nullptr;
	HDC src = ::GetWindowDC(hwnd);
	if (!src) return nullptr;
	HDC mem = ::CreateCompatibleDC(src);
	HBITMAP bm = ::CreateCompatibleBitmap(src, w, h);
	HGDIOBJ old = ::SelectObject(mem, bm);
	BOOL ok = ::PrintWindow(hwnd, mem, 0x00000002);  // PW_RENDERFULLCONTENT
	if (!ok) ok = ::PrintWindow(hwnd, mem, 0);
	::SelectObject(mem, old);
	::DeleteDC(mem);
	::ReleaseDC(hwnd, src);
	if (!ok || IsBitmapMostlyBlank(bm, w, h)) {
		::DeleteObject(bm);
		return nullptr;
	}
	return bm;
}

static void LayoutCards(PickerCtx* ctx, int W, int H) {
	int n = (int)ctx->items.size();
	if (n <= 0) return;
	int cols = n < 4 ? n : 4;
	int rows = (n + cols - 1) / cols;
	if (rows > 2) rows = 2;

	int side = (int)(W * 0.06);
	int availW = W - side * 2;
	int gap = (int)(availW * 0.025);
	int cw = (availW - gap * (cols - 1)) / cols;
	int imgH = (int)(cw * 0.62);
	int ch = imgH + 76;
	int top = (int)(H * 0.20);
	int vgap = 28;
	if (rows == 2 && top + ch * 2 + vgap > H - 80)
		top = (H - (ch * 2 + vgap)) / 2;

	for (int i = 0; i < n && i < cols * rows; ++i) {
		int r = i / cols, c = i % cols;
		int x = side + c * (cw + gap);
		int y = top + r * (ch + vgap);
		ctx->items[i].card = { x, y, x + cw, y + ch };
		ctx->items[i].preview = { x + 10, y + 10, x + cw - 10, y + 10 + imgH };
	}
}

static void DrawPicker(HDC hdc, PickerCtx* ctx, int W, int H) {
	HBRUSH bg = ::CreateSolidBrush(RGB(243, 244, 247));
	RECT rc = { 0, 0, W, H };
	::FillRect(hdc, &rc, bg);
	::DeleteObject(bg);

	HFONT fT = ::CreateFontW(26, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
		OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei");
	HFONT fN = ::CreateFontW(17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
		OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei");
	HFONT fS = ::CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
		OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei");

	::SetBkMode(hdc, TRANSPARENT);
	HGDIOBJ oldF = ::SelectObject(hdc, fT);
	::SetTextColor(hdc, RGB(30, 40, 60));
	RECT rTitle = { 0, (int)(H * 0.075), W, (int)(H * 0.075) + 44 };
	::DrawTextW(hdc, L"选择要屏蔽的窗口", -1, &rTitle, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
	::SelectObject(hdc, fS);
	::SetTextColor(hdc, RGB(110, 120, 135));
	RECT rSub = { 0, (int)(H * 0.075) + 46, W, (int)(H * 0.075) + 74 };
	::DrawTextW(hdc, L"仅显示可前台切换的窗口 · 点击卡片或按 Enter 屏蔽 · Esc 取消",
		-1, &rSub, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

	for (int i = 0; i < (int)ctx->items.size(); ++i) {
		auto& it = ctx->items[i];
		RECT c = it.card;
		if (c.right <= c.left) continue;
		bool hot = (i == ctx->hover);

		HBRUSH br = ::CreateSolidBrush(hot ? RGB(255, 255, 255) : RGB(250, 251, 253));
		::FillRect(hdc, &c, br);
		::DeleteObject(br);

		// 无缩略图且无降级位图时给出占位提示
		if (!it.thumb && !it.bmpFallback) {
			HBRUSH ph = ::CreateSolidBrush(RGB(226, 230, 237));
			::FillRect(hdc, &it.preview, ph);
			::DeleteObject(ph);
			::SetTextColor(hdc, RGB(120, 130, 145));
			::SelectObject(hdc, fS);
			::DrawTextW(hdc, L"窗口预览不可用", -1, &it.preview,
				DT_CENTER | DT_VCENTER | DT_SINGLELINE);
		}
		// DWM 缩略图注册失败时的降级位图
		if (!it.thumb && it.bmpFallback) {
			HDC mem = ::CreateCompatibleDC(hdc);
			HGDIOBJ o = ::SelectObject(mem, it.bmpFallback);
			BITMAP bi = {};
			::GetObjectW(it.bmpFallback, sizeof(bi), &bi);
			::SetStretchBltMode(hdc, HALFTONE);
			::StretchBlt(hdc, it.preview.left, it.preview.top,
				it.preview.right - it.preview.left, it.preview.bottom - it.preview.top,
				mem, 0, 0, bi.bmWidth, bi.bmHeight, SRCCOPY);
			::SelectObject(mem, o);
			::DeleteDC(mem);
		}

		// 高亮蓝框画在卡片外圈（缩略图矩形之外），不会被 DWM 合成覆盖
		HPEN pen = ::CreatePen(PS_SOLID, hot ? 4 : 2, hot ? RGB(0, 120, 215) : RGB(214, 219, 228));
		HGDIOBJ op = ::SelectObject(hdc, pen);
		HBRUSH nb = (HBRUSH)::GetStockObject(NULL_BRUSH);
		HGDIOBJ ob = ::SelectObject(hdc, nb);
		::RoundRect(hdc, c.left, c.top, c.right, c.bottom, 14, 14);
		::SelectObject(hdc, ob);
		::SelectObject(hdc, op);
		::DeleteObject(pen);

		RECT rTxt = { c.left + 12, it.preview.bottom + 6, c.right - 12, it.preview.bottom + 30 };
		::SetTextColor(hdc, RGB(35, 45, 60));
		::SelectObject(hdc, fN);
		::DrawTextW(hdc, it.title.c_str(), -1, &rTxt,
			DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
		RECT rProc = { c.left + 12, it.preview.bottom + 30, c.right - 12, it.preview.bottom + 54 };
		::SetTextColor(hdc, RGB(120, 130, 145));
		::SelectObject(hdc, fS);
		::DrawTextW(hdc, it.proc.c_str(), -1, &rProc,
			DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
	}

	::SelectObject(hdc, oldF);
	::DeleteObject(fT);
	::DeleteObject(fN);
	::DeleteObject(fS);
}

static int HitCard(PickerCtx* ctx, int x, int y) {
	for (int i = 0; i < (int)ctx->items.size(); ++i) {
		const RECT& r = ctx->items[i].card;
		if (r.right <= r.left) continue;
		if (x >= r.left && x <= r.right && y >= r.top && y <= r.bottom) return i;
	}
	return -1;
}

static LRESULT CALLBACK PickerWndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
	auto* ctx = (PickerCtx*)::GetWindowLongPtrW(h, GWLP_USERDATA);
	if (!ctx) return ::DefWindowProcW(h, m, w, l);

	switch (m) {
	case WM_ERASEBKGND:
		return 1;

	case WM_PAINT: {
		PAINTSTRUCT ps;
		HDC hdc = ::BeginPaint(h, &ps);
		RECT rc; ::GetClientRect(h, &rc);
		HDC mem = ::CreateCompatibleDC(hdc);
		HBITMAP bm = ::CreateCompatibleBitmap(hdc, rc.right, rc.bottom);
		HGDIOBJ old = ::SelectObject(mem, bm);
		DrawPicker(mem, ctx, rc.right, rc.bottom);
		::BitBlt(hdc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
		::SelectObject(mem, old);
		::DeleteObject(bm);
		::DeleteDC(mem);
		::EndPaint(h, &ps);
		return 0;
	}

	case WM_MOUSEMOVE: {
		int i = HitCard(ctx, (short)LOWORD(l), (short)HIWORD(l));
		if (i >= 0 && i != ctx->hover) {
			ctx->hover = i;
			::InvalidateRect(h, NULL, FALSE);
		}
		return 0;
	}

	case WM_LBUTTONUP: {
		int i = HitCard(ctx, (short)LOWORD(l), (short)HIWORD(l));
		if (i >= 0) { ctx->chosen = i; ::DestroyWindow(h); }
		return 0;
	}

	case WM_RBUTTONUP:
		::DestroyWindow(h);
		return 0;

	case WM_KEYDOWN: {
		int n = (int)ctx->items.size();
		if (w == VK_ESCAPE) { ::DestroyWindow(h); return 0; }
		if (n > 0) {
			if (w == VK_LEFT || w == VK_UP || w == VK_TAB) {
				ctx->hover = (ctx->hover - 1 + n) % n;
				::InvalidateRect(h, NULL, FALSE);
				return 0;
			}
			if (w == VK_RIGHT || w == VK_DOWN) {
				ctx->hover = (ctx->hover + 1) % n;
				::InvalidateRect(h, NULL, FALSE);
				return 0;
			}
			if (w == VK_RETURN || w == VK_SPACE) {
				ctx->chosen = ctx->hover;
				::DestroyWindow(h);
				return 0;
			}
		}
		break;
	}

	case WM_CLOSE:
		::DestroyWindow(h);
		return 0;

	case WM_DESTROY: {
		for (auto& it : ctx->items) {
			if (it.thumb && g_fnDwmUnregister) g_fnDwmUnregister(it.thumb);
			it.thumb = 0;
			if (it.bmpFallback) { ::DeleteObject(it.bmpFallback); it.bmpFallback = nullptr; }
		}
		if (ctx->chosen >= 0 && ctx->chosen < (int)ctx->items.size()) {
			HWND target = ctx->items[ctx->chosen].hwnd;
			// 统一走 SetAntiCapture：0x11 优先、1 回退，并复核实际生效值
			ctx->applied = SetAntiCapture(target);
		}
		return 0;
	}
	}
	return ::DefWindowProcW(h, m, w, l);
}

void FloatingWindow::ShowWindowListDialog() {
	EnsureDwmFuncs();

	// 创建覆盖窗口前先记录真正的前台窗口（覆盖窗口置前会改变 GetForegroundWindow）
	HWND fgBefore = ::GetForegroundWindow();

	static bool s_reg = false;
	if (!s_reg) {
		WNDCLASSEXW wc = {};
		wc.cbSize = sizeof(wc);
		wc.lpfnWndProc = ::DefWindowProcW;
		wc.hInstance = m_hInst;
		wc.hCursor = ::LoadCursorW(NULL, IDC_ARROW);
		wc.hbrBackground = nullptr;
		wc.lpszClassName = L"JyuWndPicker";
		::RegisterClassExW(&wc);
		s_reg = true;
	}

	int sw = ::GetSystemMetrics(SM_CXSCREEN);
	int sh = ::GetSystemMetrics(SM_CYSCREEN);

	PickerCtx ctx;
	ctx.hInst = m_hInst;
	::EnumWindows(EnumForegroundCandidates, (LPARAM)&ctx.items);
	if (ctx.items.empty()) {
		::Beep(300, 300);
		return;
	}
	// 当前前台窗口排到首位，默认高亮它
	for (size_t i = 1; i < ctx.items.size(); ++i) {
		if (ctx.items[i].hwnd == fgBefore) {
			std::swap(ctx.items[0], ctx.items[i]);
			break;
		}
	}
	if (ctx.items.size() > 8) ctx.items.resize(8);  // 最多 4×2 张卡片
	LayoutCards(&ctx, sw, sh);

	HWND hOverlay = ::CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
		L"JyuWndPicker", L"", WS_POPUP | WS_VISIBLE,
		0, 0, sw, sh, m_hOwnerHidden, NULL, m_hInst, NULL);
	if (!hOverlay) return;
	ctx.hWnd = hOverlay;
	::SetWindowLongPtrW(hOverlay, GWLP_USERDATA, (LONG_PTR)&ctx);
	::SetWindowLongPtrW(hOverlay, GWLP_WNDPROC, (LONG_PTR)PickerWndProc);

	// 注册实时 DWM 缩略图；失败则 PrintWindow 降级位图；再失败仍有文字卡片可点选
	for (auto& it : ctx.items) {
		if (g_fnDwmRegister && SUCCEEDED(g_fnDwmRegister(hOverlay, it.hwnd, &it.thumb))) {
			JY_DWM_THUMBNAIL_PROPERTIES p = {};
			p.dwFlags = JY_DWM_TNP_RECTDESTINATION | JY_DWM_TNP_VISIBLE |
				JY_DWM_TNP_OPACITY | JY_DWM_TNP_SOURCECLIENTAREAONLY;
			p.rcDestination = it.preview;
			p.opacity = 255;
			p.fVisible = TRUE;
			p.fSourceClientAreaOnly = FALSE;
			g_fnDwmUpdate(it.thumb, &p);
		} else {
			it.thumb = 0;
			it.bmpFallback = CaptureWindowBitmap(it.hwnd);
		}
	}

	::ShowWindow(hOverlay, SW_SHOW);
	::SetForegroundWindow(hOverlay);
	::SetFocus(hOverlay);
	::InvalidateRect(hOverlay, NULL, TRUE);

	MSG msg;
	while (::IsWindow(hOverlay) && ::GetMessageW(&msg, NULL, 0, 0)) {
		::TranslateMessage(&msg);
		::DispatchMessageW(&msg);
	}

	// 卡片选择器：仅当目标窗口真正生效时显示「防屏录成功」；取消/失败不显示
	if (ctx.applied) {
		ShowAntiCaptureToast();
		::Beep(2400, 150);
	} else {
		::Beep(400, 120);
	}
}
