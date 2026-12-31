#include "stdafx.h"
#include "CommonWindow.h"
#include "ScanIPWindow.h"
#include "resource.h"
#include "../JiYuTrainer/SysHlp.h"
#include "../JiYuTrainer/NetUtils.h"
#include "../JiYuTrainer/StringSplit.h"
#include <regex>
#include <unordered_map>
#include <mutex>

extern int screenWidth, screenHeight;

// 修复 P2-6：不再用 GWLP_USERDATA 传递 this（Sciter 重入下 userdata 会被窗口句柄值覆盖，
// 导致把 HWND 数值当作对象指针解引用 → 与 MainWindow 11/30 崩溃同一根因）。
// CommonWindow 允许多个实例并存，故用「HWND → 实例」映射表而非 MainWindow 的单实例 s_active。
namespace {
	std::mutex g_instanceLock;
	std::unordered_map<HWND, CommonWindow*> g_instances;

	void RegisterInstance(HWND hwnd, CommonWindow* wnd) {
		if (!hwnd || !wnd) return;
		std::lock_guard<std::mutex> lk(g_instanceLock);
		g_instances[hwnd] = wnd;
	}
	void UnregisterInstance(HWND hwnd) {
		if (!hwnd) return;
		std::lock_guard<std::mutex> lk(g_instanceLock);
		g_instances.erase(hwnd);
	}
	CommonWindow* LookupInstance(HWND hwnd) {
		if (!hwnd) return nullptr;
		std::lock_guard<std::mutex> lk(g_instanceLock);
		auto it = g_instances.find(hwnd);
		return it == g_instances.end() ? nullptr : it->second;
	}
}

CommonWindow::CommonWindow(HWND parentHWnd, int w, int h, LPCWSTR c, LPCWSTR title, int htmlResId)
{
	_parentHWnd = parentHWnd;
	wndClassName = c;
	wndHtmlResId = htmlResId;

	if (!initClass()) return;

	_hWnd = CreateWindowExW(0, wndClassName, title,
		WS_OVERLAPPEDWINDOW ^ (WS_MAXIMIZEBOX), CW_USEDEFAULT, CW_USEDEFAULT, 
		w, h, parentHWnd, nullptr, currentApp->GetInstance(), this);
	if (!_hWnd) return;

	// 注册实例映射：窗口销毁完成前仍会有消息到达，必须从映射表取回有效 self
	RegisterInstance(_hWnd, this);

	// ★ 自动继承 owner 的置顶状态
	if (parentHWnd) {
		LONG ex = ::GetWindowLongW(parentHWnd, GWL_EXSTYLE);
		if (ex & WS_EX_TOPMOST) {
			::SetWindowPos(_hWnd, HWND_TOPMOST, 0, 0, 0, 0,
				SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
		}
	}
	

	asset_add_ref();
	attach_dom_event_handler(_hWnd, this); // to receive DOM events
	UpdateWindow(_hWnd);
}
CommonWindow::~CommonWindow()
{
	UnregisterInstance(_hWnd);
	fuck();
	_hWnd = nullptr;
}

//公共方法

int CommonWindow::RunLoop()
{
	if (!isValid())
		return -1;

	// Main message loop:
	MSG msg;
	while (GetMessage(&msg, NULL, 0, 0))
	{
		TranslateMessage(&msg);
		DispatchMessage(&msg);
	}

	SetForegroundWindow(_parentHWnd);

	return msg.lParam;
}
void CommonWindow::Release()
{
	delete this;
}
void CommonWindow::Close()
{
	DestroyWindow(_hWnd);
}
void CommonWindow::Show()
{
	ShowWindow(_hWnd, SW_SHOW);
	SetForegroundWindow(_hWnd);
}
void CommonWindow::Hide()
{
	ShowWindow(_hWnd, SW_HIDE);
}

//窗口处理函数

CommonWindow* CommonWindow::ptr(HWND hwnd)
{
	return LookupInstance(hwnd);
}
bool CommonWindow::initClass()
{
	static ATOM cls = 0;
	if (cls)
		return true;

	WNDCLASSEX wcex;

	wcex.cbSize = sizeof(WNDCLASSEX);

	wcex.style = CS_HREDRAW | CS_VREDRAW;
	wcex.lpfnWndProc = wndProc;
	wcex.cbClsExtra = 0;
	wcex.cbWndExtra = 0;
	wcex.hInstance = currentApp->GetInstance();
	wcex.hIcon = LoadIcon(currentApp->GetInstance(), MAKEINTRESOURCE(IDI_APP));
	wcex.hCursor = LoadCursor(NULL, IDC_ARROW);
	wcex.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
	wcex.lpszMenuName = 0;
	wcex.lpszClassName = wndClassName;
	wcex.hIconSm = LoadIcon(wcex.hInstance, MAKEINTRESOURCE(IDI_APP));

	if (RegisterClassExW(&wcex) || GetLastError() == ERROR_CLASS_ALREADY_EXISTS)
		return TRUE;
	return FALSE;
}

LRESULT CommonWindow::wndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam)
{
	//SCITER integration starts
	BOOL handled = FALSE;
	LRESULT lr = SciterProcND(hWnd, message, wParam, lParam, &handled);
	if (handled)
		return lr;
	//SCITER integration ends

	CommonWindow* _this = ptr(hWnd);
	lr = _this ? _this->onWndProc(hWnd, message, wParam, lParam, &handled) : 0;
	if (handled)
		return lr;

	switch (message)
	{
	case WM_GETMINMAXINFO: {
		MINMAXINFO* lpmm = (MINMAXINFO*)lParam;
		lpmm->ptMaxTrackSize = { 625, 660 };
		lpmm->ptMinTrackSize = { 360, 360 };
		return 0;
	}
	case WM_DESTROY: {
		// 修复 P2-6：销毁完成前仍可能有重入消息；self 已从映射表移除时不再解引用
		if (_this) _this->destroy();
		break;
	}
	case WM_QUERYENDSESSION: {
		DestroyWindow(hWnd);
		break;
	}
	case WM_SHOWWINDOW: {
		//窗口居中
		RECT rect; GetWindowRect(hWnd, &rect);
		rect.left = (screenWidth - (rect.right - rect.left)) / 2;
		rect.top = (screenHeight - (rect.bottom - rect.top)) / 2 - 60;
		SetWindowPos(hWnd, 0, rect.left, rect.top, 0, 0, SWP_NOZORDER | SWP_NOSIZE);
		break;
	}
	}
	return DefWindowProc(hWnd, message, wParam, lParam);
}
LRESULT CommonWindow::onWndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam, BOOL* handled)
{
	*handled = FALSE;
	return 0;
}

bool CommonWindow::init()
{
	SetWindowLongPtr(_hWnd, GWLP_USERDATA, LONG_PTR(this));	
	BOOL result = FALSE;
	HRSRC hResource = FindResource(currentApp->GetInstance(), MAKEINTRESOURCE(wndHtmlResId), RT_HTML);
	if (hResource) {
		HGLOBAL hg = LoadResource(currentApp->GetInstance(), hResource);
		if (hg) {
			LPVOID pData = LockResource(hg);
			if (pData)
				result = onLoadHtml((LPCBYTE)pData, SizeofResource(currentApp->GetInstance(), hResource));
		}
	}

	return result;
}
void CommonWindow::destroy() {
	// 修复 P2-6：统一使用 SetWindowLongPtr，并同步移出实例映射表
	SetWindowLongPtr(_hWnd, GWLP_USERDATA, 0);
	UnregisterInstance(_hWnd);
	PostMessage(_parentHWnd, WM_MY_WND_CLOSE, (WPARAM)this, 0);
}

sciter::value CommonWindow::inspectorIsPresent()
{
	HWND hwnd = FindWindow(WSTR("H-SMILE-FRAME"), WSTR("Sciter's Inspector"));
	return sciter::value(hwnd != NULL);
}
bool CommonWindow::onLoadHtml(LPCBYTE pData, DWORD len)
{
	return false;
}
sciter::value CommonWindow::docunmentComplete()
{
	return sciter::value(true);
}

