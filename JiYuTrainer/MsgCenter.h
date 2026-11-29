#pragma once
#include "stdafx.h"

void MsgCenterSendToVirus(LPCWSTR buff, HWND form);
// 兼容别名：TrainerWorker.cpp 还在用旧名，两者功能完全一致
inline void MsgCenterSendToInjectedDll(LPCWSTR buff, HWND form) {
    MsgCenterSendToVirus(buff, form);
}
void MsgCenteAppendHWND(HWND hWnd);
void MsgCenterSendHWNDS(HWND fromHWnd);
