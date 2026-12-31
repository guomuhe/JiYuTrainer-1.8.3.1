// stub-includes/winres.h — 简化的资源编译器宏定义
// 替代 Windows SDK um\winres.h

#ifndef _STUB_WINRES_H_
#define _STUB_WINRES_H_

// Language IDs
#define LANG_CHINESE            0x04
#define SUBLANG_CHINESE_SIMPLIFIED 0x01

// Version resource
#define VS_VERSION_INFO          1

// File flags
#define _VS_FILE_VER_0           0
#define _VS_FILE_VER_1           0
#define _VS_FILE_VER_2           0
#define _VS_FILE_VER_3           0

// OS types
#define VOS__WINDOWS32           0x0004L
#define VOS_DOS_WINDOWS16        0x0001L
#define VOS_OS216_WINDOWS2       0x0002L
#define VOS_OS232_WINDOWS2       0x0003L
#define VOS_NT_WINDOWS32         0x0004L

// File types
#define VFT_UNKNOWN              0x0000L
#define VFT_APP                  0x0001L
#define VFT_DLL                  0x0002L
#define VFT_DRV                  0x0003L
#define VFT_FONT                 0x0004L
#define VFT_VXD                  0x0005L
#define VFT_STATIC_LIB           0x0007L

// File subtypes for drivers
#define VFT2_UNKNOWN             0x0000L

#endif // _STUB_WINRES_H_
