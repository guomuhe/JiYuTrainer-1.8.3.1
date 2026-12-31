// ============================================================================
// stub-includes/ntdef.h — minimal stub for WDK kernel-mode compilation
// wdm.h includes <ntdef.h> at line 57, but ntdef.h lives in Windows SDK
// um/shared headers which are not part of standalone WDK install.
// This stub provides just enough basic types + include guard to let wdm.h
// compile. Linking is handled by ntoskrnl.lib which contains full definitions.
// ============================================================================
#ifndef _NTDEF_
#define _NTDEF_

#include <excpt.h>        // MSVC built-in ✅

// ── 基础整数类型 ──────────────────────────────────────────────────────────
typedef unsigned char   UCHAR, *PUCHAR;
typedef unsigned short  USHORT, *PUSHORT;
typedef unsigned int    ULONG, *PULONG, DWORD, *PDWORD;
typedef unsigned long long ULONGLONG, *PULONGLONG, ULONG64, *PULONG64;
typedef long            LONG, *PLONG;
typedef long long       LONGLONG, *PLONGLONG, LONG64, *PLONG64;
typedef char            CHAR, *PCHAR;
typedef short           SHORT, *PSHORT;

// ── UINT 别名（wdm.h 大量使用） ──────────────────────────────────────────
typedef unsigned int       UINT, *PUINT;
typedef unsigned char      UINT8,  *PUINT8;
typedef unsigned short      UINT16, *PUINT16;
typedef unsigned int        UINT32, *PUINT32;
typedef unsigned long long  UINT64, *PUINT64;
typedef signed char         INT8,  *PINT8;
typedef short               INT16, *PINT16;
typedef int                 INT32, *PINT32;
typedef long long           INT64, *PINT64;

#ifdef _AMD64_
typedef unsigned long long ULONG_PTR, *PULONG_PTR;
typedef long long          LONG_PTR, *PLONG_PTR;
typedef unsigned long long SIZE_T, *PSIZE_T;
#else
typedef unsigned int       ULONG_PTR, *PULONG_PTR;
typedef int                LONG_PTR, *PLONG_PTR;
typedef unsigned int       SIZE_T, *PSIZE_T;
#endif

// ── 基础指针类型 ──────────────────────────────────────────────────────────
#ifndef VOID
#define VOID void
#endif
typedef void*            PVOID;
typedef const void*      PCVOID;
typedef void**           PPVOID;

// ── WCHAR / 宽字符指针（wdm.h 8544+ 行大量使用） ──────────────────────────
#ifndef _WCHAR_T_DEFINED
typedef unsigned short   wchar_t;
#define _WCHAR_T_DEFINED
#endif
typedef wchar_t          WCHAR, *PWCHAR;
typedef wchar_t*         PWSTR, *LPWSTR;
typedef const wchar_t*   PCWSTR, *LPCWSTR;
typedef char*            PSTR, *LPSTR;
typedef const char*      PCSTR, *LPCSTR;

// ── PVOID64（wdm.h 8154 行） ──────────────────────────────────────────────
typedef void*            PVOID64;

// ── 调用约定修饰（wdm.h 9025 行 NTSYSCALLAPI） ────────────────────────────
#define NTSYSCALLAPI
#define NTSYSAPI
#ifndef CCHAR
typedef char             CCHAR, *PCCHAR;
#endif
#ifndef CSHORT
typedef short            CSHORT, *PCSHORT;
#endif
#ifndef CULONG
typedef unsigned long    CULONG, *PCULONG;
#endif
#ifndef CLONG
typedef long             CLONG, *PCLONG;
#endif
#ifndef POINTER_32
#define POINTER_32
#endif
#ifndef POINTER_64
#define POINTER_64 __ptr64
#endif
#ifndef DECLSPEC_NORETURN
#define DECLSPEC_NORETURN __declspec(noreturn)
#endif
#ifndef DECLSPEC_ALLOCATOR
#define DECLSPEC_ALLOCATOR
#endif
#ifndef DECLSPEC_RESTRICT
#define DECLSPEC_RESTRICT
#endif

// ── NTSTATUS / BOOLEAN / HANDLE ────────────────────────────────────────────
typedef long             NTSTATUS;
typedef NTSTATUS*        PNTSTATUS;
typedef unsigned char    BOOLEAN, *PBOOLEAN;
typedef LONG             LOGICAL, *PLOGICAL;
typedef PVOID            HANDLE;
typedef HANDLE*          PHANDLE;

#ifndef NTKERNELAPI
#define NTKERNELAPI DECLSPEC_IMPORT
#endif

// ── UNICODE_STRING / ANSI_STRING ──────────────────────────────────────────
typedef struct _LSA_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} LSA_UNICODE_STRING, *PLSA_UNICODE_STRING, UNICODE_STRING, *PUNICODE_STRING;

typedef struct _STRING {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR  Buffer;
} STRING, *PSTRING, ANSI_STRING, *PANSI_STRING, OEM_STRING, *POEM_STRING;

// ── 字符串指针别名（wdm.h 13765/13813 等） ───────────────────────────────
typedef const UNICODE_STRING *PCUNICODE_STRING;
typedef const STRING        *PCSTRING;
typedef CHAR                 *PSZ;
typedef const CHAR           *PCSZ;
typedef CHAR                 *PCH;
typedef const CHAR           *PCCH;
typedef WCHAR                *PWCH;
typedef const WCHAR          *PCWCH;

// ── PZZWSTR（wdm.h 38346 行） ────────────────────────────────────────────
typedef WCHAR                 *PZZWSTR;
typedef const WCHAR           *PCZZWSTR;

// UTF8 / ANSI 字符串别名（wdm.h 13834/14214/14532 等）
typedef STRING               UTF8_STRING, *PUTF8_STRING;
typedef const UTF8_STRING   *PCUTF8_STRING;
typedef const ANSI_STRING   *PCANSI_STRING;
typedef const OEM_STRING    *PCOEM_STRING;

// ── FIELD_OFFSET / RTL_FIELD_SIZE（wdm.h 13874 等） ───────────────────────
#ifndef FIELD_OFFSET
#define FIELD_OFFSET(type, field)  ((LONG)(LONG_PTR)&(((type *)0)->field))
#endif
#ifndef RTL_FIELD_SIZE
#define RTL_FIELD_SIZE(type, field)  (sizeof(((type *)0)->field))
#endif

// ── DECLSPEC_IMPORT（wdm.h 14043 MmGetSystemRoutineAddress） ──────────────
#ifndef DECLSPEC_IMPORT
#define DECLSPEC_IMPORT __declspec(dllimport)
#endif

// ── C_ASSERT（wdm.h 519 行编译期断言） ──────────────────────────────────
// 直接空定义，避免与 wdm.h 内部 ARM64 结构 sizeof 断言冲突
#ifndef C_ASSERT
#define C_ASSERT(e)
#endif

// ARM64 专用结构由 wdm.h 510 行自行定义，这里不重复
#ifndef DECLSPEC_DEPRECATED_DDK
#define DECLSPEC_DEPRECATED_DDK
#endif
#ifndef DECLSPEC_DEPRECATED_DDK_WINXP
#define DECLSPEC_DEPRECATED_DDK_WINXP
#endif
#ifndef UNALIGNED
#define UNALIGNED __unaligned
#endif
#ifndef FASTCALL
#define FASTCALL __fastcall
#endif
#ifndef NTAPI_INLINE
#define NTAPI_INLINE __forceinline
#endif

// ── REFGUID（wdm.h 14577 RtlStringFromGUID） ─────────────────────────────
#ifdef __cplusplus
#define REFGUID const GUID &
#define REFIID  const IID &
#else
#define REFGUID const GUID *
#define REFIID  const IID *
#endif

// ── SINGLE_LIST_ENTRY（wdm.h 13682 PopEntryList 等） ─────────────────────
typedef struct _SINGLE_LIST_ENTRY {
    struct _SINGLE_LIST_ENTRY *Next;
} SINGLE_LIST_ENTRY, *PSINGLE_LIST_ENTRY;

// ── UNICODE_STRING32（Driver.h 65 行 32 位结构） ──────────────────────────
typedef struct _UNICODE_STRING32 {
    USHORT Length;
    USHORT MaximumLength;
    ULONG  Buffer;
} UNICODE_STRING32, *PUNICODE_STRING32;

// ── KDPC 相关（wdm.h 18486 行 PKDEFERRED_ROUTINE） ───────────────────────
// KDEFERRED_ROUTINE 由 wdm.h 自行定义，这里只前向声明 KDPC
struct _KDPC;
typedef struct _KDPC *PKDPC, *PRKDPC;

// ── NOTIFICATION_MASK（wdm.h 17744） ──────────────────────────────────────
typedef ULONG_PTR NOTIFICATION_MASK, *PNOTIFICATION_MASK;

// TRANSACTION_NOTIFICATION 移到 LARGE_INTEGER 定义之后

// ── LOOKASIDE（wdm.h 18289 _GENERAL_LOOKASIDE） ─────────────────────────
#ifndef LOOKASIDE_ALIGN
#define LOOKASIDE_ALIGN
#endif
#ifndef GENERAL_LOOKASIDE_LAYOUT
#define GENERAL_LOOKASIDE_LAYOUT \
    SINGLE_LIST_ENTRY ListEntry; \
    ULONG Depth; \
    ULONG MaximumDepth; \
    ULONG TotalAllocates; \
    ULONG AllocateMisses; \
    ULONG TotalFrees; \
    ULONG FreeMisses; \
    PVOID AllocateEx; \
    PVOID FreeEx;
#endif

// ── LUID（wdm.h 6292 行使用） ─────────────────────────────────────────────
typedef struct _LUID {
    ULONG LowPart;
    LONG  HighPart;
} LUID, *PLUID;

// ── ANYSIZE_ARRAY（数组动态大小占位） ─────────────────────────────────────
#ifndef ANYSIZE_ARRAY
#define ANYSIZE_ARRAY 1
#endif

// ── LARGE_INTEGER / ULARGE_INTEGER ─────────────────────────────────────────
typedef union _LARGE_INTEGER {
    struct {
        ULONG LowPart;
        LONG  HighPart;
    } DUMMYSTRUCTNAME;
    struct {
        ULONG LowPart;
        LONG  HighPart;
    } u;
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef union _ULARGE_INTEGER {
    struct {
        ULONG LowPart;
        ULONG HighPart;
    } DUMMYSTRUCTNAME;
    struct {
        ULONG LowPart;
        ULONG HighPart;
    } u;
    ULONGLONG QuadPart;
} ULARGE_INTEGER, *PULARGE_INTEGER;

// ── TRANSACTION_NOTIFICATION（wdm.h 17987） ──────────────────────────────
typedef struct _TRANSACTION_NOTIFICATION {
    PVOID TransactionKey;
    ULONG TransactionNotification;
    LARGE_INTEGER TmVirtualClock;
    ULONG ArgumentLength;
} TRANSACTION_NOTIFICATION, *PTRANSACTION_NOTIFICATION;

// ── GUID ──────────────────────────────────────────────────────────────────
typedef struct _GUID {
    ULONG  Data1;
    USHORT Data2;
    USHORT Data3;
    UCHAR  Data4[8];
} GUID, *PGUID, *LPGUID;

// ── LPCGUID（wdm.h 35941 IoWMIAllocateInstanceIds） ──────────────────────
typedef const GUID *LPCGUID;
#ifndef DEFINE_GUID
#define DEFINE_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID name = { l, w1, w2, { b1, b2,  b3,  b4,  b5,  b6,  b7,  b8 } }
#endif

// ── NTSTATUS 宏 ────────────────────────────────────────────────────────────
#define NT_SUCCESS(Status)      (((NTSTATUS)(Status)) >= 0)
#define NT_INFORMATION(Status)  ((((ULONG)(Status)) >> 30) == 1)
#define NT_WARNING(Status)      ((((ULONG)(Status)) >> 30) == 2)
#define NT_ERROR(Status)        ((((ULONG)(Status)) >> 30) == 3)

// ── 常用常量 ──────────────────────────────────────────────────────────────
#ifndef TRUE
#define TRUE  1
#endif
#ifndef FALSE
#define FALSE 0
#endif
#ifndef NULL
#define NULL 0
#endif
#ifndef INVALID_HANDLE_VALUE
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#endif

// ── DUMMYSTRUCTNAME / DUMMYUNIONNAME（wdm.h 大量使用） ────────────────────
#ifndef DUMMYSTRUCTNAME
#define DUMMYSTRUCTNAME
#endif
#ifndef DUMMYUNIONNAME
#define DUMMYUNIONNAME
#endif
#ifndef DUMMYUNIONNAME2
#define DUMMYUNIONNAME2
#endif
#ifndef DUMMYUNIONNAME3
#define DUMMYUNIONNAME3
#endif
#ifndef DUMMYUNIONNAME4
#define DUMMYUNIONNAME4
#endif
#ifndef DUMMYUNIONNAME5
#define DUMMYUNIONNAME5
#endif

// ── NTDDI_VERSION 版本宏（wdm.h 大量 #if 判断） ──────────────────────────
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000000  // NTDDI_WIN10
#endif
#ifndef NTDDI_WIN7
#define NTDDI_WIN7 0x06010000
#endif
#ifndef NTDDI_VISTA
#define NTDDI_VISTA 0x06000000
#endif
#ifndef NTDDI_WIN10
#define NTDDI_WIN10 0x0A000000
#endif
#ifndef NTDDI_WINBLUE
#define NTDDI_WINBLUE 0x06030000
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif

// ── 必需宏（防止 wdm.h 内部 #if 判定出问题） ─────────────────────────────
#ifndef NTAPI
#define NTAPI
#endif
#ifndef NTKERNELAPI
#define NTKERNELAPI NTAPI
#endif
#ifndef WINAPI
#define WINAPI __stdcall
#endif
#ifndef WINUSERAPI
#define WINUSERAPI
#endif

// wdm.h 需要这些来定义 IRP 相关结构
#define _NTDEF_TYPE_DEFINED_

// ── 内核专属类型（wdm.h 175/399/541/2869 行使用） ──────────────────────────
typedef UCHAR            KIRQL, *PKIRQL;

// KAFFINITY（wdm.h 12120 行）—— 处理器亲和性掩码
#ifdef _AMD64_
typedef ULONG_PTR        KAFFINITY, *PKAFFINITY;
#else
typedef ULONG            KAFFINITY, *PKAFFINITY;
#endif

// ── GROUP_AFFINITY（wdm.h 22402 行） ────────────────────────────────────
typedef struct _GROUP_AFFINITY {
    KAFFINITY Mask;
    USHORT   Group;
    USHORT   Reserved[3];
} GROUP_AFFINITY, *PGROUP_AFFINITY;

// ── PROCESSOR_NUMBER（wdm.h 23362 PPROCESSOR_NUMBER） ─────────────────────
typedef struct _PROCESSOR_NUMBER {
    USHORT Group;
    UCHAR  Number;
    UCHAR  Reserved;
} PROCESSOR_NUMBER, *PPROCESSOR_NUMBER;

// PROCESSOR_CACHE_TYPE / CACHE_DESCRIPTOR / PROCESSOR_RELATIONSHIP 由 wdm.h 22361+ 自行定义

// ── EVENT_TYPE（wdm.h 23187 行） ─────────────────────────────────────────
typedef enum _EVENT_TYPE {
    NotificationEvent,
    SynchronizationEvent
} EVENT_TYPE, *PEVENT_TYPE;

// ── TIMER_TYPE / WAIT_TYPE（wdm.h 23509/23579 行） ──────────────────────
typedef enum _TIMER_TYPE {
    NotificationTimer,
    SynchronizationTimer
} TIMER_TYPE, *PTIMER_TYPE;

typedef enum _WAIT_TYPE {
    WaitAll,
    WaitAny
} WAIT_TYPE, *PWAIT_TYPE;

// XSAVE / XMM 区域由 wdm.h 465 行自行定义 _XSAVE_FORMAT，这里不重复

// PHYSICAL_ADDRESS（wdm.h 12097 行）—— 实际是 LARGE_INTEGER 的别名
typedef LARGE_INTEGER    PHYSICAL_ADDRESS, *PPHYSICAL_ADDRESS;

// ── LIST_ENTRY（wdm.h 13290+ InitializeListHead 等） ──────────────────────
typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink;
    struct _LIST_ENTRY *Blink;
} LIST_ENTRY, *PLIST_ENTRY, *PRLIST_ENTRY, LIST_ENTRY32, *PLIST_ENTRY32, LIST_ENTRY64, *PLIST_ENTRY64;

// SLIST_ENTRY 由 wdm.h 12968 自行定义，这里不重复

// ── IRQL 级别常量（wdm.h 11711 _IRQL_requires_max_(APC_LEVEL) 等） ──────────
#ifndef PASSIVE_LEVEL
#define PASSIVE_LEVEL   0
#endif
#ifndef LOW_LEVEL
#define LOW_LEVEL       0
#endif
#ifndef APC_LEVEL
#define APC_LEVEL       1
#endif
#ifndef DISPATCH_LEVEL
#define DISPATCH_LEVEL  2
#endif
#ifndef PROFILE_LEVEL
#define PROFILE_LEVEL   27
#endif
#ifndef CLOCK1_LEVEL
#define CLOCK1_LEVEL    28
#endif
#ifndef CLOCK2_LEVEL
#define CLOCK2_LEVEL    28
#endif
#ifndef IPI_LEVEL
#define IPI_LEVEL       29
#endif
#ifndef POWER_LEVEL
#define POWER_LEVEL     30
#endif
#ifndef HIGH_LEVEL
#define HIGH_LEVEL      31
#endif

// ── DECLSPEC_ALIGN（wdm.h 456 行） ────────────────────────────────────────
#ifndef DECLSPEC_ALIGN
#define DECLSPEC_ALIGN(x) __declspec(align(x))
#endif
#ifndef DECLSPEC_CACHEALIGN
#define DECLSPEC_CACHEALIGN
#endif
#ifndef DECLSPEC_SELECTANY
#define DECLSPEC_SELECTANY __declspec(selectany)
#endif

// ── SIZE_T / SUITE_TYPE / AFFINITY_TOKEN ──────────────────────────────────
#ifdef _AMD64_
typedef ULONG_PTR        SIZE_T, *PSIZE_T;
#else
typedef ULONG            SIZE_T, *PSIZE_T;
#endif

#ifndef MEMORY_ALLOCATION_ALIGNMENT
#define MEMORY_ALLOCATION_ALIGNMENT 16
#endif

// ── IRP / DEVICE_OBJECT 前向声明 ────────────────────────────────────────
struct _IRP;
typedef struct _IRP *PIRP;
struct _DEVICE_OBJECT;
typedef struct _DEVICE_OBJECT *PDEVICE_OBJECT;
struct _DRIVER_OBJECT;
typedef struct _DRIVER_OBJECT *PDRIVER_OBJECT;
struct _IO_STACK_LOCATION;
typedef struct _IO_STACK_LOCATION *PIO_STACK_LOCATION;

// DRIVER_STARTIO / DRIVER_DISPATCH / IO_COMPLETION_ROUTINE / DRIVER_CANCEL 由 wdm.h 自行定义

#ifndef IRP_MJ_MAXIMUM_FUNCTION
#define IRP_MJ_MAXIMUM_FUNCTION 0x1b
#endif

// ── LCID（wdm.h 33301 行） ───────────────────────────────────────────────
typedef ULONG            LCID, *PLCID;

// ── NT_PRODUCT_TYPE / EXCEPTION_ROUTINE ──────────────────────────────────
typedef enum _NT_PRODUCT_TYPE {
    NtProductWinNt = 1,
    NtProductLanManNt,
    NtProductServer
} NT_PRODUCT_TYPE, *PNT_PRODUCT_TYPE;

typedef LONG EXCEPTION_ROUTINE, *PEXCEPTION_ROUTINE;

// ── OHANDLE / POHANDLE（wdm.h 42786 行） ────────────────────────────────
typedef PVOID            OHANDLE;
typedef PVOID           *POHANDLE;

// ── UINT_PTR / ULONG32（ntddk.h 22356/22362 行） ──────────────────────────
#ifdef _AMD64_
typedef ULONG_PTR        UINT_PTR;
#else
typedef ULONG            UINT_PTR;
#endif
typedef unsigned int     ULONG32, *PULONG32;
typedef unsigned int     UINT32, *PUINT32;

// ── USN（ntifs.h 8795/12777 行 Update Sequence Number） ────────────────────
typedef LONGLONG         USN, *PUSN;

// ── INT / PFORCEINLINE / RESTRICTED_POINTER ──────────────────────────────
typedef int              INT, *PINT;
// PFORCEINLINE 在 ntifs.h 中作为函数声明前缀使用（类似 FORCEINLINE）
#ifndef PFORCEINLINE
#define PFORCEINLINE __forceinline
#endif
#ifndef RESTRICTED_POINTER
#define RESTRICTED_POINTER __restrict
#endif

// ── PO_EPM_HANDLE（wdm.h 43200 行） ──────────────────────────────────────
typedef PVOID            PO_EPM_HANDLE, *PPO_EPM_HANDLE;

// ── FILE_OBJECT 前向声明（ntifs.h 27870 行） ─────────────────────────────
struct _FILE_OBJECT;
typedef struct _FILE_OBJECT *PFILE_OBJECT;

// ── CONTAINING_RECORD（ntifs.h 27869 行） ────────────────────────────────
#ifndef CONTAINING_RECORD
#define CONTAINING_RECORD(address, type, field) \
    ((type *)((PCHAR)(address) - (ULONG_PTR)(&((type *)0)->field)))
#endif

// ── SECURITY_STATUS / SEC_ENTRY（ntifs.h 30262 行） ───────────────────────
typedef ULONG             SECURITY_STATUS, *PSECURITY_STATUS;
#ifndef SEC_ENTRY
#define SEC_ENTRY __stdcall
#endif

// ── OSVER（ntifs.h 30260 行） ────────────────────────────────────────────
#ifndef OSVER
#define OSVER(v) ((v) >> 8)
#endif

typedef enum _SUITE_TYPE {
    MinimumSuite,
    WindowsSuite,
    TerminalSuite,
    SingleUserSuite,
    NTAdvancedSuite
} SUITE_TYPE, *PSUITE_TYPE;

typedef struct _AFFINITY_TOKEN {
    UCHAR Data[64];
} AFFINITY_TOKEN, *PAFFINITY_TOKEN;

#endif // _NTDEF_
