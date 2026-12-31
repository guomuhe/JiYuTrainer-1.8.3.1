// stub-includes/evntprov.h — stub for Windows SDK um header
// wdm.h 37014 includes <evntprov.h>. Provide minimal types used by wdm.h.
#ifndef _EVNTPROV_H_
#define _EVNTPROV_H_

#include "ntdef.h"

// ── EVENT_FILTER_DESCRIPTOR ───────────────────────────────────────────────
typedef struct _EVENT_FILTER_DESCRIPTOR {
    ULONGLONG Filter;
    ULONG     Type;
    ULONG     Reserved;
} EVENT_FILTER_DESCRIPTOR, *PEVENT_FILTER_DESCRIPTOR;

// ── PETWENABLECALLBACK ────────────────────────────────────────────────────
typedef VOID (*PENABLECALLBACK)(
    LPCGUID SourceId,
    ULONG Enable,
    ULONG Reserved1,
    PVOID Reserved2,
    PEVENT_FILTER_DESCRIPTOR FilterData,
    PVOID CallbackContext
);
typedef PENABLECALLBACK PETWENABLECALLBACK;

// ── REGHANDLE ────────────────────────────────────────────────────────────
typedef ULONGLONG REGHANDLE, *PREGHANDLE;

// ── EVENT_INFO_CLASS ─────────────────────────────────────────────────────
typedef enum _EVENT_INFO_CLASS {
    EventInfoClassMax = 0
} EVENT_INFO_CLASS;

// ── EVENT_DESCRIPTOR ─────────────────────────────────────────────────────
typedef struct _EVENT_DESCRIPTOR {
    USHORT Id;
    UCHAR  Version;
    UCHAR  Channel;
    UCHAR  Level;
    UCHAR  Opcode;
    USHORT Task;
    ULONGLONG Keyword;
} EVENT_DESCRIPTOR, *PEVENT_DESCRIPTOR;
typedef const EVENT_DESCRIPTOR *PCEVENT_DESCRIPTOR;

// ── EVENT_DATA_DESCRIPTOR ───────────────────────────────────────────────
typedef struct _EVENT_DATA_DESCRIPTOR {
    ULONGLONG ptr;
    ULONG     size;
    ULONG     reserved;
} EVENT_DATA_DESCRIPTOR, *PEVENT_DATA_DESCRIPTOR;

#endif // _EVNTPROV_H_
