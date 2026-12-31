// stub-includes/ktmtypes.h — stub for WDK km header
// wdm.h 17103 includes <ktmtypes.h>. Provide minimal types used by wdm.h.
#ifndef _KTMTYPES_H_
#define _KTMTYPES_H_

// UOW (Unit Of Work) — 实际是 GUID 的别名
typedef GUID UOW, *PUOW;
typedef GUID CRM_PROTOCOL_ID, *PCRM_PROTOCOL_ID;

// OBJECT_ATTRIBUTES — wdm.h 17477+ 行使用
typedef struct _OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

#endif // _KTMTYPES_H_
