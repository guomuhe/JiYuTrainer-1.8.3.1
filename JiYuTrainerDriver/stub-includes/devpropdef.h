// stub-includes/devpropdef.h — empty stub for Windows SDK um header
// wdm.h 38664 includes <devpropdef.h> which lives in Windows SDK um dir.
#ifndef _DEVPROPDEF_H_
#define _DEVPROPDEF_H_

// Minimal DEVPROPKEY — wdm.h only uses it as an opaque pointer
typedef struct _DEVPROPKEY {
    GUID fmtid;
    DWORD pid;
} DEVPROPKEY, *PDEVPROPKEY;

// ── DEVPROPTYPE ──────────────────────────────────────────────────────────
typedef ULONG DEVPROPTYPE, *PDEVPROPTYPE;

#endif // _DEVPROPDEF_H_
