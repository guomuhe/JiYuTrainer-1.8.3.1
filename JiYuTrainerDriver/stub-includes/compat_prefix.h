// ============================================================================
// stub-includes/compat_prefix.h — 强制预包含
// 通过 cl.exe /FI compat_prefix.h 让 WDM 内核驱动编译环境完整
// ============================================================================
#ifndef _STUB_COMPAT_PREFIX_H_
#define _STUB_COMPAT_PREFIX_H_

// ── 内核宏兜底 ──────────────────────────────────────────────────────────
#ifndef UNREFERENCED_PARAMETER
#define UNREFERENCED_PARAMETER(P) (P)
#endif
#ifndef DBG_UNREFERENCED_PARAMETER
#define DBG_UNREFERENCED_PARAMETER(P) (P)
#endif

// ── 内联 / SAL / 注解宏兜底 ──────────────────────────────────────────────
#ifndef FORCEINLINE
#define FORCEINLINE  __forceinline
#endif
#ifndef CFORCEINLINE
#define CFORCEINLINE __forceinline
#endif
#ifndef CONST
#define CONST const
#endif
#ifndef VOLATILE
#define VOLATILE volatile
#endif
#ifndef DECLSPEC
#define DECLSPEC(x)
#endif
#ifndef DECL_SPEC
#define DECL_SPEC(x)
#endif
#ifndef _Check_return_
#define _Check_return_
#endif
#ifndef _Success_
#define _Success_(x)
#endif
#ifndef _Must_inspect_result_
#define _Must_inspect_result_
#endif
#ifndef _Return_type_success_
#define _Return_type_success_(x)
#endif
#ifndef _On_failure_
#define _On_failure_(x)
#endif
#ifndef _Always_
#define _Always_(x)
#endif
#ifndef _Maybe_
#define _Maybe_(x)
#endif

// SAL param 注解
#ifndef _In_
#define _In_
#endif
#ifndef _In_opt_
#define _In_opt_
#endif
#ifndef _In_reads_
#define _In_reads_(x)
#endif
#ifndef _In_reads_bytes_
#define _In_reads_bytes_(x)
#endif
#ifndef _In_z_
#define _In_z_
#endif
#ifndef _Inout_
#define _Inout_
#endif
#ifndef _Inout_opt_
#define _Inout_opt_
#endif
#ifndef _Inout_updates_bytes_
#define _Inout_updates_bytes_(x)
#endif
#ifndef _Out_
#define _Out_
#endif
#ifndef _Out_opt_
#define _Out_opt_
#endif
#ifndef _Outptr_
#define _Outptr_
#endif
#ifndef _Outptr_opt_
#define _Outptr_opt_
#endif
#ifndef _Inout_updates_bytes_
#define _Inout_updates_bytes_(x)
#endif
#ifndef _Out_writes_
#define _Out_writes_(x)
#endif
#ifndef _Out_writes_bytes_
#define _Out_writes_bytes_(x)
#endif
#ifndef _Out_writes_to_
#define _Out_writes_to_(x, y)
#endif
#ifndef _Out_ptr_ref_
#define _Out_ptr_ref_
#endif
#ifndef _Post_ptr_invalid_
#define _Post_ptr_invalid_
#endif
#ifndef _Post_same_ptr_
#define _Post_same_ptr_(x)
#endif
#ifndef _Post_
#define _Post_(x)
#endif
#ifndef _Use_decl_annotations_
#define _Use_decl_annotations_
#endif

// ── 内核驱动专属 SAL 注解 ────────────────────────────────────────────────
#ifndef _Analysis_mode_
#define _Analysis_mode_(x)
#endif
#ifndef _Analysis_local_leak_checks_
#define _Analysis_local_leak_checks_
#endif
#ifndef __drv_Mode_impl
#define __drv_Mode_impl(x)
#endif
#ifndef __drv_functionClass
#define __drv_functionClass(x)
#endif
#ifndef __drv_isLocked
#define __drv_isLocked(x, y)
#endif
#ifndef _Interlocked_operand_
#define _Interlocked_operand_
#endif
#ifndef _Kernel_lock_
#define _Kernel_lock_
#endif

// ── 完整 SAL 宏兜底（wdm.h 函数参数注解） ─────────────────────────────────
#ifndef _Out_bytecap_
#define _Out_bytecap_(x)
#endif
#ifndef _Out_bytes_
#define _Out_bytes_(x)
#endif
#ifndef _Out_writes_bytes_
#define _Out_writes_bytes_(x)
#endif
#ifndef _Out_writes_bytes_all_
#define _Out_writes_bytes_all_(x)
#endif
#ifndef _Out_writes_to_bytes_
#define _Out_writes_to_bytes_(x, y)
#endif
#ifndef _Out_writes_z_
#define _Out_writes_z_(x)
#endif
#ifndef _Out_writes_all_bytes_
#define _Out_writes_all_bytes_(x)
#endif
#ifndef _Inout_bytecap_
#define _Inout_bytecap_(x)
#endif
#ifndef _Inout_updates_bytes_
#define _Inout_updates_bytes_(x)
#endif
#ifndef _Inout_updates_all_bytes_
#define _Inout_updates_all_bytes_(x)
#endif
#ifndef _In_reads_bytes_
#define _In_reads_bytes_(x)
#endif
#ifndef _In_reads_z_
#define _In_reads_z_(x)
#endif
#ifndef _When_
#define _When_(cond, anno)
#endif
#ifndef _UReturn_
#define _UReturn_(x)
#endif
#ifndef _At_
#define _At_(x, anno)
#endif
#ifndef _Where_
#define _Where_(x)
#endif

// ── IRQL / 内核模式 SAL 注解 ───────────────────────────────────────────────
#define _IRQL_requires_max_(x)
#define _IRQL_requires_min_(x)
#define _IRQL_requires_(x)
#define _IRQL_requires_same_
#define _IRQL_raises_(x)
#define _IRQL_raises_requires_(x)
#define _IRQL_always_function_min_(x)
#define _IRQL_always_function_max_(x)
#define _IRQL_uses_cancel_
#define _IRQL_saves_
#define _IRQL_restores_
#define _IRQL_saves_global_(x, y)
#define _IRQL_restores_global_(x, y)
#define _Kernel_float_saved_
#define _Kernel_float_restored_
#define _Must_inspect_result_
#define _Function_class_(x)
#define __kernel_entry
#define __declspec_alias
#define __volatile volatile
#ifndef IN
#define IN
#endif
#ifndef OUT
#define OUT
#endif
#ifndef OPTIONAL
#define OPTIONAL
#endif
#ifndef __in_data_source
#define __in_data_source(x)
#endif
#ifndef __drv_typeExpr
#define __drv_typeExpr
#endif
#ifndef _Frees_ptr_
#define _Frees_ptr_
#endif
#ifndef _Frees_ptr_opt_
#define _Frees_ptr_opt_
#endif
#ifndef __analysis_noreturn
#define __analysis_noreturn
#endif
#ifndef __analysis_assume
#define __analysis_assume(x)
#endif
#ifndef __drv_aliasesMem
#define __drv_aliasesMem
#endif
#ifndef __drv_reportError
#define __drv_reportError(x)
#endif
#ifndef __drv_maxIRQL
#define __drv_maxIRQL(x)
#endif
#ifndef __drv_minIRQL
#define __drv_minIRQL(x)
#endif
#ifndef DEFINE_ENUM_FLAG_OPERATORS
#define DEFINE_ENUM_FLAG_OPERATORS(x)
#endif
#ifndef __drv_valueIs
#define __drv_valueIs(...)
#endif
#ifndef __drv_deref
#define __drv_deref(x)
#endif
#ifndef __drv_out_deref
#define __drv_out_deref(x)
#endif
#ifndef __drv_when
#define __drv_when(cond, anno)
#endif
#ifndef __drv_printFormat
#define __drv_printFormat(x)
#endif
#ifndef __drv_scanFormat
#define __drv_scanFormat(x)
#endif
#ifndef __drv_freesMem
#define __drv_freesMem(x)
#endif
#ifndef __drv_neverHold
#define __drv_neverHold(x)
#endif
#ifndef __drv_neverHoldAll
#define __drv_neverHoldAll(x)
#endif
#ifndef __drv_acquireResourceExclusive
#define __drv_acquireResourceExclusive(x)
#endif
#ifndef __drv_releaseResourceExclusive
#define __drv_releaseResourceExclusive(x)
#endif
#ifndef __drv_acquiresResource
#define __drv_acquiresResource(x)
#endif
#ifndef __drv_releasesResource
#define __drv_releasesResource(x)
#endif
#ifndef __drv_sameResource
#define __drv_sameResource
#endif
#ifndef __drv_strictTypeMatch
#define __drv_strictTypeMatch(x)
#endif
#ifndef __drv_strictType
#define __drv_strictType(x)
#endif
#ifndef __drv_preferredFunction
#define __drv_preferredFunction(...)
#endif
#ifndef __drv_allocatesMem
#define __drv_allocatesMem(x)
#endif

// ── _Field_size_ 系列 SAL 注解 ────────────────────────────────────────────
#ifndef _Field_size_
#define _Field_size_(x)
#endif
#ifndef _Field_size_bytes_
#define _Field_size_bytes_(x)
#endif
#ifndef _Field_size_opt_
#define _Field_size_opt_(x)
#endif
#ifndef _Field_size_bytes_opt_
#define _Field_size_bytes_opt_(x)
#endif
#ifndef _Field_size_full_
#define _Field_size_full_(x)
#endif
#ifndef _Field_size_bytes_full_
#define _Field_size_bytes_full_(x)
#endif
#ifndef _Field_size_part_
#define _Field_size_part_(x, y)
#endif
#ifndef _Field_size_bytes_part_
#define _Field_size_bytes_part_(x, y)
#endif
#ifndef _Field_range_
#define _Field_range_(lo, hi)
#endif
#ifndef _Field_z_
#define _Field_z_
#endif

// ── 必须的 include guard 标记 ────────────────────────────────────────────
#ifndef _MSC_EXTENSIONS
// 让 wdm.h 里的匿名 union/struct 不报 warning（wdm.h 自己 disable 了 4201）
#endif

// 让 excpt.h 被正确 include（wdm.h line 56）——MSVC 自带，没问题

#endif // _STUB_COMPAT_PREFIX_H_
