cmake_minimum_required(VERSION 3.16)
project(JiYuTrainer LANGUAGES C CXX)

# =============================================================================
# 体积优化开关（默认开启）
# 关闭方式：cmake -DENABLE_SIZE_OPT=OFF ...
# 说明：
#   -Os                    以体积优先，实测比 -O2/-O3 小 15%~30%
#   -ffunction-sections
#   -fdata-sections        配合 --gc-sections 回收未引用的函数/数据
#   -s                     链接时剥离符号表（不影响运行）
#   -flto                  跨编译单元优化（对 MinGW 体积收益明显）
# 注入 DLL 仍保持 -static，运行时无外部依赖，剥离符号不影响导出函数。
# =============================================================================
option(ENABLE_SIZE_OPT "Enable size-oriented compile and link optimization" ON)
# 崩溃分析用：保留符号（配合 WDK cdb 分析 dmp）。默认关闭以保持体积。
option(ENABLE_SYMBOLS "Keep debug symbols for crash dump analysis" OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# 输出目录
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# 全局编译选项
# -fpermissive / -fms-extensions 仅对 C++ 生效（对 C 文件无效且产生 121 条无用警告）
add_compile_options(
    -Wall
    -Wno-unused-parameter
    -Wno-unused-variable
    -Wno-unused-function
    -Wno-sign-compare
    -Wmaybe-uninitialized
    -Wshadow
    -Wlogical-op
    -Wduplicated-cond
    -Wnull-dereference
    -Wno-unknown-pragmas
    -finput-charset=UTF-8
    -fexec-charset=UTF-8
    $<$<COMPILE_LANGUAGE:CXX>:-fno-keep-inline-functions>
    $<$<COMPILE_LANGUAGE:CXX>:-fpermissive>
    $<$<COMPILE_LANGUAGE:CXX>:-fms-extensions>
)

# MSVC 安全函数兼容头 - 在每个 stdafx.h 里 #include <windows.h> 之后手工 include
# （不能用 -include，因为 GWL_* 常量需要在 <windows.h> 处理完之后定义）

# 资源编译器编码：所有 .rc 已统一为 UTF-8 (+BOM)
if(MINGW)
    set(CMAKE_RC_FLAGS "${CMAKE_RC_FLAGS} --codepage=65001")
elseif(MSVC)
    # MSVC rc.exe 看到 UTF-8 BOM 会自动按 UTF-8 解读，无需额外 flag
endif()

# MSVC 编译器强制 UTF-8 解读 .cpp/.h（防止无 BOM 源码变乱码）
if(MSVC)
    add_compile_options(/utf-8)
endif()

# 注入到其它进程的 DLL 不能依赖 libgcc/libstdc++/winpthread 运行库
# （目标进程目录里没有这些 DLL，LoadLibrary 会失败 126）
if(MINGW)
    add_link_options(-static)
endif()

# 体积优化：仅在 MinGW 且开关打开时生效，不影响 MSVC / 调试构建
# 注意：不启用 -flto——i686 MinGW GCC 13.2 在 LTO 链接时触发 ICE
# (internal compiler error: in binds_to_current_def_p, at symtab.cc:2497)
if(ENABLE_SIZE_OPT AND MINGW)
    add_compile_options(
        -Os
        -ffunction-sections
        -fdata-sections
        -fno-unwind-tables
        -fno-asynchronous-unwind-tables
    )
    add_link_options(
        -Wl,--gc-sections
    )
    if(NOT ENABLE_SYMBOLS)
        add_link_options(-s -Wl,--strip-all)
    endif()
    if(ENABLE_SYMBOLS)
        add_compile_options(-g)
        add_link_options(-g)
    endif()
    message(STATUS "[JiYuTrainer] size optimization: ON (-Os + gc-sections + strip)")
endif()

# 全局预处理器定义
add_compile_definitions(
    WIN32
    _WIN32
    UNICODE
    _UNICODE
    NOMINMAX
    CINTERFACE
)

# 子项目顺序（按依赖关系）：
# 1. JiYuTrainerUpdater (静态库，含 curl)
# 2. JiYuTrainerHooks (DLL)
# 3. JyuHideHook (轻量窗口隐蔽 DLL)
# 4. JiYuTrainerUI (静态库 Release|Win32)
# 5. JiYuTrainer (EXE)

add_subdirectory(JiYuTrainerUpdater)
add_subdirectory(JiYuTrainerHooks)
add_subdirectory(JyuHideHook)
add_subdirectory(JiYuTrainerUI)
add_subdirectory(JiYuTrainer)
