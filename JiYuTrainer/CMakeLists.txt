# =============================================================================
# JiYuTrainer - Main executable (Windows subsystem)
# =============================================================================

set(MAIN_SOURCES
    CAutoLock.cpp
    DriverLoader.cpp
    JiYuTrainer.cpp
    App.cpp
    JyUdpAttack.cpp
    KernelUtils.cpp
    Logger.cpp
    md5.cpp
    MemoryModule.cpp
    MsgCenter.cpp
    NetUtils.cpp
    NtHlp.cpp
    NTDExt.cpp
    PathHelper.cpp
    MythwareExt.cpp
    RegHlp.cpp
    SettingHlp.cpp
    StringHlp.cpp
    StringSplit.cpp
    SysHlp.cpp
    TrainerWorker.cpp
    TxtUtils.cpp
    UdpSniffer.cpp
    window_utils.cpp
    inject.cpp
    herpaderp.cpp
    FloatingWindow.cpp
    XUnzip.cpp
    XZip.cpp
    ../tools/herpaderp-detector/herpaderp_detect.cpp
    JiYuTrainer.rc
)

add_executable(JiYuTrainer WIN32 ${MAIN_SOURCES})

# 映像混淆检测（防守方安全研究工具，融合进能力自检报告）
target_include_directories(JiYuTrainer PRIVATE
    ../tools/herpaderp-detector
)

# rc 内嵌 ..\Release\JyuHideHook.dll，需先构建出该 DLL
add_dependencies(JiYuTrainer JyuHideHook)

# 第三方压缩库关闭全部警告
set_source_files_properties(
    XZip.cpp
    XUnzip.cpp
    PROPERTIES COMPILE_OPTIONS "-w"
)

target_include_directories(JiYuTrainer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../JiYuTrainerUI
    ${CMAKE_CURRENT_SOURCE_DIR}/../JiYuTrainerUI/sciter-sdk/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../JiYuTrainerUpdater
    ${CMAKE_CURRENT_SOURCE_DIR}/../JiYuTrainerUpdater/curl
)

target_compile_definitions(JiYuTrainer PRIVATE
    JTEXPORT
    _WINDOWS
)

target_link_libraries(JiYuTrainer PRIVATE
    JiYuTrainerUI
    JiYuTrainerUpdater
    ntdll
    iphlpapi
    mpr
    ws2_32
    comctl32
    wininet
    wldap32
    dbghelp
    shlwapi
    kernel32
    user32
    advapi32
    shell32
    ole32
    oleaut32
    uuid
    msimg32  # ★ GradientFill 渐变
    version  # ★ 极域版本指纹读取（GetFileVersionInfo/VerQueryValue）
)

# é™æ€é“¾æŽ?MinGW è¿è¡Œæ—¶ï¼Œä½?exe å¤åˆ¶å³ç”¨ï¼Œæ— éœ€æºå¸¦ libgcc/libstdc++/libwinpthread
target_link_options(JiYuTrainer PRIVATE -static -static-libgcc -static-libstdc++)

set_target_properties(JiYuTrainer PROPERTIES
    WIN32_EXECUTABLE TRUE
    OUTPUT_NAME "JiYuTrainer"
)

# 64 位目标的隐藏链（Alt+H）依赖：32 位主程序无法直接向 64 位进程注入，
# 需由同目录的 JyuInject64.exe 加载 JyuHideHook64.dll。二者由 MSVC x64
# 独立构建（见 tools/JyuInject64），此处仅保证每次构建都同步到输出目录。
foreach(_dep JyuHideHook64.dll JyuInject64.exe)
    if(EXISTS "${CMAKE_SOURCE_DIR}/Release/${_dep}")
        add_custom_command(TARGET JiYuTrainer POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${CMAKE_SOURCE_DIR}/Release/${_dep}"
                    "$<TARGET_FILE_DIR:JiYuTrainer>/${_dep}"
            COMMENT "[JiYuTrainer] sync ${_dep}")
    endif()
endforeach()

