# Herpaderping 检测器（防守方工具，独立编译）
cmake_minimum_required(VERSION 3.16)
project(herpaderp-detector LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(herpaderp-detector
    main.cpp
    herpaderp_detect.cpp
)

target_link_libraries(herpaderp-detector PRIVATE kernel32 shell32)

# MinGW 下启用体积优化并静态链接运行时，便于独立分发
if(MINGW)
    target_compile_options(herpaderp-detector PRIVATE -Os -ffunction-sections -fdata-sections)
    target_link_options(herpaderp-detector PRIVATE -static -s -Wl,--gc-sections)
endif()
