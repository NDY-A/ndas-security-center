cmake_minimum_required(VERSION 3.20)
project(NdasAmsi LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
add_compile_definitions(NOMINMAX _CRT_SECURE_NO_WARNINGS)

add_library(NdasAmsi SHARED src/NdasAmsi.cpp src/NdasAmsi.def)
target_compile_definitions(NdasAmsi PRIVATE UNICODE _UNICODE)
target_compile_options(NdasAmsi PRIVATE /W4 /utf-8)
target_link_libraries(NdasAmsi PRIVATE ole32)
