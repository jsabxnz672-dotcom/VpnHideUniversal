cmake_minimum_required(VERSION 3.18)
project(vpnhide_universal CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -static-libstdc++ -fvisibility=hidden -Wl,-z,max-page-size=16384")

add_subdirectory(shadowhook)

add_library(vpnhide SHARED vpnhide_universal.cpp)
target_link_libraries(vpnhide shadowhook log dl)
target_compile_options(vpnhide PRIVATE -O2 -Wall -Wextra)
