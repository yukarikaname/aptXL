cmake_minimum_required(VERSION 3.22.1)

project(aptxforge CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(aptxforge SHARED native_bridge.cpp)

target_compile_options(aptxforge PRIVATE -Wall -Wextra -Werror)

# The native bridge only talks JNI; link nothing from the NDK besides liblog.
find_library(LOG_LIB log)
target_link_libraries(aptxforge PRIVATE ${LOG_LIB})
