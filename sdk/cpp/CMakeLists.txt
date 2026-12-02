cmake_minimum_required(VERSION 3.18)
project(aegiscrypt_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_library(AEGISCRYPT_LIBRARY aegis_ffi REQUIRED)

add_executable(aegiscrypt_interop tests/interop.cpp)
target_include_directories(aegiscrypt_interop PRIVATE include)
target_link_libraries(aegiscrypt_interop PRIVATE "${AEGISCRYPT_LIBRARY}")

enable_testing()
add_test(NAME aegiscrypt_shared_vector
    COMMAND aegiscrypt_interop "${CMAKE_CURRENT_LIST_DIR}/../..")
