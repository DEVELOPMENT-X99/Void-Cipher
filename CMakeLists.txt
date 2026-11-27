cmake_minimum_required(VERSION 3.10)
project(VoidCipher LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(void_cipher src/void_cipher.cpp)
if(MSVC)
  target_compile_options(void_cipher PRIVATE /W4)
else()
  target_compile_options(void_cipher PRIVATE -Wall -Wextra -O2)
endif()

add_executable(legacy_v1_flawed legacy/legacy_v1_flawed.cpp)
set_target_properties(legacy_v1_flawed PROPERTIES EXCLUDE_FROM_ALL TRUE)
