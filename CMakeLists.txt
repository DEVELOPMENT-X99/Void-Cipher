cmake_minimum_required(VERSION 3.10)
project(VoidCipher LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include(CTest)

find_package(Threads REQUIRED)

add_executable(void_cipher src/void_cipher.cpp)
target_link_libraries(void_cipher PRIVATE Threads::Threads)
if(WIN32)
  target_link_libraries(void_cipher PRIVATE bcrypt psapi)
else()
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
  target_link_libraries(void_cipher PRIVATE OpenSSL::Crypto)
endif()

find_package(OpenSSL 3.5 QUIET COMPONENTS Crypto)
if(OpenSSL_FOUND)
  target_link_libraries(void_cipher PRIVATE OpenSSL::Crypto)
  target_compile_definitions(void_cipher PRIVATE VOID_CIPHER_HAS_MLKEM=1)
  set(VOID_CIPHER_MLKEM_ENABLED TRUE)
  message(STATUS "OpenSSL 3.5+ found: ML-KEM-768 networked demo enabled")
else()
  set(VOID_CIPHER_MLKEM_ENABLED FALSE)
  message(STATUS "OpenSSL 3.5+ not found: ML-KEM networked demo will fail closed")
endif()

if(BUILD_TESTING)
  if(VOID_CIPHER_MLKEM_ENABLED)
    add_test(NAME networked_mpc_mlkem COMMAND void_cipher --v7-network-demo)
  else()
    add_test(NAME networked_mpc_requires_mlkem_provider
      COMMAND void_cipher --v7-network-demo)
    set_tests_properties(networked_mpc_requires_mlkem_provider
      PROPERTIES WILL_FAIL TRUE)
  endif()
endif()

if(MSVC)
  target_compile_options(void_cipher PRIVATE /W4)
else()
  target_compile_options(void_cipher PRIVATE -Wall -Wextra -O2)
endif()

add_executable(legacy_v1_flawed legacy/legacy_v1_flawed.cpp)
set_target_properties(legacy_v1_flawed PROPERTIES EXCLUDE_FROM_ALL TRUE)
