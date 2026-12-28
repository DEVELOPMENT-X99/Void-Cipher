cmake_minimum_required(VERSION 3.10)
project(VoidCipher LANGUAGES CXX)

# Phase 6: sanitizer build (AddressSanitizer + LeakSanitizer on Linux + UndefinedBehaviorSanitizer).
#   cmake -S . -B build-san -DVOID_SANITIZE=ON && cmake --build build-san && ctest --test-dir build-san
option(VOID_SANITIZE "Build with ASan/LSan/UBSan" OFF)
if(VOID_SANITIZE)
  if(MSVC)
    message(FATAL_ERROR "VOID_SANITIZE needs GCC or Clang (use the Linux CI job)")
  endif()
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -g)
  add_link_options(-fsanitize=address,undefined)
endif()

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
  add_test(NAME void_cipher_builtin_suite COMMAND void_cipher)
  find_package(Python3 COMPONENTS Interpreter QUIET)
  if(Python3_FOUND)
    # Phase 4: forbidden-pattern gate (rand(), ECB, MD5, SHA-1, CBC/CTR, hard-coded keys). CI fails on a hit.
    add_test(NAME forbidden_patterns_scanner_selftest
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/forbidden_patterns_test.py --selftest)
    add_test(NAME forbidden_patterns_gate
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/forbidden_patterns_test.py ${CMAKE_CURRENT_SOURCE_DIR})
  endif()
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

# ============================================================================
# v8.0 distributed architecture (network_node / network_client). Linux/POSIX only.
#   cmake -S . -B build -DVOID_BUILD_V8=ON [-DMPSPDZ_ROOT=/opt/MP-SPDZ]
# ZeroMQ is a hard build dependency. liboqs and MP-SPDZ are discovered here, but if
# absent the binaries still build and FAIL CLOSED at runtime (see HUMAN_TASKS.md).
# ============================================================================
option(VOID_BUILD_V8 "Build v8.0 network_node / network_client (Linux only)" OFF)
if(VOID_BUILD_V8)
  if(WIN32)
    message(FATAL_ERROR "HUMAN ACTION REQUIRED: build v8 targets in Docker/WSL2 (docker build -f Dockerfile.v8 -t void-v8 .)")
  endif()
  find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

  # --- ZeroMQ (libzmq + cppzmq headers) ---
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(ZMQ REQUIRED IMPORTED_TARGET libzmq)
  find_path(CPPZMQ_INCLUDE_DIR zmq.hpp HINTS ${ZMQ_INCLUDE_DIRS})
  if(NOT CPPZMQ_INCLUDE_DIR)
    message(FATAL_ERROR "cppzmq (zmq.hpp) not found. Install cppzmq-dev (see HUMAN_TASKS.md).")
  endif()

  # --- liboqs (ML-KEM-768) ---
  find_package(liboqs CONFIG QUIET)
  set(VOID_V8_LIBS PkgConfig::ZMQ OpenSSL::Crypto)
  set(VOID_V8_DEFS "")
  if(liboqs_FOUND)
    message(STATUS "liboqs found: ML-KEM-768 handshake enabled")
    list(APPEND VOID_V8_LIBS OQS::oqs)
    list(APPEND VOID_V8_DEFS VOID_HAS_LIBOQS=1)
  else()
    message(WARNING "liboqs NOT found: v8 binaries will build but FAIL CLOSED at runtime "
                    "(no ML-KEM => no key material is ever sent). See HUMAN_TASKS.md.")
  endif()

  # --- MP-SPDZ (driven as a subprocess; located, not linked) ---
  set(MPSPDZ_ROOT "$ENV{MPSPDZ_ROOT}" CACHE PATH "Path to a built MP-SPDZ checkout")
  if(MPSPDZ_ROOT AND EXISTS "${MPSPDZ_ROOT}/compile.py" AND
     EXISTS "${MPSPDZ_ROOT}/malicious-rep-bin-party.x")
    message(STATUS "MP-SPDZ found at ${MPSPDZ_ROOT}")
  else()
    message(WARNING "MP-SPDZ not found/built (need compile.py and malicious-rep-bin-party.x under "
                    "MPSPDZ_ROOT): nodes will FAIL CLOSED on decrypt. See HUMAN_TASKS.md.")
  endif()

  foreach(tgt network_node network_client)
    add_executable(${tgt} src/${tgt}.cpp)
    target_compile_features(${tgt} PRIVATE cxx_std_17)
    target_include_directories(${tgt} PRIVATE src ${CPPZMQ_INCLUDE_DIR})
    target_link_libraries(${tgt} PRIVATE ${VOID_V8_LIBS} Threads::Threads)
    target_compile_definitions(${tgt} PRIVATE ${VOID_V8_DEFS}
      VOID_MPC_PROGRAM_DIR="${CMAKE_CURRENT_SOURCE_DIR}/mpc")
    target_compile_options(${tgt} PRIVATE -Wall -Wextra -O2)
    # Phase 1 names: void_node / void_client (same binary, copied next to the original)
    string(REPLACE "network_" "void_" alias ${tgt})
    add_custom_command(TARGET ${tgt} POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:${tgt}> $<TARGET_FILE_DIR:${tgt}>/${alias})
  endforeach()

  # Phase 6 benchmark: local AES-GCM baseline + orchestrated networked run (needs liboqs and MP-SPDZ)
  add_executable(void_bench_local src/bench_local.cpp)
  target_compile_features(void_bench_local PRIVATE cxx_std_17)
  target_include_directories(void_bench_local PRIVATE src ${CPPZMQ_INCLUDE_DIR})
  target_link_libraries(void_bench_local PRIVATE ${VOID_V8_LIBS} Threads::Threads)
  target_compile_definitions(void_bench_local PRIVATE ${VOID_V8_DEFS})
  add_custom_target(bench
    COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/bench.py $<TARGET_FILE_DIR:network_node> ${MPSPDZ_ROOT} 20
    DEPENDS network_node network_client void_bench_local
    COMMENT "Running v8 benchmark (networked 3-of-5 vs local AES-GCM)")

  # Test-only client that can export key/shares for the memory-isolation test (never installed).
  add_executable(void_client_testhooks src/network_client.cpp)
  target_compile_features(void_client_testhooks PRIVATE cxx_std_17)
  target_include_directories(void_client_testhooks PRIVATE src ${CPPZMQ_INCLUDE_DIR})
  target_link_libraries(void_client_testhooks PRIVATE ${VOID_V8_LIBS} Threads::Threads)
  target_compile_definitions(void_client_testhooks PRIVATE ${VOID_V8_DEFS} VOID_TEST_HOOKS=1
    VOID_MPC_PROGRAM_DIR="${CMAKE_CURRENT_SOURCE_DIR}/mpc")
  if(BUILD_TESTING)
    if(MPSPDZ_ROOT AND EXISTS "${MPSPDZ_ROOT}/malicious-rep-bin-party.x" AND liboqs_FOUND)
      add_test(NAME v8_phase2_mpc_isolation
        COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/v8_phase2_mpc_test.py
                $<TARGET_FILE_DIR:network_node> ${MPSPDZ_ROOT})
      set_tests_properties(v8_phase2_mpc_isolation PROPERTIES TIMEOUT 600 SKIP_RETURN_CODE 77)
    else()
      message(STATUS "HUMAN ACTION REQUIRED: set -DMPSPDZ_ROOT=<built MP-SPDZ> and install liboqs to enable v8_phase2_mpc_isolation")
    endif()
    add_test(NAME crypto_hardening_checklist
      COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/crypto_hardening_checklist.py
              ${CMAKE_CURRENT_SOURCE_DIR} $<TARGET_FILE_DIR:network_node>)
    set_tests_properties(crypto_hardening_checklist PROPERTIES SKIP_RETURN_CODE 77)
    add_test(NAME v8_channel_selftest COMMAND network_node selftest --dir .)
    add_test(NAME v8_phase1_network
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/v8_phase1_network_test.sh
              $<TARGET_FILE_DIR:network_node> $<TARGET_FILE:void_cipher>)
    if(NOT liboqs_FOUND)
      set_tests_properties(v8_channel_selftest PROPERTIES WILL_FAIL TRUE)
    endif()
  endif()
endif()
