cmake_minimum_required(VERSION 3.16)
project(chain_c_wallet C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra -fstack-protector-strong)
add_compile_definitions(_GNU_SOURCE)
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
  # FORTIFY needs optimization; skipped for Debug (and sanitizer) builds.
  add_compile_options(-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2)
endif()
include(CheckPIESupported)
check_pie_supported()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
add_link_options(-Wl,-z,relro -Wl,-z,now)

# --- locate the chain_c core (the wallet's chain/crypto engine) --------------
# Release layout: chain_c is a separate repo checked out as external/chain_c.
# Override with -DCHAIN_C_ROOT=/path/to/chain_c for local development.
if(NOT DEFINED CHAIN_C_ROOT)
  set(_CHAIN_C_SUBMODULE "${CMAKE_CURRENT_SOURCE_DIR}/external/chain_c")
  if(EXISTS "${_CHAIN_C_SUBMODULE}/CMakeLists.txt")
    set(CHAIN_C_ROOT "${_CHAIN_C_SUBMODULE}" CACHE PATH "Path to the chain_c core")
  else()
    set(CHAIN_C_ROOT "$ENV{HOME}/trinote/chain_c" CACHE PATH "Path to the chain_c core")
  endif()
endif()
if(NOT EXISTS "${CHAIN_C_ROOT}/CMakeLists.txt")
  message(FATAL_ERROR
    "chain_c core not found at '${CHAIN_C_ROOT}'.\n"
    "Run 'git submodule update --init --recursive' or pass "
    "-DCHAIN_C_ROOT=/path/to/chain_c (the repo with libbonsai_chain).")
endif()

# Build the chain_c core library only (no CLIs/tests); its PUBLIC include dirs
# and link deps (libsecp256k1/libcrypto/libcurl/m/pthread) come transitively.
set(BONSAI_BUILD_BINS  OFF CACHE BOOL "" FORCE)
set(BONSAI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(${CHAIN_C_ROOT} ${CMAKE_BINARY_DIR}/chain_c EXCLUDE_FROM_ALL)

# --- ccw wallet library (src/*.c) --------------------------------------------
file(GLOB CCW_SRC CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.c)
add_library(ccw_core STATIC ${CCW_SRC})
target_include_directories(ccw_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(ccw_core PUBLIC bonsai_chain)

# --- the `ccw` multi-command CLI ---------------------------------------------
add_executable(ccw bin/ccw_main.c)
target_link_libraries(ccw PRIVATE ccw_core)

# --- tests -------------------------------------------------------------------
enable_testing()
add_subdirectory(tests)
