cmake_minimum_required(VERSION 3.20)
project(guillotine_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "guillotine-cpp needs Clang (musttail + preserve_none tail-call dispatch)")
endif()

set(EVM_DEPS "$ENV{EVM_DEPS}" CACHE PATH "Prefix holding the prebuilt crypto dependencies")
if(NOT EVM_DEPS)
  set(EVM_DEPS /opt/evm-deps)
endif()

option(GUILLOTINE_NATIVE "Tune for the build machine (-march=native)" ON)
option(GUILLOTINE_LTO "ThinLTO" ON)
option(GUILLOTINE_OPSTATS "Count executed opcode n-grams in Tier 0 (profiling builds only)" OFF)

add_compile_options(-Wall -Wextra -Wno-unused-parameter -fno-rtti)
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")
if(GUILLOTINE_NATIVE)
  add_compile_options(-march=native)
endif()
if(GUILLOTINE_LTO)
  add_compile_options(-flto=thin)
  add_link_options(-flto=thin -fuse-ld=lld)
endif()

if(GUILLOTINE_OPSTATS)
  add_compile_definitions(GUILLOTINE_OPSTATS)
endif()

add_library(guillotine_precompiles STATIC)
file(GLOB PRECOMPILE_SOURCES CONFIGURE_DEPENDS src/precompiles/*.cpp)
target_sources(guillotine_precompiles PRIVATE ${PRECOMPILE_SOURCES} src/crypto/keccak.cpp)
target_include_directories(guillotine_precompiles PUBLIC src)
target_include_directories(guillotine_precompiles SYSTEM PUBLIC ${EVM_DEPS}/include)
# mcl's headers need RTTI-free builds to agree with the library; keep exceptions on.
target_link_libraries(guillotine_precompiles PUBLIC
  ${EVM_DEPS}/lib/libckzg.a
  ${EVM_DEPS}/lib/libblst.a
  ${EVM_DEPS}/lib/libsecp256k1.a
  ${EVM_DEPS}/lib/libmcl.a
  gmp crypto pthread m)

set(CORE_SOURCES
  src/state/state.cpp
  src/evm/evm.cpp
  src/evm/interp.cpp
  src/trie/mpt.cpp)
add_library(guillotine_core STATIC ${CORE_SOURCES})
target_include_directories(guillotine_core PUBLIC src)
target_link_libraries(guillotine_core PUBLIC guillotine_precompiles)

file(GLOB TEST_SOURCES CONFIGURE_DEPENDS tests/*.cpp)
add_executable(guillotine_cpp_tests ${TEST_SOURCES})
target_link_libraries(guillotine_cpp_tests PRIVATE guillotine_core)

# Standalone regression check with its own main, outside the tests/*.cpp glob.
add_executable(guillotine_cpp_gas_limit_test tests/regression/gas_limit_range.cpp)
target_link_libraries(guillotine_cpp_gas_limit_test PRIVATE guillotine_core)

add_executable(guillotine-cpp-eest src/tools/eest_main.cpp)
target_include_directories(guillotine-cpp-eest SYSTEM PRIVATE ${EVM_DEPS}/include)
target_link_libraries(guillotine-cpp-eest PRIVATE guillotine_core ${EVM_DEPS}/lib/libyyjson.a)

# Build the same sources under a separate namespace for opt-in observation. The
# regular interpreter contains no observer, dispatch branch or profile metadata.
add_library(guillotine_observed STATIC
  ${CORE_SOURCES} ${PRECOMPILE_SOURCES} src/crypto/keccak.cpp src/tools/bench_trace.cpp)
target_compile_definitions(guillotine_observed PRIVATE GUILLOTINE_TRACE guillotine=guillotine_observed)
target_include_directories(guillotine_observed PRIVATE src)
target_link_libraries(guillotine_observed PRIVATE guillotine_precompiles ${EVM_DEPS}/lib/libyyjson.a)

add_executable(guillotine-cpp-bench src/tools/bench_main.cpp)
target_include_directories(guillotine-cpp-bench SYSTEM PRIVATE ${EVM_DEPS}/include)
target_link_libraries(guillotine-cpp-bench PRIVATE guillotine_observed guillotine_core ${EVM_DEPS}/lib/libyyjson.a)
