cmake_minimum_required(VERSION 3.10)
project(WISP_Artifact C)

set(CMAKE_C_STANDARD 11)

# Compiler flags
if(MSVC)
    add_compile_options(/O2 /arch:AVX2 /W4)
    add_definitions(-D_CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-O3 -maes -mavx2 -march=native -Wall -Wextra)
endif()

include_directories(include)

# Parameter set selection (A=Conservative, B=Recommended, C=Performance)
if(NOT DEFINED SET)
    set(SET "C")
endif()
if(SET STREQUAL "A")
    add_definitions(-DWISP_PARAM_SET=1)
elseif(SET STREQUAL "B")
    add_definitions(-DWISP_PARAM_SET=2)
else()
    add_definitions(-DWISP_PARAM_SET=3)
endif()

# Static library
set(COMMON_SOURCES
        src/aes_core.c
        src/aes_hash.c
        src/aes_prg.c
        src/ggm.c
        src/wisp_p.c
        src/wisp_p_arith.c
        src/ntt.c
        src/wisp_8.c
)
add_library(wisp_lib STATIC ${COMMON_SOURCES})

# Executables
add_executable(wisp_test tests/test_functional.c)
target_link_libraries(wisp_test wisp_lib)

add_executable(wisp_bench bench/bench_sign.c)
target_link_libraries(wisp_bench wisp_lib)

add_executable(wisp_avalanche tests/test_avalanche.c)
target_link_libraries(wisp_avalanche wisp_lib)

add_executable(wisp_compare bench/bench_compare.c)
target_link_libraries(wisp_compare wisp_lib)

add_executable(wisp_gf256 bench/bench_gf256.c)
target_link_libraries(wisp_gf256 wisp_lib)

add_executable(test_vectors bench/test_vectors.c)
target_link_libraries(test_vectors wisp_lib)

add_executable(wisp_merkle bench/bench_merkle.c)
target_link_libraries(wisp_merkle wisp_lib)

if(NOT MSVC)
    target_link_libraries(wisp_test m)
    target_link_libraries(wisp_bench m)
    target_link_libraries(wisp_avalanche m)
    target_link_libraries(wisp_compare m)
    target_link_libraries(wisp_gf256 m)
    target_link_libraries(wisp_merkle m)
endif()
