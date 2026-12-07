cmake_minimum_required(VERSION 3.24)
project(ccl_c C)

# -- Language standard --------------------------------------------------------------
# C11: naion.h and the crypto layer use C99 declarations and types.
# The GNU extensions stay on: on Linux naion.h falls back to syscall(), which the
# strict ISO modes do not declare.
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# -- Compilation options ------------------------------------------------------------
if(MSVC)
    # Sources are utf-8 throughout; disable the unsafe-CRT warnings.
    add_compile_options(/utf-8 /D_CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

set(CMAKE_VERBOSE_MAKEFILE ON)

# -- The library --------------------------------------------------------------------
# ccl_c is the whole C layer. The libraries are headers, which ccl.h lists, and ccl.c is the one
# translation unit that defines their implementations (CCL_IMPLEMENTATION, NAION_IMPLEMENTATION).
# A program that does not use CMake compiles ccl.c and adds this directory to its include path.
add_library(ccl_c STATIC ccl.c)
target_include_directories(ccl_c PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
if(WIN32)
    # The system random provider of naion (CryptGenRandom).
    target_link_libraries(ccl_c PUBLIC advapi32)
else()
    # cJSON uses the math library.
    target_link_libraries(ccl_c PUBLIC m)
endif()

# -- Tests --------------------------------------------------------------------------
enable_testing()

# naion448_standalone: compile-only checks that naion448.h builds on its own
# (plan05 appendix C, problem 1), once with the default configuration and once
# without the CSM layers. Warnings are errors: the single-header promise means
# a clean build, not just a successful one.
add_library(naion448_standalone_warnings INTERFACE)
if(MSVC)
    target_compile_options(naion448_standalone_warnings INTERFACE /W3 /WX)
else()
    target_compile_options(naion448_standalone_warnings INTERFACE -Wall -Wextra -Werror)
endif()
add_library(naion448_standalone OBJECT test/naion448_standalone.c)
target_include_directories(naion448_standalone PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(naion448_standalone PRIVATE naion448_standalone_warnings)
add_library(naion448_standalone_nocsm OBJECT test/naion448_standalone.c)
target_compile_definitions(naion448_standalone_nocsm PRIVATE NAION_LAYER_CSM=0)
target_include_directories(naion448_standalone_nocsm PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(naion448_standalone_nocsm PRIVATE naion448_standalone_warnings)

# ccl_test: the unit tests of the C layer (cutest). It exits with the number of failed tests.
add_executable(ccl_test
    test/entry.c
    test/test_crypto.c
    test/test_codec.c
    test/test_naion448.c
    test/test_naionmix.c
    test/cutest/cutest.c
)
target_link_libraries(ccl_test PRIVATE ccl_c)
add_test(NAME ccl_test COMMAND ccl_test)

# naion_test: the zero-dependency harness of naion. It defines NAION_IMPLEMENTATION itself.
add_executable(naion_test naion/test/test.c)
target_include_directories(naion_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/naion)
if(WIN32)
    target_link_libraries(naion_test PRIVATE advapi32)
endif()
add_test(NAME naion_test COMMAND naion_test)

# naion_bench: the permanent micro-benchmark of naion against naion448.
# Not a ctest: each row runs for about 0.4 s.
add_executable(naion_bench naion/test/bench_naion.c)
target_include_directories(naion_bench PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/naion)
if(WIN32)
    target_link_libraries(naion_bench PRIVATE advapi32)
endif()
