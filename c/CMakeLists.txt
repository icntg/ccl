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

# ccl_test: the unit tests of the C layer (cutest). It exits with the number of failed tests.
add_executable(ccl_test
    test/entry.c
    test/test_crypto.c
    test/test_codec.c
    test/test_naion448.c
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
