cmake_minimum_required(VERSION 3.24)
project(ccl_c C)

# -- Language standard -----------------------------------------------------
# C11: naion.h and the crypto layer use C99 declarations and types.
# The GNU extensions stay on: on Linux naion.h falls back to syscall(), which the
# strict ISO modes do not declare.
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# -- Compilation options ---------------------------------------------------
if(MSVC)
    # Sources are utf-8 throughout; disable the unsafe-CRT warnings.
    add_compile_options(/utf-8 /D_CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

set(CMAKE_VERBOSE_MAKEFILE ON)

# -- The library -----------------------------------------------------------
# ccl_c is the whole C layer: the crypto block codec with its primitives (hash, rc4),
# the codecs, naion, and the vendored cJSON and log.c.
# naion/naion.c is the single translation unit that defines NAION_IMPLEMENTATION
# (naion.h is a single-header library); the C++ layer links against it through ccl_c.
add_library(ccl_c STATIC
    utility/crypto/crypto.c
    vendor/buffer/buffer.c
    vendor/codec/base64.c
    vendor/crypto/rc4/rc4.c
    vendor/hash/hmac.c
    vendor/hash/sha256.c
    vendor/logger/log.c
    vendor/cjson/cjson.c
    naion/naion.c
)
target_include_directories(ccl_c PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
if(WIN32)
    # The system random provider of naion (CryptGenRandom).
    target_link_libraries(ccl_c PUBLIC advapi32)
endif()

# -- Tests -----------------------------------------------------------------
enable_testing()

# ccl_test: the unit tests of the crypto layer (cutest). It exits with the number of failed tests.
add_executable(ccl_test
    test/entry.c
    test/test_crypto.c
    test/test_codec.c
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
