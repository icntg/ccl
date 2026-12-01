# cpp/ — the C++ layer on top of the C layer. Add this directory from the CMakeLists.txt
# of the repository root: the targets link the C library ccl_c built from c/, and the
# headers include the C headers through relative paths (../../c/...).

# ── Language standard ─────────────────────────────────────────────────────
# C++11: the library stays within C++11 (no inline variables; gDebug / exLoggerFunc are
# exposed through inline accessors).
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ── Compilation options ───────────────────────────────────────────────────
if(MSVC)
    # Sources use utf-8 throughout; disable the unsafe-CRT warnings.
    add_compile_options(/utf-8 /D_CRT_SECURE_NO_WARNINGS /D_WINSOCK_DEPRECATED_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

# ── Test sources (platform-independent) ───────────────────────────────────
set(CPL_TEST_SOURCES
    test/entry.cpp
    test/test_net.cpp
    test/test_strings.cpp
    test/test_crypto.cpp
    test/test_naion.cpp
    test/test_plugins.cpp
    test/test_plugins_package.cpp
    test/test_plugin_loader.cpp
    test/test_identity.cpp
    test/test_base64.cpp
    test/test_der.cpp
    test/test_pem.cpp
    test/test_cert.cpp
    test/test_config.cpp
    test/test_warnwire.cpp
)

# ── POSIX-specific tests ──────────────────────────────────────────────────
# posix/network.hpp needs POSIX sockets, which the toolset of the Windows client does not have.
if(NOT WIN32)
    list(APPEND CPL_TEST_SOURCES
        test/test_posix_network.cpp
    )
endif()

# ── libsodium (off by default) ────────────────────────────────────────────
# sodium.hpp and its tests depend on external libsodium. To enable them, turn it on with -DCPL_HAS_LIBSODIUM=ON
# and make sure the libsodium headers/static libraries can be found yourself.
option(CPL_HAS_LIBSODIUM "Enable libsodium-backed wrapper and tests" OFF)
if(CPL_HAS_LIBSODIUM)
    add_compile_definitions(CPL_HAS_LIBSODIUM=1)
    list(APPEND CPL_TEST_SOURCES
        test/test_libsodium.cpp
        test/test_naion_libsodium_interop.cpp
    )
endif()

# ── Windows-specific tests ────────────────────────────────────────────────
# The Result-API migration of the legacy win32/utility layer is in progress (deep multi-file refactor of api.hpp/sys.hpp/utility/).
# Include them with -DCPL_BUILD_WIN32_TESTS=ON; off by default until the migration is complete.
option(CPL_BUILD_WIN32_TESTS "Build win32/utility tests (Windows only)" OFF)
if(CPL_BUILD_WIN32_TESTS AND WIN32)
    add_compile_definitions(CPL_BUILD_WIN32_TESTS=1)
    list(APPEND CPL_TEST_SOURCES
        test/test_win32_utility.cpp
        test/test_sys_crypto.cpp
        test/test_sys_network.cpp
        test/test_thread.cpp
        test/test_file.cpp
        test/test_service.cpp
        test/test_trick.cpp
        test/test_session_multi.cpp)
endif()

# ── Build the executables ─────────────────────────────────────────────────
# naion is a single-header library whose one implementation unit (c/naion/naion.c) is part of ccl_c.
add_executable(cpl_test ${CPL_TEST_SOURCES})
target_include_directories(cpl_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(cpl_test PRIVATE ccl_c)

# ── The certificate demo ──────────────────────────────────────────────────
# A stand-alone program that runs the certificate and configuration flow end to
# end: a self-signed root, an intermediate issued by it, the chain and a signed
# configuration token, written as PEM and jwt files into the working directory.
add_executable(cert_demo demo/cert_demo.cpp)
target_include_directories(cert_demo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(cert_demo PRIVATE ccl_c)

if(WIN32)
    # Import libraries linked by the win32 layer (advapi32/psapi/userenv ship with the SDK).
    # Note: ws2_32 etc. are loaded dynamically via LoadLibrary through cpl::sys::api, not linked statically.
    target_link_libraries(cpl_test PRIVATE psapi userenv)
endif()

# ── CTest ─────────────────────────────────────────────────────────────────
enable_testing()
add_test(NAME cpl_test COMMAND cpl_test)
# The demo exits with a non-zero code when a step fails.
add_test(NAME cert_demo COMMAND cert_demo)
