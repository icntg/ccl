cmake_minimum_required(VERSION 3.24)

# Export the compilation database for the clangd/Serena code index.
# Note: only effective with the Makefile/Ninja generators; VS generators ignore it.
# Must be set before project() so that it takes effect on the first configure.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

project(ccl C CXX)

# ── Structure ─────────────────────────────────────────────────────────────
# c/    the C layer: crypto block codec, hashes, rc4, codecs, naion, cJSON, log.c.
#       It builds on its own (cmake -S c -B build) as the static library ccl_c.
# cpp/  the C++ layer on top of it (header-only, Result API) and its tests.
option(CCL_BUILD_CPP "Build the C++ layer and its tests" ON)

# ── Compilation options ───────────────────────────────────────────────────
if(MSVC)
    # Statically link the CRT for single-file distribution and XP compatibility.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_VERBOSE_MAKEFILE ON)

enable_testing()
add_subdirectory(c)
if(CCL_BUILD_CPP)
    add_subdirectory(cpp)
endif()
