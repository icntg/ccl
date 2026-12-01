# ccl
common clang library

- `c/` is the C layer: the crypto block codec (`crypto.h`), the codecs, hashes and rc4, naion
  (`naion/naion.h`, with the CSM protocol), and the third party cJSON and log. The libraries are
  headers, and `ccl.c` is the one source file: a program compiles `ccl.c` and includes `c/`. The
  layer also builds on its own (`cmake -S c -B build`) as the static library `ccl_c`.
- `cpp/` is the C++ layer on top of it: a header-only library with the Result API (`base.hpp`,
  `strings.hpp`, `crypto.hpp`, `net.hpp`, `naion/`, `win32/`, ...) and its tests. It includes the C
  headers through `../../c/` and links `ccl_c`.

Build and tests: [BUILD.md](BUILD.md). The CSM protocol: [c/naion/PROTOCOL.md](c/naion/PROTOCOL.md).
The Go implementation of naion is the `naion` module of the cgl repository, and its Python
implementation is the `naion` directory of the cpl repository.
