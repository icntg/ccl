# ccl
common clang library

- `c/` is the C layer: the crypto block codec (`crypto.h`), the codecs, hashes and rc4, naion
  (`naion/naion.h`, with the CSM protocol), naion448 (`naion/naion448.h`, the curve448 variant of
  naion: Ed448/X448/SHAKE256 with the same CSM layers, sharing the engine in `csm_core.h`),
  naionmix (`naion/naionmix.h`, the hybrid variant: Ed448 identity signatures with X25519 key
  exchange), and the third party cJSON and log. The libraries are
  headers, and `ccl.c` is the one source file: a program compiles `ccl.c` and includes `c/`. The
  layer also builds on its own (`cmake -S c -B build`) as the static library `ccl_c`.
- `cpp/` is the C++ layer on top of it: a header-only library with the Result API (`base.hpp`,
  `strings.hpp`, `crypto.hpp`, `net.hpp`, `naion/`, `win32/`, ...) and its tests. It includes the C
  headers through `../../c/` and links `ccl_c`.

Build and tests: [BUILD.md](BUILD.md). The CSM protocol: [c/naion/PROTOCOL.md](c/naion/PROTOCOL.md)
(the "curve448 变体" section covers naion448, the "混合变体（naionmix）" section covers naionmix).
The Go implementation of naion is the `naion` module of the cgl repository, and its Python
implementation is the `naion` directory of the cpl repository. The Go and Python implementations do
not cover naion448 or naionmix yet.
