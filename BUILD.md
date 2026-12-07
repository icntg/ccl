# ccl 构建与测试

ccl 分两层。`c/` 是 C 层，编成静态库 `ccl_c`。C 层的库都是头文件（`crypto.h`、`codec.h`、`sha256.h`、
`hmac.h`、`rc4.h`、`buffer.h`、`naion/naion.h`、`naion/naion448.h`（curve448 变体）、
`naion/naionmix.h`（混合变体：Ed448 身份签名 + X25519 密钥交换），以及第三方的
`vendor/cjson.h` 和 `vendor/log.h`），`ccl.c`
是唯一的源文件，它定义这些头文件的实现。`cpp/` 是 C++ 层：header-only 的公共库（Result API）加上它的
测试。头文件用 `c/xxx.h` 引用 C 头文件，仓库根目录在头文件搜索路径里，目标链接 `ccl_c`。

测试用 [doctest](https://github.com/doctest/doctest)（`cpl_test`）、cutest（`ccl_test`）和 naion 自带的
测试程序（`naion_test`）。

## 依赖

- 平台无关核心：无外部依赖（naion 自带系统 RNG：Windows CryptGenRandom / Linux
  getrandom / 其它 POSIX /dev/urandom）。
- win32/utility 遗留层已迁移到 Result API（`cpl::sys::utility`）。架构：
  - 单一 `base.hpp`：`utility/base.hpp`、`utility/strings.hpp` 改为顶层 re-export，
    消除历史上两者 include guard 完全相同、`cpl::Error` 重复定义的冲突。
  - `api.hpp`/`sys.hpp` 保持 Win32 原生格式（`INT32`/`string`/`_Out_`、动态加载）；
    其 `IContext::Load/Unload` 返回 `Int32Result`，并在 `cpl::win32` 内提供原生
    `Format/Hex/Unhex/Base64Encode/UINT32ToIPString` shim + `RC()` 解包 Int32Result。
  - `utility/net.hpp` 仅保留 Win32 原生 iphlpapi 辅助（`MakeIpForwardRow`、原生
    `UINT32ToIPString`）；平台无关 IPv4 解析用顶层 `net.hpp`（Result API）。
  - `win32/utility.hpp` 在 `cpl::sys::utility` 下做 Result 封装（process/path/session
    + IsAdministrator/IsLikelyRunningAsService/GetSystemGUID/GetHardwareUUID/
    GetUserSID/RunOnlyOnce 等）。
  - 跨编译器：`__kernel_entry` 在非 MSVC 上 no-op；`Reserved3`/`InheritedFromUniqueProcessId`
    按工具集择一；函数指针存 `void*` 用 `reinterpret_cast`。
  通过 `-DCPL_BUILD_WIN32_TESTS=ON`（仅 Windows）纳入 `test_win32_utility.cpp`，
  默认关闭（Linux/musl 无 win32 代码）。

## 构建

在仓库根目录配置，`c/` 和 `cpp/` 一起构建：

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

`-DCCL_BUILD_CPP=OFF` 只构建 C 层。只需要 C 层时也可以单独配置它：`cmake -S c -B build_c`。
可执行文件在构建目录的 `c/`（`ccl_test`、`naion_test`）和 `cpp/`（`cpl_test`、`cert_demo`）下。

| 路径 | 内容 |
|---|---|
| `c/` | C 层：各个头文件和入口 `ccl.c`。这一层可以单独构建 |
| `c/naion/` | `naion.h`、`naion448.h`、`naionmix.h`、25519 底层实现 `curve25519_core.h`（`naion.h` 内部包含）、共享的 CSM 引擎 `csm_core.h`、`PROTOCOL.md` 和 C 测试（含基准程序 `naion_bench`，它不是 ctest；每行约 0.4 秒，用 `--target naion_bench` 构建） |
| `c/naion/tools/` | `gen_curve25519_tables.c`：重新生成 `curve25519_core.h` 内嵌的预计算表（平时不需要跑；输出的表必须与文件里的逐字节一致） |
| `cpp/` | C++ 层：`base.hpp`、`strings.hpp`、`crypto.hpp`、`net.hpp`、`plugins.hpp` 等，`win32/`、`posix/`、`utility/` |
| `cpp/naion/` | naion、base64、cert、der、pem 的 C++ 头文件 |

使用 C++ 层的工程要带上 C 层。C++ 层没有需要编译的 `.cpp`。你只需要编译 `c/ccl.c` 这一个文件，并把
`c/` 加到头文件搜索路径里。如果你使用 CMake，你也可以在 `add_subdirectory` 之后链接 `ccl_c`。

naion 的 Go 实现在 `cgl` 仓库的 `naion/` 目录，Python 实现在 `cpl` 仓库的 `naion/` 目录。跨语言测试是
`cpl/naion/test/csm_test.py`，它用 `--c-dir` 和 `--go-dir`（或环境变量 `NAION_C_DIR`、`NAION_GO_DIR`）
指定这两个目录，默认取同级的仓库。

identity（`cpp/utility/identity.hpp`：base32x 编码和 ObjectId 生成）的 Go 实现在 `cgl` 仓库的 `identity/`
目录，Python 实现在 `cpl` 仓库的 `identity/` 目录。它的跨语言测试是 `cpl/identity/test/cross_test.py`。
这个测试用 `go` 编译 Go peer，用 C 和 C++ 编译器（`cc` 和 `c++`，或 Visual Studio 的 `cl`）把
`cpp/test/identity_peer.cpp` 和 `c/ccl.c` 编成 C++ peer。然后它在一台机器上比较三种语言的结果：
base32x 的编码和解码、ObjectId 的布局。三种语言的机器指纹（主机名的 SHA256）如果不同，测试只给出
提示，不算失败。某个语言的工具链不存在时，测试跳过这个语言；加 `--strict` 可以让跳过算作失败。

## 各平台构建

> 约定：每台机器只验证当前平台的结果。Windows 跑 cl/gcc，Linux 跑 musl-gcc。

### 1. MSVC `cl` (v141_xp, x86)

`build_cl.bat` 自动调用 `vcvarsall x86` + VS 自带的 CMake/Ninja，编译器指向
`14.51.36231\bin\Hostx86\x86\cl.exe`（v141_xp 工具集）：

```bat
build_cl.bat
```

注意：直接 `cl` 加 Windows 10 SDK 的 UCRT 头编译出的程序不能在 Windows XP 上运行
（加载时 0xC0000139，入口点缺失）。面向 XP 请用上面的 v141_xp 工具集，或
CMake `-G "Visual Studio 17 2022" -A Win32 -T v141_xp`。

等价的手工步骤：

```bat
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x86
set "CMAKE=C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
set "NINJA=C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
set "CL=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231\bin\Hostx86\x86\cl.exe"
cmake -S . -B build_cl -G Ninja ^
      -DCMAKE_MAKE_PROGRAM="%NINJA%" ^
      -DCMAKE_BUILD_TYPE=Release ^
      -DCMAKE_C_COMPILER="%CL%" -DCMAKE_CXX_COMPILER="%CL%"
cmake --build build_cl
build_cl\cpp\cpl_test.exe
```

### 2. MinGW-w64 `gcc` (Windows)

```bash
CMAKE=/c/home/dev/mingw64/bin/cmake.exe
"$CMAKE" -S . -B build_gcc -G Ninja \
    -DCMAKE_C_COMPILER=C:/home/dev/mingw64/bin/gcc.exe \
    -DCMAKE_CXX_COMPILER=C:/home/dev/mingw64/bin/g++.exe \
    -DCMAKE_MAKE_PROGRAM=C:/home/dev/mingw64/bin/ninja.exe
"$CMAKE" --build build_gcc
PATH="/c/home/dev/mingw64/bin:$PATH" ./build_gcc/cpp/cpl_test.exe
```

### 3. musl-gcc (WSL2, 静态链接)

WSL2 的 Debian `musl-tools` 只提供 C 工具链，不含 C++ stdlib。用 Alpine 容器
（自带 musl + libstdc++）做静态构建最干净。镜像 `cpp/test/musl.Dockerfile` 已预装
g++/cmake/ninja 并配置国内源，避免每次构建都跑 apk：

```bash
# 1. 构建镜像 (一次即可)
docker build -t ccl-musl -f cpp/test/musl.Dockerfile .

# 2. 挂载源码，增量构建+测试
docker run --rm -v /mnt/c/home/src/icntg/ccl:/work -w /work ccl-musl sh -c '
  cmake -S . -B build_musl -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
      -DCMAKE_EXE_LINKER_FLAGS=-static
  cmake --build build_musl
  build_musl/cpp/cpl_test
'
```

构建产物 `cpl_test` 是**完全静态**的 musl 二进制（`nm | grep " U "` 为 0，
`ldd` 仅报告 `ld-musl-x86_64.so.1`）。

### 4. Windows XP（`v141_xp` 工具集）

C 层和 C++ 层都支持 Windows XP SP3。要得到能在 XP 上运行的程序，你需要使用 `v141_xp` 工具集。
这个工具集使用 v141 编译器、Windows 7.1A SDK 和静态运行库。它只能和 Visual Studio 生成器一起使用。
下面的命令使用 Visual Studio 2022 的生成器名称。如果你使用其他版本的 Visual Studio，请填写对应的名称。

```bat
cmake -S . -B build_xp -G "Visual Studio 17 2022" -A Win32 -T v141_xp ^
    -DCMAKE_CXX_FLAGS="/EHsc /DDOCTEST_CONFIG_NO_WINDOWS_SEH"
cmake --build build_xp --config Release
```

这两个编译选项是给测试程序 `cpl_test` 用的，原因如下：

- `DOCTEST_CONFIG_NO_WINDOWS_SEH`：doctest 的“致命错误处理”功能会调用系统函数
  `SetThreadStackGuarantee`。32 位的 Windows XP 没有这个函数，所以测试程序在 XP 上无法启动。
  这个开关关闭该功能，库的代码不受影响。
- `/EHsc`：你在命令行上给出 `CMAKE_CXX_FLAGS` 时，会覆盖 CMake 的默认值，而默认值里包含 `/EHsc`。
  doctest 需要异常处理，所以你要把它写回来。

可执行文件在 `build_xp\c\Release\` 和 `build_xp\cpp\Release\` 下。

第 1 节的方法只更换了编译器程序的路径。它没有应用 `v141_xp` 工具集的属性，所以生成的程序要求
子系统版本 6.0。Windows XP 只支持 5.1，所以这样的程序在 XP 上无法启动。

## 用 CTest 跑

```bash
cmake --build build_xxx
ctest --test-dir build_xxx
```

## Windows 专有测试（test_win32_utility）

仅 Windows 平台，需显式开启，默认关闭：

```bat
:: MSVC cl (v141_xp)
build_cl.bat            :: 默认不含 win32 测试
:: 开启 win32 测试：
cmake -S . -B build_cl -G Ninja ^
    -DCMAKE_MAKE_PROGRAM="...\ninja.exe" ^
    -DCMAKE_CXX_COMPILER="...\14.51.36231\bin\Hostx86\x86\cl.exe" ^
    -DCMAKE_BUILD_TYPE=Release -DCPL_BUILD_WIN32_TESTS=ON
cmake --build build_cl && build_cl\cpp\cpl_test.exe
```

```bash
# MinGW gcc
cmake -S . -B build_gcc_w32 -G Ninja \
    -DCMAKE_C_COMPILER=C:/home/dev/mingw64/bin/gcc.exe \
    -DCMAKE_CXX_COMPILER=C:/home/dev/mingw64/bin/g++.exe \
    -DCMAKE_MAKE_PROGRAM=C:/home/dev/mingw64/bin/ninja.exe \
    -DCPL_BUILD_WIN32_TESTS=ON
cmake --build build_gcc_w32
PATH="/c/home/dev/mingw64/bin:$PATH" ./build_gcc_w32/cpp/cpl_test.exe
```

## 测试清单

| 文件 | 覆盖 | 平台 |
|---|---|---|
| `test/test_strings.cpp` | Hex/Base64/Length 编解码、Format、Trim、Split/Join、StrInStr、UTF16LE | 全平台 |
| `test/test_crypto.cpp` | SHA256/HMAC-SHA256 已知向量、RC4(RFC 6229)、Crypto_RC4_HMAC256 往返+篡改、UnsafeRandom | 全平台 |
| `test/test_net.cpp` | IPv4 解析、掩码、网关、AddressRange | 全平台 |
| `test/test_naion.cpp` | Seal/Open、Sign/Verify、CSM Client/Server 双向往返、UDP 预算、篡改检测 | 全平台 |
| `test/test_win32_utility.cpp` | 进程/路径/会话、管理员/服务探测、机器标识、SID、RunOnlyOnce、递归建目录 | 仅 Windows |

| `c/test/test_crypto.c`, `c/test/test_codec.c` | 数据块加解密的往返与篡改、base64 的三种形式、hex、长度编码的已知向量 | 全平台 |
| `c/test/test_naion448.c` | naion448：SHAKE256 已知向量、Ed448/X448 的 RFC 向量与边界拒绝、密钥转换、CSM/CA/SESSION 往返、篡改、共存互斥、确定性测试向量 | 全平台 |
| `c/test/test_naionmix.c` | naionmix：静态密钥派生、CA 签名辅助函数、CSM/CA/SESSION 往返、篡改、错误静态公钥、参数检查、三变体共存互斥、确定性测试向量 | 全平台 |
| `c/naion/test/test.c` | naion 自带的测试程序 | 全平台 |