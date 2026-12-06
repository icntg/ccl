# cpp/naion/naion448.hpp - Ed448/X448 的 C++ 封装

## 文件概述

`c/naion/naion448.h` 的 C++ 封装，**只包含证书模块需要的部分**（plan07 D10）：密钥类型、
错误码、两个密钥派生入口和 Stream 上的签名/验签。CSM-448 引擎没有封装——有调用方
需求时再加。

## 内容

| 名字 | 说明 |
|---|---|
| `ESD` / `ESK` / `EPK` | 32 字节种子 / 57 字节私钥 / 57 字节公钥（`std::array`） |
| `Errors` | 错误码：基值 `7 << 32`（见下表；plan07 建议 `5 << 32`，被 identity.hpp 占用，实施时 grep 后改用 7） |
| `KeypairFromSeed(seed)` | 种子 → `naion448_keypair`（私钥 = SHAKE256(seed) 前 57 字节） |
| `KeypairFromSecretKey(sk)` | PKCS#8 里的 57 字节私钥 → 密钥对（`naion448_sign_sk_to_keypair`，plan06/07 的 C 接口） |
| `Utility::Sign(buffer, sk)` | 用 57 字节私钥签名（内部派公钥）；重复签名请先 `KeypairFromSecretKey` 再调 `naion448_sign` |
| `Utility::Verify(sig, buffer, pk)` | 验签；签名长度不是 114 字节返回 `InvalidArgument` |

## 错误码

| 错误码 | 值 |
|---|---|
| `Errors::Sign` | `(7 << 32) \| 1` |
| `Errors::Verify` | `(7 << 32) \| 2` |
| `Errors::KeypairFromSeed` | `(7 << 32) \| 3` |
| `Errors::KeypairFromSecretKey` | `(7 << 32) \| 4` |

reason 以 `[X] ` 开头（函数名），不带名字空间前缀——与 `naion.hpp` 的风格一致。

## 与 Ed25519 封装的差别

Ed25519 的 PKCS#8 存的是 32 字节种子，Ed448 存的是 57 字节私钥本身（RFC 8410），所以
这里有两个派生入口：种子是 cpl 的"身份种子"约定（plan05），私钥是文件里的字节。每个
57 字节序列都是合法的 Ed448 私钥，两个入口都不会因为内容失败。

## 依赖

`cpp/base.hpp`、`strings.hpp`、`crypto.hpp`、`c/naion/naion448.h`。测试：
`test/test_naion448.cpp`；C 层测试 `c/test/test_naion448.c`。
