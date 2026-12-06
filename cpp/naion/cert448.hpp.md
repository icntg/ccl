# cpp/naion/cert448.hpp - Ed448 证书与 PKCS#8 私钥（DER）

## 文件概述

`cpl::cert448`：Ed448 的 X.509 证书与 PKCS#8 私钥，API、检查规则、错误码与
`cpl::cert`（Ed25519）一一对应——两个头文件都是 `cert_core.hpp` 类模板的接口层，只差
一张变体表（算法标识 1.3.101.113、57/57/114 字节的尺寸、`naion448` 的密码学入口）。
检查规则、DER 的对待方式见 `cert.hpp.md`，此处只列差别。

## 与 cpl::cert 的差别

| 项 | cert（Ed25519） | cert448（Ed448） |
|---|---|---|
| 算法标识（三处） | `30 05 06 03 2B 65 70` | `30 05 06 03 2B 65 71` |
| 公钥 / 签名长度 | 32 / 64 字节 | 57 / 114 字节 |
| PKCS#8 私钥 | 48 字节，内装 32 字节种子 | 73 字节，内装 57 字节私钥 |
| 私钥内容 | `Seed()` 返回种子 | `SecretKey()` 返回 57 字节私钥（无种子可寻回） |
| reason 前缀 | `[X] cert: ` | `[X] cert448: ` |

`PrivateKey::FromSeed` 仍接收 32 字节身份种子（`Generate()` 用系统随机造种子，256 位熵
高于 Ed448 的 224 位安全强度，与 Ed25519 版做法一致）；`Der()` 输出 73 字节的 PKCS#8：

```
30 47                 SEQUENCE
   02 01 00             INTEGER 0                version
   30 05                SEQUENCE                 algorithm
      06 03 2B 65 71      OID 1.3.101.113         Ed448
   04 3B                OCTET STRING             privateKey
      04 39               OCTET STRING            私钥（57 字节）
```

## 与 OpenSSL 的互通

- `Issue` 能逐字节复刻 OpenSSL 签发的 Ed448 证书（`test_cert448.cpp` 与向量比对）。
  OpenSSL 写的 SKID 是**原始公钥 57 字节的 SHA-1**、AKID 是 `SEQUENCE { [0] keyid }`，
  用裸 `Extension` 复刻（`cert_test_util.hpp` 的 `OpenSSLIntermediateExtensions`）；这与
  Go 生成器（Ed25519 向量）用的 SHA-256-of-SPKI 不同。
- OpenSSL 的证书、CSR（`openssl req -verify`）、`openssl verify` 链检查都与本模块产物
  互通（plan07 9.6，见 `c/naion/plan07.md` 附录 C 的实测记录）。
- OpenSSL 写的 CN 是 UTF8String；`NameFromCommonName` 仍按"全可打印则
  PrintableString"选择，两种形式都能解析，比对时用证书里的字节。

## 错误码

与 `cpl::cert` 相同（`DerError`、`UnsupportedAlgorithm`、`BadSignature`、`NotYetValid`、
`Expired`、`KeyMismatch`；数值见 `cert.hpp.md`）。参数错误用 `cpl::Error` 通用码。

## 依赖

`cpp/naion/cert_core.hpp`（全部逻辑）、`naion448.hpp`。测试：`test/test_cert448.cpp`
（29 个镜像用例 + 小阶公钥的 CSR；DER 拼装辅助在 `test/cert_test_util.hpp`，向量来自
`test/cert448_vectors.inc`，由 `test/gen_cert448_vectors.sh` 用 OpenSSL 生成）。
