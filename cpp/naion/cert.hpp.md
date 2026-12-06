# cpp/naion/cert.hpp - Ed25519 证书与 PKCS#8 私钥（DER）

## 文件概述

Ed25519 的 X.509 证书与 PKCS#8 私钥：内存里保存 DER，边界上进出 PEM。能解析、能校验、
能按模板签发。**不认识 JSON、JWT 和任何应用配置**——令牌外壳在
`cpp/utility/config.hpp`。

本文件是 `cert_core.hpp` 类模板的 **Ed25519 接口层**（plan07）：与算法无关的解析、
签发、链检查都在核心里，这里定义变体表（算法标识、尺寸、密码学入口）并恢复平名。
Ed448 的对应层是 `cert448.hpp`（见 `cert448.hpp.md`），行为与本层一一对应。

DER 字节是唯一事实来源：对象的每个字段都是加载时从字节里切出的视图；`Der()` 返回
存储的原始字节（从不重新序列化），读取器又拒绝一切非最短形式，所以解析不会让字节
漂移。此文件不打开文件、不读时钟（调用方传入时间）、除 naion 的密码学外不调用任何
平台接口；全部函数是纯函数，可多线程同时调用。

规则依据 `client/DESIGN_terminal_groups.md` 第 4.3.1 节（令牌规则现在由
`cpp/utility/config.hpp` 实现，编号不变）。

## 命名空间结构

```
cpl::cert
├── Certificate           一张证书（FromDer / FromPem / Issue）
├── CertificateRequest    一个证书请求（Create / FromDer / FromPem / Verify / Template）
├── PrivateKey            一把私钥（Generate / FromSeed / FromDer / FromPem）
├── CertificateChain      证书链，叶子在前（FromDer / FromPem / FromCertificates）
├── CertificateTemplate   Issue 的模板
├── Extension             扩展（BasicConstraints / KeyUsage 构造器）
├── NameFromCommonName()  只有 CN 的名字
└── impl                  内部实现
```

## 各对象的检查

| 对象 | 检查 | 错误码 |
|---|---|---|
| 证书 | 良构 DER，符合 RFC 5280 模板（version/serial/两个算法标识/issuer/validity/subject/SPKI/三个可选元素按序） | `DerError` |
| 证书 | 三处算法标识都是 Ed25519（1.3.101.112）无参数；公钥 32 字节 | `UnsupportedAlgorithm` / `DerError` |
| 证书 | 签名 64 字节且被签发者公钥验过（`VerifySignature`） | `BadSignature` |
| 证书 | `notBefore - grace <= now <= notAfter`（`CheckValidity`） | `NotYetValid` / `Expired` |
| 私钥 | 恰好是 PKCS#8 Ed25519 的 48 字节（version 0、Ed25519 算法、32 字节种子） | `DerError` / `UnsupportedAlgorithm` |
| 私钥 | 由种子推出的公钥与证书公钥相同（`Certificate::Matches`） | 返回 bool |
| 链 | 1–16 张，每张被后继签名，最后一张被根签名（`VerifySignatures`） | `BadSignature` |
| 链 | 每张都在有效期内（`CheckValidity`） | `NotYetValid` / `Expired` |
| 请求 | PKCS#10 结构：version 0、Name、Ed25519 SPKI、`[0]` attributes、两处算法都是 Ed25519（`FromDer`） | `DerError` / `UnsupportedAlgorithm` |
| 请求 | certificationRequestInfo 上的自签名能用请求里的公钥验过（`Verify`，密钥持有证明） | `BadSignature` |

`VerifySignatures` 与 `CheckValidity` 分开，是为了"只验签、不查时间"（已安装的配置
永久有效）。解析不验证签名：`FromDer` 只管结构，`VerifySignature` 管签名，调用方可以
检查一张签名有问题的证书。

## 私钥的 DER（48 字节）

```
30 2E                 SEQUENCE
   02 01 00             INTEGER 0                version
   30 05                SEQUENCE                 algorithm
      06 03 2B 65 70      OID 1.3.101.112          Ed25519
   04 22                OCTET STRING             privateKey
      04 20               OCTET STRING            seed（32 字节）
```

私钥只认这一种形式，不猜格式；导入裸 32 字节种子用 `FromSeed`。析构时用
`naion_memzero` 清零自己持有的副本；`Seed()`/`Der()` 返回副本，由调用方负责。

## Issue（模板签发）

1. 校验模板：`serial >= 1`、`notAfter > notBefore`、两个 Name 是良构 SEQUENCE、公钥非
   全零、扩展数 ≤ 16、每个 OID 与值良构、两个时间"写后读回"一致（拒绝 X.509 表达不了
   的时刻）。
2. 编码 tbsCertificate（固定 v3），用签名者做 Ed25519 签名，包成证书。
3. 自检：过一遍 `FromDer` 和 `VerifySignature(signer)` 才返回。

用法：自签根证书 `issuer = subject`、`signer` 是自己；签下级 `issuer` 用上级的
`Subject()`、`signer` 是上级私钥。时间 1950–2049 写 UTCTime，其余写 GeneralizedTime
（RFC 5280）。`Extension::BasicConstraints`/`KeyUsage` 写出标准字节（如
keyCertSign|crlSign → `03 02 01 06`），带 SKID/AKID 的扩展可用裸 `Extension` 复刻
Go/OpenSSL 的产物——`test/test_cert.cpp` 用生成器的种子重建私钥，与 Go 生成的证书做
**字节级比对**。

## 证书请求（CSR，PKCS#10）

终端向服务器要证书的标准做法（RFC 2986）：

```
CertificationRequest ::= SEQUENCE {
    certificationRequestInfo,   -- 版本 0、subject 名、SubjectPublicKeyInfo、[0] attributes
    signatureAlgorithm,         -- Ed25519
    signature }                 -- 对 certificationRequestInfo 的 Ed25519 签名
```

- **客户端**：`PrivateKey::Generate()` 生成设备密钥，`CertificateRequest::Create(subject,
  key, wishedExtensions)` 构造并签名——这个签名就是"我持有该私钥"的证明。想要的扩展放
  在 extensionRequest 属性里（PKCS#9，1.2.840.113549.1.9.14）；没有愿望时 attributes
  是空 SET（`A0 00`，与 Go/OpenSSL 的写法一致）。PEM 标签 `CERTIFICATE REQUEST`。
- **服务器**：`FromDer`/`FromPem` 严格解析（version 0、Name 良构、SPKI 是 Ed25519 且
  32 字节、attributes 里每个属性是 `SEQUENCE { OID, SET }`、extensionRequest 至多一个
  且其 SET 恰好包含一个 Extensions 序列），`Verify()` 验自签名，`Template()` 把
  subject/公钥/愿望抄进 `CertificateTemplate`——serial、issuer、有效期和最终扩展由
  CA 决定，`Certificate::Issue` 签发。
- 产物与 Go 的 `x509.ParseCertificateRequest`、OpenSSL 的 `openssl req -verify` 互通
  （demo 已交叉验证）。

## 错误码

| 错误码 | 值 |
|---|---|
| `DerError` | `0x40000001` |
| `UnsupportedAlgorithm` | `0x40000003` |
| `BadSignature` | `0x40000004` |
| `NotYetValid` | `0x40000005` |
| `Expired` | `0x40000006` |
| `KeyMismatch` | `0x40000007` |

参数错误用 `cpl::Error` 通用码（`InvalidArgument`/`NullPointer`）。reason 均以
`[X] cert: ` 开头。

## 依赖

`cpp/base.hpp`、`cpp/naion/der.hpp`、`pem.hpp`、`naion.hpp`（签名/验签/密钥派生/
`naion_memzero`/系统随机）、`cert_core.hpp`（全部逻辑）。测试：`test/test_cert.cpp`。
