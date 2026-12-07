# Cert 模块的 Ed448 版本 — plan07 设计文档

> 状态：已实施（2026-12-07，提交 `b3bf568` 到 `5d55594`，共 8 个）。验收没有通过：有 2 个问题需要修复，见附录 D。
> 日期：2026-12-07
> 已确定的事项：用户要求制定 plan07，内容是给 cert 模块做一个 Ed448 版本。用户确定的范围是“参照当前功能（Ed25519）做一个 curve448 的版本”：功能一一对应，不增加读文件的功能，不增加读取证书字段的函数。「五」的每一项设计决策都给出了推荐选项。如果用户没有异议，实施者按推荐选项执行。
> 影响：本方案把 `cert.hpp` 和 `config.hpp` 的实现移到两个新的核心头文件，原来的两个头文件变成薄接口层。Ed25519 版本的对外 API、行为、错误码和测试都保持不变。本方案新增三个头文件（`naion448.hpp`、`cert448.hpp`、`config448.hpp`），新增一个 C 接口 `naion448_sign_sk_to_keypair`，新增一个测试向量生成脚本。
> 与 plan05、plan06 的关系：plan05 的「十三、后续工作」把“naion448 的 C++ 封装”和“证书格式支持 Ed448”列为第 2 项和第 3 项，本方案完成这两项。plan06 已实施，其中 `naion448_sign_verify` 已经拒绝小阶公钥，所以本方案没有前置依赖。

---

## 〇、结论

1. **做什么。** 本方案给 cert 模块增加一个 Ed448 版本。它的功能与现在的 Ed25519 版本一一对应：证书、私钥、证书链、证书请求、模板签发，以及令牌的 `Jwt::Load` 和 `Jwt::Save`。完整的对照表在「四」。
2. **怎么用。** Ed25519 版本的名字不变，仍然是 `cpl::cert` 和 `cpl::config`。Ed448 版本的名字是 `cpl::cert448` 和 `cpl::config448`。调用方把名字空间换成带 448 的名字，再把密钥类型从 `cpl::naion` 的类型换成 `cpl::naion448` 的类型，其余的代码不用改。
3. **怎么做。** 两个版本共用一份核心代码，文件是 `cert_core.hpp` 和 `config_core.hpp`。与算法有关的内容集中在一张“变体表”里，每个版本各有一张。这样 DER 解析、时间转换、签发编码和规则检查都只有一份，以后修一个缺陷只需要改一处。
4. **Ed25519 版本不变。** 这是硬性约束。重构之后，`test_cert.cpp` 和 `test_config.cpp` 不改一行就全部通过，用例数和断言数都不变。
5. **互通已经验证。** 本机的 OpenSSL 3.5.9 与 naion448 用同一个种子推出相同的私钥和公钥。双方对同一条消息的签名逐字节相同，并且能被对方验过（附录 B）。所以 Ed448 版本能直接读取 OpenSSL 生成的私钥文件、证书和证书请求。
6. **测试向量改由 OpenSSL 生成。** Go 的标准库不支持 Ed448，所以现有的 Go 生成器不能扩展。本方案用一个 shell 脚本调用 OpenSSL 来生成向量。向量的名字与现有的 47 个相同，另外增加 5 个。
7. **规模（估计）。** 大约 1800 行代码从两个头文件移到两个核心头文件。需要新写的库代码大约 300 行，测试大约 2300 行（其中大部分从现有的测试改写），向量脚本大约 400 行。一共分 8 步，每一步单独成一个提交。
8. **需要用户确认的事项有 7 项。** 它们都在「十二」，并且都有推荐选项。

## 一、背景

### 1.1 现状

cert 模块在 `cpp/naion/cert.hpp`（1440 行）。令牌外壳在 `cpp/utility/config.hpp`（418 行）。两个文件都只支持 Ed25519。与算法有关的内容写在四个地方：

1. **尺寸。** 公钥是 32 字节，签名是 64 字节，PKCS#8 私钥的内容是 32 字节。
2. **算法标识。** 三处算法标识必须逐字节等于 `30 05 06 03 2B 65 70`。这个 OID 是 1.3.101.112（Ed25519）。
3. **密码学函数。** 代码直接调用 `naion_sign_ed25519_seed_keypair`、`naion_sign_ed25519_detached` 和 `naion_sign_ed25519_verify_detached`。
4. **令牌的 `alg`。** `Jwt::Load` 只接受 `"EdDSA"`，`Jwt::Save` 只写出 `"EdDSA"`。

与算法无关的部分占大多数：DER 读写、Name 检查、时间转换、扩展编码、证书请求的解析、证书链的检查，以及令牌的 8 条规则。

在仓库里，这两个头文件的调用方只有三个文件：`cpp/demo/cert_demo.cpp`、`cpp/test/test_cert.cpp` 和 `cpp/test/test_config.cpp`。ifw 客户端的代码不在这个仓库里。它调用 `Jwt::Load(token, rootPublicKey, options, config)`，本方案保持这个签名不变。

### 1.2 需求

用户要求参照现有功能做一个 curve448 的版本。动机与 plan05 相同：椭圆曲线可能存在潜在的风险，所以需要一条备用的路线。plan05 和 plan06 已经让 C 层同时具备两种算法。本方案把证书模块和令牌外壳补齐到同样的状态。

### 1.3 名词

| 名词 | 解释 |
|---|---|
| 证书 | 一段有签名的数据。它把一个名字和一个公钥绑在一起，并且由签发者证明这种绑定。 |
| DER | 证书和私钥在磁盘上的二进制格式。本方案在内存里保存的就是这种格式。 |
| PEM | DER 的文本形式，用 base64 编码，首尾各有一行标签。文件里通常用这种形式。 |
| 算法标识 | DER 里的一个字段。它说明这份证书用哪种签名算法，内容是一串叫做 OID 的编号。 |
| PKCS#8 | 私钥文件的标准格式。 |
| 种子 | 32 字节的随机数。Ed25519 的私钥文件里保存的就是种子。naion448 也用 32 字节的种子派生 Ed448 的私钥。 |
| Ed448 私钥 | RFC 8032 规定的 57 字节私钥。Ed448 的 PKCS#8 文件里保存的就是它。 |
| 证书请求（CSR） | 申请者发给 CA 的一份数据。它带着申请者的名字、公钥和申请者自己的签名，用来证明申请者持有这把私钥。 |
| 令牌（JWT） | 配置下发的格式。它由三段组成：头部、载荷和签名。头部的 `x5c` 里放着证书链。 |
| 变体 | 一个算法版本。Ed25519 是一个变体，Ed448 是另一个变体。 |
| 变体表 | 一个 C++ 结构体。它集中列出与算法有关的内容：类型、长度、OID、密码学函数和名字。 |
| 核心头文件 | 与算法无关的代码。它用类模板写，两个变体共用。 |
| 接口层 | 很薄的头文件。它只包含一张变体表和一批 `using` 别名。 |
| 类模板 | 带参数的类。编译器按每个变体填一次参数，为每个变体各生成一套类。 |

## 二、事实的核实

下面的每一条都用工具核实过。标有“本机实验”的条目是在 OpenSSL 3.5.9 和本仓库的 naion448 上做的。

| 编号 | 事实 | 依据 | 对本方案的影响 |
|---|---|---|---|
| F1 | Ed448 的 OID 是 1.3.101.113，DER 字节是 `2B 65 71`。算法参数必须省略。 | RFC 8410 第 3 节 | cert448 的算法标识是 `30 05 06 03 2B 65 71`。 |
| F2 | 公钥是原始的字节串，直接放在 subjectPublicKey 这个 BIT STRING 里。Ed448 的公钥是 57 字节。 | RFC 8410 第 4 节；本机实验 | SPKI 的长度检查。 |
| F3 | 签名是 R 和 S 直接拼接，共 114 字节。它直接放在 BIT STRING 里，外面没有 ASN.1 的包装。 | RFC 8410 第 6 节；本机实验 | 签名的长度检查。 |
| F4 | 私钥是不透明的字节串。它先包进一个 OCTET STRING（`CurvePrivateKey`），再放进 PKCS#8 的 privateKey 字段。 | RFC 8410 第 7 节 | PKCS#8 的结构检查。 |
| F5 | PKCS#8 的 version 在没有 publicKey 时必须是 0，有 publicKey 时是 1。 | RFC 8410 附录 A | 本方案只接受 version 0，与现有的 Ed25519 版本相同。 |
| F6 | OpenSSL 3.5.9 给 Ed448 私钥写出的 PKCS#8 是 73 字节，形式见「六」的 6.5。OpenSSL 读回后逐字节相同。 | 本机实验 | `FromDer` 和 `Der()` 按这个形式。 |
| F7 | Ed448 证书的三处算法标识是 `30 05 06 03 2B 65 71`。签名值的 BIT STRING 是 `03 73 00` 后接 114 字节。 | 本机实验（`openssl x509 -text` 和 DER 转储） | 证书的解析规则。 |
| F8 | 同一个种子在 naion448 和 OpenSSL 里推出相同的 57 字节私钥和相同的公钥。双方对同一条消息的签名逐字节相同。 | 本机实验（附录 B） | `FromSeed` 的结果与 OpenSSL 的文件互通。测试向量可以由 OpenSSL 生成。 |
| F9 | 密钥、序列号和起止时间固定时，OpenSSL 生成的 Ed448 证书逐字节可重现。 | 本机实验（同一组参数生成两次，用 `cmp` 比较） | 向量脚本的输出是确定的。 |
| F10 | OpenSSL 能签出“签名算法是 Ed448、公钥是 Ed25519”的证书，`openssl verify` 接受它。 | 本机实验 | 这是规则 R3 的反例向量，与现有的 `kEcdsaCert` 对应。 |
| F11 | Ed25519 的根签发 Ed448 的叶子（或者反过来）组成的混合链能通过 `openssl verify`。 | 本机实验 | 混合链在标准里是合法的。本方案不支持它，见 3.2 的非目标 2。 |
| F12 | JOSE 的 `alg`：RFC 8037 用 `"EdDSA"` 同时表示 Ed25519 和 Ed448，靠密钥的 `crv` 区分。RFC 9864（2025 年 10 月）登记了 `"Ed25519"` 和 `"Ed448"` 两个明确的值，并且把 `"EdDSA"` 的状态改成“不推荐”（Deprecated）。`"EdDSA"` 仍然有效。 | RFC 8037 和 RFC 9864 的文本 | 决策 D7。 |
| F13 | Go 的标准库不支持 Ed448。`crypto/x509` 的 `PublicKeyAlgorithm` 里没有 Ed448。`CreateCertificate` 和 `MarshalPKCS8PrivateKey` 只支持 RSA、ECDSA、Ed25519、ML-DSA 和 ECDH。第三方的 CIRCL 库有 Ed448 的实现。 | pkg.go.dev 的文档 | 向量生成器不能用 Go。签发令牌的 Go 程序不能直接改用 Ed448。 |
| F14 | RFC 8032 规定 Ed448 的私钥是 57 个密码学安全的随机字节。Ed448 的安全强度大约是 224 位。 | RFC 8032 第 1 节、第 5.2.5 节和第 8.5 节 | 决策 D4。 |
| F15 | 项目按 C++11 编译（`CMAKE_CXX_STANDARD 11`）。cpl 已经使用类模板，例如 `cpl::Result<T>`。cpl 现在的代码没有使用 `std::enable_if`。 | `cpp/CMakeLists.txt` 第 8 行；grep | 共用核心用类模板实现。`std::enable_if` 是标准库的一部分，所以不增加依赖。 |
| F16 | `c/ccl.c` 已经定义了 `NAION448_IMPLEMENTATION`。 | `c/ccl.c` 第 3 行 | C++ 的测试可以直接链接 naion448 的函数。 |
| F17 | plan06 已实施（提交 `30390e3` 到 `72ef2aa`）。`naion448_sign_verify` 现在拒绝小阶公钥。 | `git log`；`c/naion/naion448.h`；`test_naion448_ed448_small_order` | 本方案没有前置依赖。 |
| F18 | `cert.hpp` 和 `config.hpp` 之外，仓库里没有代码引用 `cpl::cert` 或 `cpl::config`。 | grep 整个仓库 | 改动的范围只有 1.1 列出的三个调用方。 |

## 三、目标与非目标

### 3.1 目标

1. `cpl::cert448` 与 `cpl::cert` 的功能一一对应，行为规则相同，只有尺寸、OID 和密码学函数不同。
2. `cpl::config448::Jwt` 与 `cpl::config::Jwt` 的功能一一对应。
3. Ed448 版本的产物与 OpenSSL 互通：私钥文件、证书、证书请求和令牌的签名。
4. Ed25519 版本的对外 API、行为、错误码、错误文字和测试都不变。
5. 两个版本共用一份与算法无关的代码。
6. 新的代码有测试覆盖，测试向量来自独立的实现（OpenSSL 和 RFC 8032）。

### 3.2 非目标

1. **不替换 Ed25519 版本。** 两个版本并存。
2. **不支持混合算法的证书链。** 每个版本只接受自己那一种算法的证书。
3. **不读文件，不读时钟。** 时间由调用方传入，这与现有的设计相同。
4. **不增加读取证书字段的函数。** Issuer、Serial、Version 和 Extensions 的读取函数不在范围内。
5. **不增加私钥格式。** 本方案不支持 Ed448ph、带公钥的 PKCS#8（version 1）、SEC1、OpenSSH 和裸密钥。
6. **不改 `plugins.hpp`。** 它规定插件的包里恰好有一个 64 字节的 Ed25519 签名，改动它需要换包的版本号。
7. **不改 Ed25519 令牌的行为。** `cpl::config` 仍然只接受 `"EdDSA"`。
8. **不改 Go 和 Python 的实现。** 签发端的改造列为后续工作。
9. **不做 CSM-448 的 C++ 封装。** 证书模块用不到它。

### 3.3 设计原则

1. **与算法无关的代码只写一份（DRY）。**
2. **只做用户要求的功能（YAGNI）。** 接口层的函数与现有的函数一一对应，不多也不少。
3. **改动分成两类提交。** 第一类只移动代码，行为不变。第二类才增加功能。这样审查者容易确认 Ed25519 的行为没有变化。

## 四、功能对照表

### 4.1 证书模块

| 现有功能（`cpl::cert`） | Ed448 版本（`cpl::cert448`） | 差别 |
|---|---|---|
| `PrivateKey::Generate()` | 同名 | 一样：32 字节随机数，然后走 `FromSeed`。 |
| `PrivateKey::FromSeed(seed)` | 同名，参数是 32 字节 | 种子只用来派生，对象不保存种子。 |
| `PrivateKey::FromDer(der, size)` | 同名 | 只接受 Ed448 的 PKCS#8，私钥内容是 57 字节。 |
| `PrivateKey::FromPem(text)` | 同名 | PEM 标签仍然是 `PRIVATE KEY`。 |
| `PrivateKey::Der()`、`PrivateKey::ToPem()` | 同名 | 输出 73 字节的 PKCS#8。 |
| `PrivateKey::Seed()` | `PrivateKey::SecretKey()` | 它返回 57 字节的 Ed448 私钥。 |
| `PrivateKey::PublicKey()` | 同名 | 返回 57 字节的公钥。 |
| `PrivateKey::Sign(message)` | 同名 | 返回 114 字节的签名。 |
| 析构函数、拷贝、移动 | 同名 | 行为相同：析构时清零，移动后清零源对象。 |
| `Certificate::FromDer`、`Certificate::FromPem` | 同名 | 算法标识是 Ed448 的 OID，公钥是 57 字节，签名是 114 字节。 |
| `Certificate::Issue(template, signer)` | 同名 | 写出 Ed448 的算法标识。 |
| `Certificate::Der()`、`Certificate::ToPem()` | 同名 | 一样。 |
| `Certificate::PublicKey()`、`Subject()`、`NotBefore()`、`NotAfter()` | 同名 | 一样。 |
| `Certificate::VerifySignature(issuerPublicKey)` | 同名 | 调用 `naion448_sign_verify`。 |
| `Certificate::CheckValidity(now, grace)` | 同名 | 一样。 |
| `Certificate::Matches(privateKey)` | 同名 | 一样。 |
| `CertificateRequest::Create(subject, key, extensions)` | 同名 | 自签名是 Ed448 签名。 |
| `CertificateRequest::FromDer`、`FromPem` | 同名 | 两处算法标识都必须是 Ed448。 |
| `CertificateRequest::Der()`、`ToPem()`、`PublicKey()`、`Subject()`、`RequestedExtensions()`、`Template()`、`Verify()` | 同名 | 一样。 |
| `CertificateChain::FromDer`、`FromPem`、`FromCertificates` | 同名 | 链里的每张证书都必须是 Ed448 证书。 |
| `CertificateChain::Der()`、`ToPem()`、`Size()`、`Leaf()`、`At()` | 同名 | 一样。 |
| `CertificateChain::VerifySignatures(root)`、`CheckValidity(now, grace)` | 同名 | 一样。 |
| `CertificateTemplate` | 同名 | `publicKey` 成员是 57 字节。 |
| `Extension::BasicConstraints`、`Extension::KeyUsage`、`NameFromCommonName` | 同名 | 完全一样，因为它们与算法无关。 |
| `PublicKeyBytes`、`SignatureBytes` | 同名 | 57 和 114。 |
| `MaxChainCertificates`、`MaxExtensions`、keyUsage 的各个位 | 同名 | 值相同。 |
| 5 个错误码（`DerError` 除外） | 同名 | 值相同。 |

### 4.2 令牌外壳

| 现有功能（`cpl::config`） | Ed448 版本（`cpl::config448`） | 差别 |
|---|---|---|
| `Jwt::Load(token, rootPublicKey, options, config)` | 同名 | 根公钥是 57 字节。R1 接受 `"Ed448"` 和 `"EdDSA"`。R3 要求每张证书都是 Ed448 证书。R6 要求签名是 114 字节。 |
| `Jwt::Save(config, options, chain, signer)` | 同名 | 头部的 `alg` 写 `"Ed448"`。 |
| `IConfig`、`JsonConfig`、`VerifyOptions`、`SignOptions` | 在 `cpl::config448` 里可以直接使用 | 它们与算法无关，直接复用 `cpl::config` 的定义。 |
| `RuleViolatedBase` 加规则号 | 同名，值相同 | 错误文字的前缀是 `[X] config448: `。 |

## 五、设计决策

### D1 两个版本并存，不替换 Ed25519

- **选项。** (a) 新增 Ed448 版本，Ed25519 版本保持不变。(b) 把现有的模块改成只支持 Ed448。
- **推荐 (a)。**
- **理由。** 现有的客户端嵌入的是 Ed25519 的根公钥，现有的令牌用 `"EdDSA"`。Ed25519 现在没有已知的缺陷，而用户的目的是准备一条备用的路线。用哪一种算法是部署时的决定，所以库应该两种都能提供。

### D2 两个版本共用一份核心代码

- **问题。** 如果复制 `cert.hpp` 再修改，DER 解析、时间转换、签发编码、请求解析和规则检查就有两份。`cert.hpp` 有 1440 行，其中与算法有关的地方只有十来处。以后修一个缺陷必须改两处。
- **选项。** (a) 复制文件再修改。(b) 用宏切换，让同一个头文件被包含两次。这是 C 层 `csm_core.h` 的做法。(c) 用类模板加变体表。
- **推荐 (c)。**
- **理由。** (a) 让大约 1400 行代码变成两份。(b) 在 C++ 里会让两套同名的类依赖宏的定义顺序，调试困难。(c) 只引入一项 cpl 还没有用过的技术：`std::enable_if`，一共两处。项目已经按 C++11 编译，也已经在使用类模板。
- **机制。** 核心头文件把类写成类模板，例如 `template <class Variant> class Certificate`。类里原来写死的内容改成变体表的成员，例如 `Variant::PublicKey`、`Variant::SignatureBytes` 和 `Variant::Verify(...)`。接口层为每个变体写一张变体表，再用 `using` 恢复原来的名字。编译器为每个变体各生成一套类。
- **私钥类的一个特殊点。** Ed25519 的 `Seed()` 和 Ed448 的 `SecretKey()` 名字不同。私钥类里的这两个成员函数都带一个条件（`std::enable_if`）：变体表的 `SecretIsSeed` 是 true 时，只有 `Seed()` 存在；它是 false 时，只有 `SecretKey()` 存在。这是 cpl 第一次使用 `std::enable_if`，一共两处，各有注释。
- **代价。** 两个变体各实例化一套代码。代码体积与“复制一份”相同，没有额外的开销。

### D3 Ed25519 的接口层逐项保持原样

这是硬性约束。下面每一项在重构之后都不变：

1. 类名、函数名、参数类型和返回类型。
2. 常量和错误码的值。
3. 错误文字，包括 `[X] cert: ` 和 `[X] config: ` 这两个前缀。
4. `cpl::cert::impl::IsAtOrAfter` 保持可见。`test_cert.cpp` 使用它 7 次。
5. `test_cert.cpp`、`test_config.cpp` 和 `cert_demo.cpp` 不需要任何改动。

### D4 Ed448 的私钥对象以 57 字节私钥为准

- **背景。** Ed25519 的 PKCS#8 文件里保存的是 32 字节种子，所以现有的私钥对象保存种子，`Seed()` 返回它。Ed448 的 PKCS#8 文件里保存的是 57 字节私钥。从私钥推不出种子。
- **决定。** Ed448 的私钥对象保存 57 字节私钥和公钥。`FromSeed` 用 32 字节种子推出私钥，然后不保存种子。与 `Seed()` 对应的函数是 `SecretKey()`，它返回 57 字节的私钥。
- **`Generate()` 的做法。** 它取 32 字节的随机数，然后走 `FromSeed`。RFC 8032 要求私钥是 57 个随机字节。32 字节的随机数有 256 位的熵，这个数值高于 Ed448 的 224 位安全强度，所以安全强度不变。这样做的理由有两个：它与 Ed25519 版本的做法一致；plan05 的 32 字节身份种子可以同时用于 CSM-448 和证书密钥。OpenSSL 生成的私钥文件（57 个随机字节）照常可以导入。
- **另一个选项。** `Generate()` 可以直接生成 57 个随机字节，这是 RFC 的字面做法。两个选项的差别只在密钥的来源，导入和导出没有差别。

### D5 新增 C 接口 `naion448_sign_sk_to_keypair`

- **问题。** cert448 导入 PKCS#8 文件时，手里只有 57 字节私钥，没有种子。现有的 `naion448_sign_keypair` 只接受种子。内部的 `n448_ed448_derive_public_key` 能完成这件事，但是它是头文件里的 static 函数，外部的代码调用不到。
- **决定。** 在 `naion448.h` 增加一个公开的函数，形式见「六」的 6.7。
- **命名。** `sk` 与现有的 `naion448_sign_sk_to_x448` 一致。
- **合法性。** 任何 57 字节都是合法的 Ed448 私钥，所以这个函数只检查空指针。

### D6 解析规则与 Ed25519 版本相同，只换 OID 和长度

1. 三处算法标识必须逐字节等于 `30 05 06 03 2B 65 71`。带参数的、其他算法的标识都得到 `UnsupportedAlgorithm`。
2. 公钥的 BIT STRING 的未用位数是 0，长度是 57 字节。
3. 签名的 BIT STRING 的未用位数是 0，长度是 114 字节。
4. 检查的顺序与 Ed25519 版本相同，所以错误码的优先级也相同。
5. Ed25519 的证书、私钥和请求在 Ed448 版本里得到 `UnsupportedAlgorithm`。反过来也一样。

### D7 Ed448 令牌的 `alg`：写出 `"Ed448"`，接受 `"Ed448"` 和 `"EdDSA"`

- **选项。** (a) 写出 `"EdDSA"`，只接受 `"EdDSA"`。(b) 写出 `"Ed448"`，接受 `"Ed448"` 和 `"EdDSA"`。(c) 写出 `"Ed448"`，只接受 `"Ed448"`。
- **推荐 (b)。**
- **理由。** 写出 `"Ed448"` 遵循 RFC 9864，这个名字自己说明了算法。接受 `"EdDSA"` 能兼容 RFC 8037 的写法，因为有些签发库对两种 EdDSA 算法都写 `"EdDSA"`。接受 `"EdDSA"` 不降低安全性：验证用的根公钥是 Ed448 公钥，证书也必须是 Ed448 证书，`alg` 只是一个名字。
- **对 Ed25519 版本的影响。** 没有。`cpl::config` 仍然只接受 `"EdDSA"`。

### D8 错误码、错误文字的前缀和文件格式保持不变

1. `cpl::cert448` 的 5 个错误码与 `cpl::cert` 的值相同。`DerError` 属于 `cpl::der`，两个版本共用它。`RuleViolatedBase` 的值也相同。这与 C 层的做法一致：共用的 CSM 引擎不区分两套错误码。
2. 错误文字的前缀改成 `[X] cert448: ` 和 `[X] config448: `，这样在日志里能区分两个版本。
3. PEM 的标签不变：`CERTIFICATE`、`CERTIFICATE REQUEST` 和 `PRIVATE KEY`。这些标签与算法无关。
4. 证书链的 DER 形式不变。

### D9 测试向量由 OpenSSL 生成

- **问题。** 现有的向量由 `gen_cert_vectors.go` 生成。Go 的标准库不支持 Ed448（F13），本机也没有 Go。
- **决定。** 新增脚本 `cpp/test/gen_cert448_vectors.sh`。它用 POSIX sh 写成，调用 OpenSSL 的命令行，输出 `cpp/test/cert448_vectors.inc`。现有的 Go 生成器和 `cert_vectors.inc` 不动。
- **与现有向量的一致性。** 种子的规则相同：`seed = SHA-256("cpl-cert-vectors/ed448/" + label)`。私钥是 `SHAKE256(seed)` 的前 57 字节，这是 plan05 的 5.3 节的规则。这样得到的私钥文件能被 OpenSSL 读回，并且推出相同的公钥（F8）。证书的序列号、有效期和验证时间（`kFixedNow`）与现有的向量相同。
- **向量的清单。** 47 个名字与现有的相同。另外增加 5 个：`kValidCertPrivateKey`（73 字节的 PKCS#8）、`kValidCertSecretKey`（57 字节）、`kValidCsr`、`kEdDsaJwt`（`alg` 是 `"EdDSA"` 的有效令牌）和 `kEd25519AlgJwt`（`alg` 是 `"Ed25519"` 的令牌，违反 R1）。
- **对反例的调整。** 现有的 `kEcdsaCert` 是“签名算法是 Ed25519、公钥是 ECDSA”的证书。在 448 的向量里，它换成“签名算法是 Ed448、公钥是 Ed25519”的证书（F10）。名字不变。
- **版本要求。** 脚本要求 OpenSSL 3.x。向量文件会提交到仓库，所以只有重新生成向量时才需要 OpenSSL。

### D10 `cpl::naion448` 封装只包含证书模块需要的部分

封装的内容是：三个类型（`ESD`、`ESK`、`EPK`）、错误码、两个密钥派生函数、`Utility::Sign` 和 `Utility::Verify`。CSM-448 的 `Client` 和 `Server` 封装不在范围内。

## 六、目标架构

### 6.1 文件清单

| 文件 | 作用 | 动作 |
|---|---|---|
| `c/naion/naion448.h` | naion448 的 C 接口 | 增加 `naion448_sign_sk_to_keypair` |
| `cpp/naion/naion448.hpp` | naion448 的 C++ 封装，名字空间是 `cpl::naion448` | 新增 |
| `cpp/naion/cert_core.hpp` | 证书模块的核心，名字空间是 `cpl::certcore` | 新增，内容来自 `cert.hpp` |
| `cpp/naion/cert.hpp` | Ed25519 的接口层 | 改成接口层 |
| `cpp/naion/cert448.hpp` | Ed448 的接口层，名字空间是 `cpl::cert448` | 新增 |
| `cpp/utility/config_core.hpp` | 令牌外壳的核心，名字空间是 `cpl::configcore` | 新增，内容来自 `config.hpp` |
| `cpp/utility/config.hpp` | Ed25519 的接口层，以及与算法无关的类型 | 改成接口层 |
| `cpp/utility/config448.hpp` | Ed448 的接口层，名字空间是 `cpl::config448` | 新增 |
| `cpp/test/gen_cert448_vectors.sh` | 向量生成脚本 | 新增 |
| `cpp/test/cert448_vectors.inc` | Ed448 的测试向量 | 新增，由脚本生成 |
| `cpp/test/test_naion448.cpp`、`test_cert448.cpp`、`test_config448.cpp` | 新的测试 | 新增 |
| `cpp/test/cert_test_util.hpp` | 两个证书测试共用的辅助函数 | 新增 |
| `cpp/CMakeLists.txt` | 构建配置 | `CPL_TEST_SOURCES` 增加 3 个测试文件 |
| `cpp/demo/cert_demo.cpp` | 演示程序 | 增加 Ed448 的流程 |
| `c/test/test_naion448.c` | C 层的测试 | 增加新接口的用例 |
| 文档 | 见「十」的第 8 步 | 新增 3 份，更新 3 份 |

新的头文件沿用现有的写法：文件头的注释、随机的 include guard、ASCII 字符、英文注释。

### 6.2 证书模块的变体表

每个接口层在自己的名字空间里定义一个 `Variant` 结构体。核心的类模板通过它取得与算法有关的内容。

| 成员 | 含义 | Ed25519 | Ed448 |
|---|---|---|---|
| `Seed` | 种子的类型 | `naion::ESD`（32 字节） | `naion448::ESD`（32 字节） |
| `Secret` | PKCS#8 文件里保存的私钥内容的类型 | `naion::ESD`（32 字节种子） | `naion448::ESK`（57 字节私钥） |
| `SigningKey` | `Sign()` 使用的密钥材料的类型 | `naion::ESK`（64 字节） | `naion448_keypair` |
| `PublicKey` | 公钥的类型 | `naion::EPK`（32 字节） | `naion448::EPK`（57 字节） |
| `SecretBytes` | PKCS#8 私钥内容的字节数 | 32 | 57 |
| `PublicKeyBytes` | 公钥的字节数 | 32 | 57 |
| `SignatureBytes` | 签名的字节数 | 64 | 114 |
| `SecretIsSeed` | PKCS#8 的私钥内容是不是种子 | true | false |
| `Name()` | 错误文字前缀里的名字 | `"cert"` | `"cert448"` |
| `IsAlgorithm(element)` | 算法标识是不是本算法（无参数） | `30 05 06 03 2B 65 70` | `30 05 06 03 2B 65 71` |
| `AlgorithmId()` | 签发时写出的算法标识 | 同上 | 同上 |
| `DeriveFromSeed(seed, key, publicKey)` | 由种子推出密钥 | `naion_sign_ed25519_seed_keypair` | `naion448_sign_keypair` |
| `DeriveFromSecret(secret, key, publicKey)` | 由 PKCS#8 的私钥内容推出密钥 | 与上一行相同 | `naion448_sign_sk_to_keypair` |
| `Sign(signature, message, size, key)` | 签名 | `naion_sign_ed25519_detached` | `naion448_sign` |
| `Verify(signature, message, size, publicKey)` | 验签 | `naion_sign_ed25519_verify_detached` | `naion448_sign_verify` |

Ed448 的变体表的形式如下（示意）：

```cpp
// The variant table of cert448 (sketch).
struct Variant final {
    using Seed       = naion448::ESD;     // 32 bytes
    using Secret     = naion448::ESK;     // 57 bytes: what PKCS#8 stores
    using SigningKey = naion448_keypair;  // public key + secret key
    using PublicKey  = naion448::EPK;     // 57 bytes

    enum : size_t { SecretBytes = 57, PublicKeyBytes = 57, SignatureBytes = 114 };
    enum : bool { SecretIsSeed = false };

    static const char *Name();  // "cert448", the prefix of the reason text
    static bool IsAlgorithm(const der::Element &element);
    static Stream AlgorithmId();
    static bool DeriveFromSeed(const Seed &seed, SigningKey &key, PublicKey &publicKey);
    static bool DeriveFromSecret(const Secret &secret, SigningKey &key, PublicKey &publicKey);
    static bool Sign(uint8_t *signature, const uint8_t *message, size_t size,
                     const SigningKey &key);
    static bool Verify(const uint8_t *signature, const uint8_t *message, size_t size,
                       const PublicKey &publicKey);
};
```

### 6.3 令牌外壳的变体表

| 成员 | 含义 | Ed25519 | Ed448 |
|---|---|---|---|
| `PublicKey` | 根公钥的类型 | `naion::EPK` | `naion448::EPK` |
| `Certificate`、`CertificateChain`、`PrivateKey` | 证书模块里的三个类 | `cpl::cert` 的 | `cpl::cert448` 的 |
| `SignatureBytes` | 令牌签名的字节数 | 64 | 114 |
| `MaxChainCertificates` | `x5c` 里证书数目的上限 | 16 | 16 |
| `UnsupportedAlgorithm`、`KeyMismatch` | 用到的两个错误码 | `cpl::cert` 的 | `cpl::cert448` 的（值相同） |
| `Verify(signature, message, size, publicKey)` | 验签 | `naion_sign_ed25519_verify_detached` | `naion448_sign_verify` |
| `AcceptsAlg(alg)` | `Load` 接受的 `alg` | 只有 `"EdDSA"` | `"Ed448"` 或 `"EdDSA"` |
| `WrittenAlg()` | `Save` 写出的 `alg` | `"EdDSA"` | `"Ed448"` |
| `Name()` | 错误文字前缀里的名字 | `"config"` | `"config448"` |

`IConfig`、`JsonConfig`、`VerifyOptions`、`SignOptions` 和 `RuleViolatedBase` 与算法无关。它们的名字空间仍然是 `cpl::config`，只是定义移到了 `config_core.hpp`（附录 A.2）。`cpl::config448` 用 `using` 把它们引出来。

### 6.4 接口层的形式

接口层只有变体表和别名。`cert448.hpp` 的主体如下（示意）：

```cpp
namespace cpl {
    namespace cert448 {
        struct Variant final { /* the table of 6.2 */ };

        enum : int64_t {
            UnsupportedAlgorithm = certcore::UnsupportedAlgorithm,
            BadSignature         = certcore::BadSignature,
            NotYetValid          = certcore::NotYetValid,
            Expired              = certcore::Expired,
            KeyMismatch          = certcore::KeyMismatch,
        };

        using Extension          = certcore::Extension;
        using CertificateTemplate = certcore::CertificateTemplate<Variant>;
        using PrivateKey         = certcore::PrivateKey<Variant>;
        using Certificate        = certcore::Certificate<Variant>;
        using CertificateRequest = certcore::CertificateRequest<Variant>;
        using CertificateChain   = certcore::CertificateChain<Variant>;
        using certcore::NameFromCommonName;
    }
}
```

`cert.hpp` 的形式与此相同，只是变体表换成 Ed25519 的内容。`cert.hpp` 还必须让 `cpl::cert::impl::IsAtOrAfter` 保持可见（D3）。

调用方看到的差别只有名字和类型（示意）：

```cpp
// Ed25519: unchanged.
cpl::config::Jwt::Load(token, rootKey, options, config);          // rootKey: cpl::naion::EPK

// Ed448: the namespace carries 448, the key type comes from cpl::naion448.
cpl::config448::Jwt::Load(token, rootKey448, options, config);     // rootKey448: cpl::naion448::EPK
```

### 6.5 DER 的形式

```
PKCS#8 private key of Ed448: 73 octets. OpenSSL writes exactly this form.
30 47                    SEQUENCE
   02 01 00                INTEGER 0                 version
   30 05                   SEQUENCE                  algorithm
      06 03 2B 65 71         OID 1.3.101.113           Ed448
   04 3B                   OCTET STRING              privateKey
      04 39                  OCTET STRING            secret key (57 octets)

SubjectPublicKeyInfo of Ed448: 69 octets (67 octets of content).
30 43                    SEQUENCE
   30 05                   SEQUENCE                  algorithm
      06 03 2B 65 71         OID 1.3.101.113           Ed448
   03 3A 00                BIT STRING, 0 unused bits public key (57 octets)

signatureValue of a certificate or of a request: 117 octets.
03 73 00                  BIT STRING, 0 unused bits R (57) || S (57)
```

对应的 Ed25519 形式是 48 字节、44 字节和 67 字节。差别只在长度字段和 OID 的最后一个字节。

### 6.6 令牌的差别

令牌的结构不变：三段式，头部带着 `x5c`。只有三处不同：

1. 头部的 `alg` 是 `"Ed448"`（D7）。
2. 签名段是 114 字节的签名，base64url 之后是 152 个字符。Ed25519 是 86 个字符。
3. `x5c` 里的每张证书大约多 100 个字符，因为公钥多 25 字节，签名多 50 字节。

### 6.7 C 接口和 C++ 封装

C 接口加在 `naion448.h` 里：

```c
/* RFC 8032 secret key (the 57 octets that a PKCS#8 file stores) -> Ed448 key
 * pair.  Every sequence of 57 octets is a valid secret key. */
int32_t naion448_sign_sk_to_keypair(naion448_keypair *kp,
                                    const uint8_t secret_key[naion448_sign_SECRETKEYBYTES]);
```

返回值是 `NAION448_OK`。`kp` 或者 `secret_key` 是空指针时，返回值是 `NAION448_ERR_INVALID_ARGUMENT`。

C++ 封装 `cpp/naion/naion448.hpp` 的主体如下（示意）：

```cpp
namespace cpl {
    namespace naion448 {
        using ESD = std::array<uint8_t, naion448_SEEDBYTES>;               // 32
        using ESK = std::array<uint8_t, naion448_sign_SECRETKEYBYTES>;     // 57
        using EPK = std::array<uint8_t, naion448_sign_PUBLICKEYBYTES>;     // 57

        class Errors final {
        public:
            static constexpr int64_t base = static_cast<int64_t>(5) << 32;
            static constexpr cpl::Error::CodeDef Sign                 = {base | 1};
            static constexpr cpl::Error::CodeDef Verify               = {base | 2};
            static constexpr cpl::Error::CodeDef KeypairFromSeed      = {base | 3};
            static constexpr cpl::Error::CodeDef KeypairFromSecretKey = {base | 4};
        };

        Result<naion448_keypair> KeypairFromSeed(const ESD &seed);
        Result<naion448_keypair> KeypairFromSecretKey(const ESK &secretKey);

        class Utility final {
        public:
            static Result<Stream> Sign(const Stream &buffer, const ESK &secretKey);
            static Result<bool> Verify(const Stream &signature, const Stream &buffer,
                                       const EPK &publicKey);
        };
    }
}
```

说明：

1. `Errors` 的写法与 `cpl::naion::Errors` 相同。基值是 `5 << 32`。现有的占用是 crypto 的 `2 << 32` 和 naion 的 `4 << 32`。实施者要用 grep 再确认一次。
2. `Utility::Sign` 只接收 57 字节的私钥。它在函数内部推出公钥，然后签名。这样调用方不需要自己保管密钥对。需要反复签名的调用方可以用 `KeypairFromSecretKey` 保存密钥对，然后直接调用 `naion448_sign`。
3. `Utility::Verify` 的签名与 Ed25519 的版本相同：签名长度不对时返回 `InvalidArgument`，否则返回验签的结果。

### 6.8 演示程序

`cert_demo.cpp` 现在把 Ed25519 的流程跑一遍。本方案把这个流程改写成一个函数模板，然后让它跑两遍：一遍是 Ed25519，输出文件的名字不变；另一遍是 Ed448，输出文件的名字加上 `448` 后缀，例如 `root448.crt` 和 `config448.jwt`。这样演示程序本身也能说明两个版本共用一份代码。

## 七、兼容性约束

1. **`cpl::cert` 和 `cpl::config` 的对外 API 不变。** D3 列出了具体的项目。
2. **C++11。** 核心头文件只能使用 C++11 的语法。新增的标准库头文件只有 `<type_traits>`。
3. **头文件库。** 新的代码仍然全部在头文件里，没有新的库文件，也没有新的平台接口。
4. **纯函数。** 新的代码不读文件，不读时钟。`Generate()` 需要随机数，它调用 `cpl::naion::RandomBytesBuf`，这个函数与算法无关。
5. **C 的 ABI 只增加一个函数。** 现有的 C 接口都不变。
6. **两个版本可以同时编进一个程序。** 它们的名字空间不同，没有全局的宏，也没有全局的状态。
7. **源码只用 ASCII 字符，注释只用英文。**
8. **零警告。** 新的代码必须在 x86-64 的 MinGW gcc（`-Wall -Wextra`）、MSVC v141_xp 和 musl（`-Werror`）下编译而没有警告。环境清单与 plan06 的 9.6 节相同。

## 八、性能与尺寸的估计

### 8.1 签名和验签的耗时

下面的数字是 plan06 附录 B.4 的实测值，单位是微秒。本方案没有改变 C 层的签名和验签，所以这些数字直接适用。

| 操作 | Ed25519（plan06 之后） | Ed448 |
|---|---|---|
| 签名，x86-64 MinGW `-O2` | 83.6 | 234.0 |
| 验签，x86-64 MinGW `-O2` | 304.2 | 792.8 |
| 签名，Linux musl 静态链接 | 87.1 | 213.1 |
| 验签，Linux musl 静态链接 | 335.6 | 743.8 |
| 签名，Windows XP SP3 | 118.6 | 299.0 |
| 验签，Windows XP SP3 | 407.6 | 1073.5 |

两点说明：

1. x86-64 上的 Ed448 数字是在虚拟机有负载的时候测量的。安静时的基线是签名 127.8 和验签 453.0（plan06 的「一」）。
2. Windows XP 上的 Ed448 数字取自 plan06 的基线。那时 `naion448_sign_verify` 还没有加上小阶公钥的检查，所以现在的验签会稍微慢一点。

### 8.2 令牌验证的耗时（估算）

`Jwt::Load` 验证的签名个数比 `x5c` 里的证书个数多一个：证书链的每个环节一个，令牌本身一个。`x5c` 里有一张证书时，它验证两个签名。

| 环境 | Ed25519 | Ed448 |
|---|---|---|
| Linux musl，x86-64 | 约 0.7 ms | 约 1.5 ms |
| Windows XP SP3 | 约 0.8 ms | 约 2.1 ms |

这些数字是用 8.1 的实测值推算的，没有单独测量。本方案不设性能的验收门槛。

### 8.3 尺寸

| 对象 | Ed25519 | Ed448 |
|---|---|---|
| PKCS#8 私钥（DER） | 48 字节 | 73 字节 |
| 自签的根证书（DER，带 SKID、AKID 和 Basic Constraints） | 295 字节 | 372 字节 |
| CA 签发的叶子证书（DER） | 277 字节 | 354 字节 |
| 令牌的签名段（base64url） | 86 个字符 | 152 个字符 |
| `x5c` 里的每张证书（base64url） | — | 多约 100 个字符（DER 多 77 字节） |
| `kValidJwt`（`x5c` 里有一张证书） | 1034 个字符 | 约 1200 个字符（估算） |

## 九、测试计划

### 9.1 C 层（`c/test/test_naion448.c`）

新增一个用例，检查 `naion448_sign_sk_to_keypair`：

1. 输入是 RFC 8032 的测试向量 1 的私钥时，输出的公钥等于 RFC 的公钥。用它签出的签名等于 RFC 的签名。这些十六进制的值已经在 `test_naion448.c` 里。
2. 输入是附录 B 的 OpenSSL 私钥时，输出的公钥等于附录 B 的公钥。签名的结果与附录 B 的签名逐字节相同。
3. 对 1000 组随机的种子：先用 `naion448_sign_keypair` 得到密钥对，再用它的私钥调用新函数，两次得到的公钥相同。
4. 空指针得到 `NAION448_ERR_INVALID_ARGUMENT`。

### 9.2 C++ 封装（`cpp/test/test_naion448.cpp`）

1. `KeypairFromSeed` 和 `KeypairFromSecretKey` 的结果相互一致。
2. `Utility::Sign` 和 `Utility::Verify` 能往返。载荷被改动后，`Verify` 返回 false。
3. 签名的长度不是 114 字节时，`Verify` 返回 `InvalidArgument`。
4. C 函数返回错误码时，封装返回 `cpl::naion448::Errors` 里对应的错误码。

### 9.3 Ed25519 的回归（硬性门槛）

`test_cert.cpp`（29 个用例，149 个断言）和 `test_config.cpp`（14 个用例）不改一行。重构前后，`cpl_test` 报告的用例数和断言数相同。

### 9.4 Ed448 的证书模块（`cpp/test/test_cert448.cpp`）

这个文件按 `test_cert.cpp` 的用例逐个改写。DER 拼装和合成证书的辅助函数放进 `cert_test_util.hpp`，公钥的长度作为参数。与 Ed25519 不同的用例如下：

1. `FromDer` 拒绝 Ed25519 的证书、Ed25519 的私钥文件和 Ed25519 的证书请求，错误码是 `UnsupportedAlgorithm`。
2. `PrivateKey::Der()` 的输出是 73 字节，并且与 `kValidCertPrivateKey` 逐字节相同。
3. `SecretKey()` 的输出与 `kValidCertSecretKey` 相同。
4. `FromSeed` 推出的公钥与 OpenSSL 的证书里的公钥相同（附录 B）。
5. `Issue` 的输出与 OpenSSL 生成的证书逐字节相同。SKID 和 AKID 用裸的 `Extension` 复刻。OpenSSL 的 SKID 是公钥这 57 字节的 SHA-1，这一点已经核实。
6. 一个带小阶公钥的证书请求，`Verify()` 返回失败。这样的私钥不存在，所以测试用 DER 拼装的方式构造这个请求。
7. 签名被改动一个字节后，`VerifySignature` 返回 `BadSignature`。

### 9.5 Ed448 的令牌外壳（`cpp/test/test_config448.cpp`）

这个文件按 `test_config.cpp` 的 14 个用例逐个改写。与 Ed25519 不同的用例如下：

1. `alg` 是 `"Ed448"` 的令牌通过（`kValidJwt`）。`alg` 是 `"EdDSA"` 的令牌也通过（`kEdDsaJwt`）。
2. `alg` 是 `"Ed25519"` 的令牌违反 R1（`kEd25519AlgJwt`）。`alg` 是 `"HS256"` 的令牌违反 R1。
3. 签名的长度不是 114 字节时违反 R6。
4. Ed25519 的证书放在 `x5c` 里时违反 R3。

### 9.6 与 OpenSSL 的互通

在实施时手工执行下面的检查，并且把结果记到附录 C：

```
# certificates that the C++ code issued
openssl verify -attime 1800000000 -CAfile root448.crt -untrusted intermediate448.crt device448.crt
openssl req -verify -in device448.csr
openssl x509 -in device448.crt -noout -text          # ED448 three times, 114 byte signature
openssl pkey -in root448.key -noout -text            # ED448 Private-Key

# a token that the C++ code signed: header.payload in signing_input.txt
openssl pkeyutl -verify -pubin -inkey intermediate448.pub -rawin \
    -in signing_input.txt -sigfile token.sig
```

### 9.7 向量脚本的检查

1. **自检。** 脚本在输出向量之前，用 OpenSSL 检查自己的产物：证书链用 `openssl verify`，证书请求用 `openssl req -verify`，令牌的签名用 `openssl pkeyutl -verify`。有一项不通过，脚本就以状态 1 退出，并且不输出任何向量。
2. **确定性。** 脚本连续运行两次，输出逐字节相同。
3. **在 Git Bash 上运行。** Git Bash 会把 `-subj "/CN=..."` 里的路径改写成 Windows 的路径。脚本必须设置 `MSYS_NO_PATHCONV=1` 和 `MSYS2_ARG_CONV_EXCL='*'`。设置了第二个变量之后，OpenSSL 打不开 `/z/...` 这种形式的路径，所以脚本必须只用相对路径访问文件。
4. **keyUsage 的写法。** OpenSSL 要求 `cRLSign` 这样的大小写。写成 `crlSign` 时，`-addext` 报错。

本方案核实 F10 的时候，在第 3 条和第 4 条上各失败过一次。

### 9.8 工具链和目标机器

与 plan06 的 9.6 节相同的四套环境：x86-64 的 MinGW gcc、MSVC v141 x86、MSVC v141_xp 加 Windows XP 实机、musl 的 Alpine 容器。每一套环境都运行 `cpl_test` 和 `cert_demo`。

## 十、实施步骤和完成标准

每一步单独成一个提交，便于审查和回退。第 3 步和第 4 步只移动代码，第 5 步之后才增加功能。

| 步骤 | 内容 | 完成标准 |
|---|---|---|
| 1. C 接口 | 按 D5 在 `naion448.h` 增加 `naion448_sign_sk_to_keypair`；在 `test_naion448.c` 增加 9.1 的用例 | `naion_test` 全部通过 |
| 2. C++ 封装 | 新增 `cpp/naion/naion448.hpp` 和 `test_naion448.cpp`；`CPL_TEST_SOURCES` 增加这个测试 | 9.2 的用例通过 |
| 3. 证书模块的重构 | 把 `cert.hpp` 的实现移到 `cert_core.hpp`（类模板加变体表）；`cert.hpp` 变成 Ed25519 的接口层；只支持 Ed25519 | `test_cert.cpp`、`test_config.cpp` 和 `cert_demo.cpp` 的 diff 为空；9.3 的用例数和断言数不变；9.8 的四套环境都能编译，没有新警告 |
| 4. 令牌外壳的重构 | 把 `config.hpp` 的 `Jwt` 移到 `config_core.hpp`；`config.hpp` 变成接口层；只支持 Ed25519 | 完成标准与第 3 步相同 |
| 5. 向量 | 新增 `gen_cert448_vectors.sh`；运行它，得到 `cert448_vectors.inc` | 9.7 的自检和确定性都通过 |
| 6. Ed448 的证书模块 | 新增 `cert448.hpp`、`cert_test_util.hpp` 和 `test_cert448.cpp` | 9.4 的用例通过；`Issue` 的输出与 OpenSSL 的证书逐字节相同 |
| 7. Ed448 的令牌外壳 | 新增 `config448.hpp` 和 `test_config448.cpp` | 9.5 的用例通过 |
| 8. 收尾 | 按 6.8 修改演示程序；新增 `cert448.hpp.md`、`config448.hpp.md` 和 `naion448.hpp.md`；更新 `cert.hpp.md`、`config.hpp.md` 和 `DESIGN_cert_config.md`；在四套环境里运行；执行 9.6；填写附录 C | `cert_demo` 的两个流程都返回 0；四套环境的 `cpl_test` 全部通过；9.6 的命令全部通过；仓库里没有残留的临时文件 |

**第 3 步和第 4 步的停止条件。** 如果任何现有的测试或者演示程序需要改动才能通过，实施者必须停下来找出原因。行为不变优先于进度。

**文档要点。** `DESIGN_cert_config.md` 的非目标里有一条“算法：不做 Ed25519 以外的算法”。实施者要把它改成“不做 Ed25519 和 Ed448 以外的算法；两个版本不混用”，并且在实施记录里补上本方案的条目。

## 十一、风险和对策

| 风险 | 影响 | 对策 |
|---|---|---|
| 重构的时候无意改变了 Ed25519 的行为 | 现有的客户端受影响 | 重构单独成步（第 3 步和第 4 步）。两个测试文件和一个演示程序不改一行。对照重构前后的测试输出。 |
| 模板代码在旧的编译器上编译失败或者出现警告 | 无法在 XP 和 musl 上交付 | 只使用类模板和 `std::enable_if`。第 3 步就在四套环境里编译。 |
| 向量脚本依赖 OpenSSL 的版本和命令行的行为 | 换一台机器后生成不出相同的向量 | 向量文件提交到仓库。脚本在开头检查 OpenSSL 的版本。只有重新生成向量时才需要 OpenSSL 3.x。 |
| 脚本在 Git Bash 上因为路径改写而失败 | 无法在 Windows 上生成向量 | 9.7 的第 3 条。 |
| Go 的签发程序不能签发 Ed448 的令牌 | 令牌不能切换到 Ed448 | 本方案只做验证这一端。签发端的改造列为后续工作（「十三」）。 |
| 错误码的基值冲突 | 调试的时候分不清错误的来源 | `cpl::naion448::Errors` 用 `5 << 32`。实施时用 grep 确认。 |
| 小阶公钥的证书请求通过验证 | CA 给一把人人都能“持有”的密钥签发证书 | plan06 已经让 `naion448_sign_verify` 拒绝小阶公钥。9.4 的第 6 条覆盖这个场景。 |

## 十二、需要用户确认的事项

| 事项 | 推荐 | 说明 |
|---|---|---|
| D1：两个版本并存，不替换 Ed25519 | 同意 | 现有的客户端和令牌不受影响 |
| D2：两个版本共用一份核心代码，用类模板实现 | 同意 | 避免两份与算法无关的代码。Ed25519 的接口不变 |
| D4：Ed448 的私钥对象保存 57 字节私钥；`Generate()` 用 32 字节的随机种子 | 同意 | 256 位的熵高于 224 位的安全强度。与 Ed25519 版本的做法一致 |
| D7：Ed448 的令牌写出 `"Ed448"`，接受 `"Ed448"` 和 `"EdDSA"` | 同意 | 遵循 RFC 9864，并且兼容 RFC 8037 |
| 命名：`cpl::cert448`、`cpl::config448`、`cpl::naion448` | 同意 | 与 C 层的 `naion448_` 前缀对应。把名字空间换成带 448 的名字就是 Ed448 版本 |
| D9：向量由 OpenSSL 和 shell 脚本生成，现有的 Go 生成器不动 | 同意 | Go 的标准库不支持 Ed448 |
| 范围：不改 `plugins.hpp`，不改 Ed25519 令牌的行为，不支持混合算法的链 | 同意 | 这三项都会改变现有的行为或者协议，所以应该单独规划 |

## 十三、后续工作（不在本次范围内）

1. **Go 的签发端支持 Ed448。** 标准库不支持 Ed448，所以 `configpublish` 要改用 CIRCL 的 `sign/ed448`，并且把 `alg` 写成 `"Ed448"`。CIRCL 的 `NewKeyFromSeed` 接收 57 字节的私钥，与 PKCS#8 文件的内容相同。
2. **`plugins.hpp` 的包签名支持 Ed448。** 这需要新的包版本号。
3. **`cpl::config`（Ed25519）接受 `"Ed25519"`。** RFC 9864 登记了这个名字。现在改它会改变现有的行为，所以需要单独决定。
4. **CSM-448 的 C++ 封装。** 有调用方需求的时候再做。
5. **混合算法的证书链。** 标准允许一条链里的证书使用不同的算法。支持它需要同时嵌入两种根公钥，并且要修改规则 R3。

## 十四、参考

- [RFC 8410](https://www.rfc-editor.org/info/rfc8410)：Ed25519 和 Ed448 的算法标识、公钥、签名和私钥的 ASN.1 形式。
- [RFC 8032](https://www.rfc-editor.org/info/rfc8032)：Ed25519 和 Ed448。第 5.2.5 节是 Ed448 的密钥生成，第 7.4 节是 Ed448 的测试向量。
- [RFC 8037](https://www.rfc-editor.org/info/rfc8037)：JOSE 里的 CFRG 曲线。`alg` 用 `"EdDSA"`。
- [RFC 9864](https://www.rfc-editor.org/info/rfc9864)：JOSE 和 COSE 的完全指定的算法。它登记了 `"Ed25519"` 和 `"Ed448"`。
- [RFC 5280](https://www.rfc-editor.org/info/rfc5280)：X.509 证书和证书链。
- [RFC 2986](https://www.rfc-editor.org/info/rfc2986)：PKCS#10 的证书请求。
- [CIRCL](https://github.com/cloudflare/circl)：Go 的密码学库，包含 Ed448。
- 本仓库：`cpp/DESIGN_cert_config.md`、`cpp/naion/cert.hpp.md`、`cpp/utility/config.hpp.md`、`cpp/test/gen_cert_vectors.go`。
- 本仓库：`c/naion/plan05.md`（5.3 节的密钥派生，13 节的后续工作）、`c/naion/plan06.md`（附录 B.4 的实测值）。
- OpenSSL 3.5.9 的命令行（本机实验用的工具）。

## 附录 A：改动点清单

### A.1 `cert.hpp` 里与算法有关的位置

行号对应提交 `72ef2aa` 时的文件。这些位置是重构时要改成变体表成员的地方。

| 行号 | 内容 | 改成 |
|---|---|---|
| 59–85 | 5 个错误码（59–65）、4 个尺寸常量（67–72）、keyUsage 的 9 个位（75–85） | 错误码、上限和 keyUsage 的位移到核心；公钥和签名的长度取变体表的值 |
| 102–110 | `IsEd25519Algorithm`、`Ed25519AlgorithmId` | `Variant::IsAlgorithm`、`Variant::AlgorithmId` |
| 163、934–951 | `VerifySignatureOf`，它调用 `naion_sign_ed25519_verify_detached` | `Variant::Verify` |
| 267–276 | `CertificateTemplate`，它的 `publicKey` 是 `naion::EPK` | 类模板，成员的类型是 `Variant::PublicKey` |
| 292–460 | `PrivateKey`：`FromSeed` 调用 `naion_sign_ed25519_seed_keypair`；`FromDer` 在 350–362 行检查算法标识和 32 字节；`Der()` 在 382 行写出算法标识；`Seed()` 和 `Sign()` | 类模板；`Seed()` 加上条件（D2） |
| 470–626 | `CertificateRequest`：`Create` 在 512 行和 521 行写出算法标识；`Verify` 在 593–598 行调用 Ed25519 的验签；`FromDer` 在 1416–1425 行检查算法标识和长度 | 类模板 |
| 628–806 | `Certificate`：`Issue` 在 696、701 和 716 行写出算法标识，`FromDer` 在 1172–1186 行检查算法标识和长度 | 类模板 |
| 808–930 | `CertificateChain`：`VerifySignatures` 的参数是 `naion::EPK` | 类模板 |

`Extension`、`NameFromCommonName` 和 `impl` 里的 Name 检查、时间转换、DER 编码与算法无关。它们移到核心头文件的时候不改内容。

### A.2 `config.hpp` 里与算法有关的位置

| 行号 | 内容 | 改成 |
|---|---|---|
| 123–128 | `Jwt` 的声明：参数里有 `naion::EPK`、`cert::CertificateChain` 和 `cert::PrivateKey` | 类模板，参数的类型取变体表的值 |
| 198–328 | `impl::LoadRules`：232 行检查 `alg`，266–285 行使用 `cert::Certificate`，304–308 行检查签名的长度并调用 `naion_sign_ed25519_verify_detached` | 类模板的私有成员 |
| 335–347 | `Jwt::Load` 的定义 | 类模板的成员函数 |
| 354–414 | `Jwt::Save` 的定义：382 行写出 `"EdDSA"`，403 行调用 `signer.Sign` | 类模板的成员函数 |

`IConfig`、`JsonConfig`、`VerifyOptions`、`SignOptions`、`RuleViolatedBase` 和 `impl` 里与证书无关的辅助函数都与算法无关，内容不变。`config_core.hpp` 要使用它们，所以它们的定义从 `config.hpp` 移到 `config_core.hpp`，名字空间仍然是 `cpl::config`。

### A.3 新增的文件

| 文件 | 行数（估计） |
|---|---|
| `cpp/naion/naion448.hpp` | 约 120 |
| `cpp/naion/cert448.hpp` | 约 90 |
| `cpp/utility/config448.hpp` | 约 60 |
| `cpp/test/gen_cert448_vectors.sh` | 约 400 |
| `cpp/test/cert448_vectors.inc` | 约 1100（由脚本生成） |
| `cpp/test/test_naion448.cpp` | 约 150 |
| `cpp/test/test_cert448.cpp` | 约 1400 |
| `cpp/test/test_config448.cpp` | 约 750 |
| `cpp/test/cert_test_util.hpp` | 约 200 |

## 附录 B：互通实验的记录

日期是 2026-12-07。工具是本机的 OpenSSL 3.5.9 和仓库里的 naion448（提交 `72ef2aa`）。实验用的临时程序和临时文件在 `.tmp-cert/` 里，写完本方案之后已经删除。C 层的测试会使用下面的值（9.1），所以这些值不需要另外保存。

### B.1 步骤

```
# 1. seed = SHA-256("cpl-cert-vectors/ed448/root"), 32 octets
# 2. secret key = first 57 octets of SHAKE256(seed)
openssl dgst -shake256 -xoflen 57 -binary -out sk.bin seed.bin
# 3. PKCS#8 DER = 30 47 02 01 00 30 05 06 03 2B 65 71 04 3B 04 39 || secret key
openssl pkey -inform DER -in fixed448.der -out fixed448.pem
# 4. OpenSSL signs the message "header_b64.payload_b64" (22 octets)
openssl pkeyutl -sign -inkey fixed448.pem -rawin -in msg.txt -out sig.bin
# 5. naion448: naion448_sign_keypair(seed) and naion448_sign(kp, message)
# 6. compare, then verify each signature with the other side
```

### B.2 结果

```
seed (32):
eec065c69c67aa88eee4a5ae506104af3f4996d1dcbf397fb79a23c382da845f

secret key (57), the same on both sides:
ea9e1d2b3a089a025270442cf3a774e74de8dde4a36ef0ec4e3f8c8b0ae84b
0d4e2979e95d7a51ee5ac800d515c53f7a691c2ab1babff6cfb7

public key (57), the same on both sides:
054df38d34042e0356e3da886949f354b9a0d684d4028908d652480bdbeeeab
76f88eb0cb3a6d83f11b6ad2b5d8104ac9157199a6567538e80

signature (114), byte for byte the same on both sides:
49c932ea644274e691aaebe689fdd87fdd657f8110e8c8dca49761603ac3d3a0
936833aca61a3ce829d51e157e0952eca8ec41387666ac4c80
e086ed88dd2603da7eeb963d141c9d89143ea0c8367b8784f8cfdf4bf62ddc88
c144bee91cea30b172bb7fe855a07e99f089017abce9c53700
```

| 检查 | 结果 |
|---|---|
| naion448 的私钥与 OpenSSL 的私钥 | 相同 |
| naion448 的公钥与 OpenSSL 的公钥 | 相同 |
| 两边的签名（`cmp sig.bin sig_naion.bin`） | 相同，114 字节 |
| naion448 验证 OpenSSL 的签名 | 返回 0（`NAION448_OK`） |
| OpenSSL 验证 naion448 的签名 | `Signature Verified Successfully` |
| OpenSSL 能读回 naion448 约定的私钥文件（73 字节） | 能读回，输出逐字节相同 |
| SKID 的规则 | OpenSSL 的 SKID 是公钥这 57 字节的 SHA-1（`7b40581c…7f5b9f42`，两边相同） |

### B.3 其他的实验

| 实验 | 结果 |
|---|---|
| 同一组参数生成两次 Ed448 的根证书和叶子证书 | 逐字节相同 |
| Ed25519 的证书请求交给 Ed448 的 CA 签发 | 得到的证书的签名算法是 ED448，公钥算法是 ED25519。`openssl verify` 通过 |
| 三层的 Ed448 证书链（根、中间 CA、叶子） | 通过 `openssl verify`。中间 CA 的 `CA:TRUE` 要用 `-extfile` 给出 |
| 叶子的证书请求（`openssl req -verify`） | 通过 |
| Ed25519 的根签发 Ed448 的叶子，以及反过来 | 两种混合链都通过 `openssl verify` |
| 令牌的长度（`test_config.cpp` 的向量） | `kValidJwt` 是 1034 个字符，`kTwoCertsJwt` 是 1654 个字符 |

## 附录 C：实施记录

实施者在完成每一步之后填写。实施日期：2026-12-07。

### C.1 各步的结果

每步一个提交，全部完成：

| 步骤 | 提交 | 结果 |
|---|---|---|
| 1. C 接口 | `b3bf568` | `ccl_test` 全过（CuTest `OK (33 tests)`，9.1 的用例在 `test_naion448.c`），`naion_test` 144/144 |
| 2. C++ 封装 | `f0f1c1d` | 9.2 的 4 个用例通过 |
| 3. 证书模块的重构 | `5063e4c` | `test_cert.cpp`/`test_config.cpp`/`cert_demo.cpp` diff 为空；240 用例/26093 断言不变 |
| 4. 令牌外壳的重构 | `2a83ed6` | 同上（停止条件触发过一次：错误文字里的文件名，用 `CPL_CONFIG_ORIGIN` 解决，后又在第 8 步改为变体表的 `Origin()`，见偏离第 7 条） |
| 5. 向量 | `796face` | 9.7 的自检与两遍 `cmp` 确定性通过（第 7 步修完脚本后为 683 行） |
| 6. Ed448 的证书模块 | `3711bc9` | 9.4 的用例通过；`Issue` 与 OpenSSL 的证书逐字节相同 |
| 7. Ed448 的令牌外壳 | `2d1f898` | 9.5 的用例通过 |
| 8. 收尾 | 本次提交 | 演示程序两条流程返回 0；四套环境全过；9.6 全过（C.2/C.3） |

与设计的偏离（均已写入对应提交的说明）：

1. **错误码基值**：`cpl::naion448::Errors` 用 `7 << 32`，不是建议的 `5 << 32`——grep 确认 5 已被 `identity.hpp` 占用（1/2/4/5/6 都有人）。
2. **变体表新增成员**：`AlgorithmName()`（"... is not ed448" 文字）、`SecretKindName()` 与 `FillSecret()`（PKCS#8 内容是种子还是 57 字节私钥）、`SignErrorCode()`/`DeriveErrorCode()`（`static constexpr` 的 `CodeDef` 运行时读取会 ODR-use）；第 8 步又加了 `Origin()`（原因见偏离第 7 条）。
3. **DER 拼装反例不在向量里**：`kOuterAlgMismatchCert` 一族及其 JWT 由 `cert_test_util.hpp` 运行时构造（shell 做字节手术不可靠，9.4 本就要求拼装辅助进这个头文件）；向量文件只有 OpenSSL 的直接产物。
4. **OpenSSL 版本**：`-not_before`/`-not_after` 要 3.4+（本机 3.5.9），脚本在开头检查。
5. **OpenSSL 写的 CN 是 UTF8String**（Go 写 PrintableString）：`NameFromCommonName` 的选择规则不变，测试按证书字节比对，`Issue` 复刻用 `TbsField` 取证书里的名字。
6. **cpl_test 首次在 XP 实机运行**：doctest 的 SEH 崩溃处理器调用 XP 没有的 `SetThreadStackGuarantee`（装载器报 0xC0000139；plan06 在实机上跑的是 `naion_test`，未触及）。`entry.cpp` 只在 v141_xp 工具集（`_USING_V110_SDK71_`）下定义 `DOCTEST_CONFIG_NO_WINDOWS_SEH`，其他构建不变。
7. **令牌来源宏**：`CPL_CONFIG_ORIGIN` 宏在"一个编译单元同时包含两个接口层"时无法区分（先包含者的值被烤进核心的模板里，cert_demo 的 Ed448 流因此报出 `config.hpp:`）。第 8 步改为 `Variant::Origin()` + `impl::OriginTag<Variant>(__LINE__)`，6 处全部替换，Ed25519 文字不变。
8. **向量脚本的三处修正**：CSR 加 `-outform DER`（PEM 无法解析）；`hdr()` 改为逐参数拼 `x5c` 数组（逗号拼接把两张证书粘成一个元素）；篡改令牌的签名段改从 `jwtValid.jwt` 本身切出（原来取到的是最后一张令牌的签名）。

### C.2 与 OpenSSL 的互通（9.6）

对象是 `cert_demo` Ed448 流的产物（root448/intermediate448/device448、config448.jwt），OpenSSL 3.5.9：

| 命令 | 结果 |
|---|---|
| `openssl verify -attime 1800000000 -CAfile root448.crt -untrusted intermediate448.crt device448.crt` | `device448.crt: OK` |
| `openssl req -verify -in device448.csr -noout` | `Certificate request self-signature verify OK` |
| `openssl x509 -in device448.crt -noout -text` | 三处算法都是 ED448，签名 114 字节 |
| `openssl pkey -in root448.key -noout -text` | `ED448 Private-Key:`（57 字节私钥） |
| `openssl pkeyutl -verify -pubin -inkey intermediate448.pub -rawin -in signing_input.txt -sigfile token.sig` | `Signature Verified Successfully`（config448.jwt 的前两段 + 114 字节签名段） |

另一方向的互通由测试保证：`Issue` 与 OpenSSL 签发的 `kValidCert` **逐字节相同**（`test_cert448.cpp`），`kValidCertPrivateKey`/`kValidCertSecretKey`/`kValidCsr` 都来自 OpenSSL 并被解析、验签（9.4.2/9.4.3）。

### C.3 工具链和测试的结果（9.8）

每套环境都运行了 `cpl_test`（最终代码，含第 8 步全部改动）和 `cert_demo`（两条流程都返回 0）：

| 环境 | cpl_test | cert_demo |
|---|---|---|
| x86-64 MinGW gcc（`build_gcc`） | 285 用例 / 29159 断言全过 | 两条流程返回 0 |
| MSVC v141 x86（VS2022 `-A Win32 -T v141`） | 285 / 29160 全过 | 两条流程返回 0 |
| MSVC v141_xp x86（本机） | 285 / 29160 全过 | 两条流程返回 0 |
| Windows XP SP3 实机（10.0.0.37） | 285 / 29160 全过（偏离第 6 条的 SEH 修正后） | 两条流程返回 0 |
| musl（Alpine 容器 `ccl-musl`，g++ 15.2） | 310 / 29586 全过（含 25 个 POSIX 专属用例） | 两条流程返回 0 |

新增/改动的文件在四套环境都无新警告（既有警告：`base.hpp` 的 -Wcomment、`crypto.hpp`/`naion.hpp` 的 -Wno-unused-*、`c/crypto.h` 的 MSVC C4200）。

用例数对账：240（原）+ 30（test_cert448：29 个镜像 + 小阶公钥 CSR）+ 15（test_config448：14 个镜像 + Ed25519 证书入 x5c）= 285；musl 多出的 25 个是 `test_posix_network.cpp`。

## 附录 D：验收记录

验收的日期是 2026-12-07。验收的对象是 `b3bf568` 到 `5d55594` 的 8 个提交。本附录里的行号对应 `5d55594`。

### D.1 结论

**验收没有通过。** 8 个提交的结构是正确的，测试、向量和互通都经过了独立的核对（D.2）。但是验收发现了 2 个需要修复的问题（D.3）：私钥对象销毁之后，签名用的私钥还留在内存里（必须修复）；XP 的标准构建多了一个警告（次要）。另外有 5 条观察（D.4），其中观察 1 用户已经选了 (a)。实施者按 D.5 修复之后，只需要重做 D.6 列出的检查。

### D.2 已经核实合格的项目

| 项目 | 结果 |
|---|---|
| 提交的结构 | 8 个提交与「十」的 8 步一一对应。第 3 步和第 4 步只改了重构涉及的文件。 |
| x86-64 MinGW gcc（全新的构建） | plan07 新增和改动的文件没有警告。ctest 4/4。`cpl_test` 285 个用例，29159 个断言。`naion_test` 144 个。`ccl_test` 33 个。 |
| MSVC v141_xp x86（本机） | `cpl_test` 285 个用例，29160 个断言。 |
| Windows XP SP3 实机（v141_xp） | `cpl_test` 285 个用例，29160 个断言。`naion_test` 144 个。 |
| musl（Alpine 容器） | `cpl_test` 310 个用例，29586 个断言。`naion_test` 144 个。 |
| MSVC v141 x86（不是 XP 的那一套） | 验收没有重跑这一套环境。C.3 里的数字是实施者记录的。 |
| `cert_demo` | Ed25519 和 Ed448 两条流程都返回 0。 |
| 与 OpenSSL 3.5.9 的独立核对 | Ed448 流程的输出全部通过：证书链（`device448.crt: OK`）、证书请求、三处算法标识都是 ED448、私钥文件、令牌 `config448.jwt` 的签名。Ed25519 流程的证书链和令牌签名也通过。 |
| 已提交的向量（`cert448_vectors.inc`） | 只用向量的内容做独立的核对，结果如下。私钥能读回。6 张证书的签发者签名都正确。`kForgedCert` 不是根 CA 签发的。证书请求的签名正确。`kValidJwt` 和 `kEdDsaJwt` 的签名正确。篡改过的令牌和换了密钥的令牌被拒绝。 |
| 向量脚本 | 用 OpenSSL 3.5.9 运行，输出与已提交的文件逐字节相同。 |
| 源文件 | 新增和改动的源文件只含 ASCII 字符。 |
| 测试的覆盖 | 与 9.4 和 9.5 的条目一致。例外是 9.2 的第 4 条，见 D.4 的观察 5。 |

### D.3 需要修复的问题

#### 问题 1（必须修复）：私钥对象销毁之后，签名用的私钥还留在内存里

- **位置。** `cpp/naion/cert_core.hpp:493` 的 `PrivateKey<Variant>::Wipe()` 只清零 `secret_`。它没有清零第 498 行的 `signingKey_`。
- **现象。** `Wipe()` 在三个地方被调用：析构函数（第 448 行）、移动构造函数（第 465 行）和移动赋值运算符（第 473 行）。这三个操作执行之后，对象里的 `signingKey_` 没有被清零。Ed25519 的 `signingKey_` 是 64 字节的扩展私钥，它的第 32 到 64 字节就是种子。Ed448 的 `signingKey_` 是 `naion448_keypair`，它的后 57 字节是私钥。
- **来源。** 重构之前的代码（提交 `72ef2aa`，`cpp/naion/cert.hpp:452`）同时清零 `seed_` 和 `sk_`。第 3 步的提交 `5063e4c` 把代码移到 `cert_core.hpp` 的时候丢掉了第二行。这违反了 D3（Ed25519 的行为不变）和第 3 步的“只移动代码”。
- **证据。** 方法见 D.7。结果如下，`-O0` 和 `-O2` 的结果相同：

| 版本 | 算法 | 对象的大小（字节） | 析构之后非零的字节 | 移动之后源对象里非零的字节 | 私钥还在对象里吗 |
|---|---|---|---|---|---|
| `72ef2aa` | Ed25519 | 128 | 32 | 32 | 不在 |
| `5d55594` | Ed25519 | 128 | 96 | 96 | **在** |
| `5d55594` | Ed448 | 228 | 168 | 168 | **在** |

  正确的结果是“对象里只剩公钥”：Ed25519 是 32 个非零字节，Ed448 是 56 个非零字节（这把公钥里有一个零字节）。

- **影响。** 私钥用完之后，它的一个副本留在已经销毁的对象的内存里，直到这块内存被别的内容覆盖。攻击者如果能得到进程内存的转储（例如让程序崩溃之后读取转储文件，或者利用某个内存泄露的缺陷），就可能拿到私钥。第 446 行的注释写着 “a move wipes the source”，这句话现在对 `signingKey_` 不成立。
- **修复要求。** 在 `Wipe()` 里增加一行：`naion_memzero(&signingKey_, sizeof(signingKey_));`。验收时已经在一份临时副本上验证过这一行修复：加上之后，两个变体在 `-O0` 和 `-O2` 下都只剩公钥。
- **测试要求。** 增加一个固定的测试，防止这个问题再次发生。建议把测试放在 `test_cert448.cpp` 里，用一个用例同时覆盖两个变体，这样 `test_cert.cpp` 的 29 个用例保持不变。测试的做法与 D.7 相同：先把一个字节缓冲区填满，再在缓冲区里用定位 new 复制构造一把私钥，然后析构它，或者从它移动构造另一把私钥。最后检查两件事：非零的字节数等于公钥的字节数；种子（Ed25519）或者私钥（Ed448）不出现在缓冲区的任何位置。

#### 问题 2（次要，需要修复）：XP 的标准构建多了一个警告

- **位置。** `cpp/test/entry.cpp:15`。
- **现象。** `BUILD.md:143` 给 `build_xp` 的配置命令带了 `/DDOCTEST_CONFIG_NO_WINDOWS_SEH`。编译器在命令行里已经定义了这个宏，`entry.cpp` 的第 15 行又定义了一次，所以 MSVC 报告 `warning C4005: "DOCTEST_CONFIG_NO_WINDOWS_SEH": 宏重定义`。
- **影响。** 附录 C.3 写的“新增和改动的文件在四套环境里都没有新的警告”在 `build_xp` 的标准配置下不成立。
- **修复要求。** 把第 15 行放在 `#ifndef DOCTEST_CONFIG_NO_WINDOWS_SEH` 和 `#endif` 之间。`entry.cpp:14` 的 `#if defined(_USING_V110_SDK71_)` 保持不变。

### D.4 观察（不影响验收，建议处理）

**观察 1：错误信息里的 `<文件:行号>` 标签不准确。**

- **现象。** 令牌模块的标签是 `<config.hpp:171>` 这样的形式，但是 171 是 `config_core.hpp` 里的行号（标签由 `config_core.hpp:163` 的 `OriginTag` 生成）。读者打开 `config.hpp` 的第 171 行，看到的是无关的代码。证书模块的标签现在是 `<cert_core.hpp:行号>`，与重构之前的 `<cert.hpp:行号>` 不同。所以 `cert.hpp:6` 和 `config.hpp:6` 的注释 “reason strings are exactly what they were before” 不完全准确。
- **原因。** D3 的第 3 条要求错误文字不变，但是代码移到另一个文件之后，行号不可能不变。计划没有说清楚 `<文件:行号>` 标签算不算错误文字。
- **选项（二选一）。**
  - (a) 推荐。让标签报告真实的位置，并且删掉变体表的 `Origin()` 和 `impl::OriginTag`。这样代码更简单。代价有两项。第一，令牌模块的错误信息里，标签从 `<config.hpp:171>` 变成 `<config_core.hpp:行号>`，标签前面的文字不变。第二，要把 `test_config.cpp:123` 和 `test_config448.cpp:133` 里的断言从 `config.hpp:` 改成 `config_core.hpp:`，这改动了两行现有测试，与 D3 的第 5 条有冲突。
  - (b) 保持现状，只改 `cert.hpp:6` 和 `config.hpp:6` 的注释，说明标签里的文件名是接口层的头文件，行号是核心头文件的行号。
- **决定。** 用户在 2026-12-07 选了 (a)。D3 的第 3 条和第 5 条因此各有例外：令牌模块错误信息里的 `<文件:行号>` 标签不属于“不变的错误文字”；`test_config.cpp:123` 是 D3 第 5 条的例外。实施说明见 D.5 的 F3。

**观察 2：错误码的数值写了两遍。**

- **现象。** `cert.hpp:125` 和 `cert448.hpp:131` 的 `SignErrorCode()` 和 `DeriveErrorCode()` 把错误码的数值又写了一遍。它们现在与 `naion::Errors`（`4 << 32 | 3` 和 `4 << 32 | 5`）以及 `naion448::Errors`（`7 << 32 | 1` 和 `7 << 32 | 3`）的数值相同，但是没有任何东西保证这一点。以后有人改了一边的数值，另一边不会报错。
- **建议。** 在每个接口层里加一条 `static_assert`，把写出来的数值与 `Errors` 里的常量绑定。`static_assert` 在编译期求值，不会产生注释里说的 ODR 使用。

**观察 3：向量脚本有两处不够健壮。**

- **现象。** 第一，`gen_cert448_vectors.sh:119` 只接受以 `OpenSSL 3.` 开头的版本号。MSYS2 自带的是 4.1.0，它排在 PATH 的前面时脚本直接退出。第二，在 Git Bash 上，第 25 行的 `trap` 里的 `rm -rf` 有时删不干净临时目录。这时脚本已经输出了完整的结果，但是退出码是 1，并且留下临时文件。
- **建议。** 版本检查改成检查脚本用到的选项（第 120 行已经这样检查了 `-not_before`）。`trap` 里的 `rm` 失败时不影响脚本的退出码。绕过的办法是用 `OPENSSL=` 环境变量指向 Git 自带的 OpenSSL 3.5.9。OpenSSL 4.x 能不能生成相同的向量没有验证过。

**观察 4：一句过时的注释。** `cert_core.hpp:502` 的注释还写着 “with an Ed25519 key”，而这个文件现在与算法无关。建议把这一句改成与算法无关的说法。

**观察 5：9.2 的第 4 条没有直接的测试，原因是这一条本身写错了。**

- **现象。** 9.2 的第 4 条要求测试“C 函数返回错误码时，封装返回对应的错误码”。`test_naion448.cpp` 里没有这样的测试。
- **原因。** 这是计划的疏漏，不是实施的遗漏。`naion448_sign_keypair`、`naion448_sign_sk_to_keypair` 和 `naion448_sign` 只在指针是 NULL 的时候失败，而封装不会传入 NULL 指针。所以这条错误路径通过公开的接口触发不了，写不出这样的测试。
- **建议。** 不需要补测试。`test_naion448.cpp` 里用 `static_assert` 检查错误码数值的用例已经覆盖了“错误码的值正确”这一部分。

### D.5 修复步骤和完成标准

| 步骤 | 内容 | 完成标准 |
|---|---|---|
| F1 | 修复问题 1，并且增加擦除测试 | 新测试在四套环境里都通过。反向检查：先去掉修复的那一行再运行新测试，新测试必须失败；加回那一行之后，新测试必须通过。 |
| F2 | 修复问题 2 | 按 `BUILD.md:143` 的命令重新配置并构建 `build_xp`，`entry.cpp` 不再报告 C4005。其他三套环境的构建结果不变。 |
| F3 | 观察 1 到 4 的处理。观察 1 按用户选的 (a) 做 | 见 D.4 的建议和下面 F3 的实施说明。F3 里 (a) 的完成标准：`cpl_test` 全部通过；在 `cpp/` 里搜索 `OriginTag`、`Origin()`、`config.hpp:` 和 `config448.hpp:`，结果都是空的。 |

每一步单独成一个提交。F1 是安全问题的修复，应该在 plan08 的第 1 步之前完成。

**F3 里 (a) 的实施说明。** 行号对应 `5d55594`。

1. `cpp/utility/config_core.hpp`：把第 62-68 行的注释换成一行宏，并且在宏的上面用注释说明它的用途：`#define CPL_CONFIG_CORE_TAG "<config_core.hpp:" CPL_STRINGIZE_(__LINE__) ">"`。`CPL_STRINGIZE_` 是 `base.hpp` 里已有的宏。
2. 同一个文件：删除 `impl::OriginTag`（第 159-165 行，包括它上面的注释）。6 处调用（第 171、391、410、423、428、465 行）都换成这个宏。写法与 `cert_core.hpp` 相同：宏与前面的字符串字面量直接相连，例如 `+ ": expiresAt is not after issuedAt " CPL_CONFIG_CORE_TAG);`。
3. 删除变体表里的 `Origin()` 和它上面的注释：`cpp/utility/config.hpp:42-43` 和 `cpp/utility/config448.hpp:44-45`。
4. 更正 2 处注释，它们说错误文字 “exactly what they were before”：`cpp/naion/cert.hpp:6-7` 和 `cpp/utility/config.hpp:6-7`。新的说法是：错误码和错误文字里的词语都不变；`<文件:行号>` 标签报告代码的真实位置。
5. 更正 2 行测试：`cpp/test/test_config.cpp:123` 和 `cpp/test/test_config448.cpp:133`，把 `config.hpp:` 和 `config448.hpp:` 换成 `config_core.hpp:`。

**为什么不直接用 `CPL_FILE_AND_LINE`。** `CPL_FILE_AND_LINE` 使用编译器的 `__FILE__`，它的值是编译器打开头文件时用的路径，所以标签里会出现很长的、与机器有关的路径。例如 CMake 构建的 `cpl_test` 里，证书模块的标签现在是 `<Z:/D/src/security-projects/ccl/cpp/test/../naion/cert_core.hpp:107>`。令牌模块的标签现在是短的（`<config.hpp:171>`）。D.4 的 (a) 最初写的是 “直接使用 `CPL_FILE_AND_LINE`”。写这份说明时，验收发现它会让令牌模块的标签变成同样长的路径，所以把它改成固定文件名的宏：行号是真实的，文件名固定是 `config_core.hpp`。证书模块现在的长路径标签是代码库原有的写法（`crypto.hpp`、`strings.hpp` 等都这样），本项不改它。

**验收时的验证。** 验收在一份临时副本上按上面的 5 步做了改动，临时副本在验证之后已经删除。结果如下：

| 检查 | 结果 |
|---|---|
| `cpl_test`（MinGW gcc，CMake 的编译选项） | 285 个用例，29159 个断言，全部通过。数量与 HEAD 相同。 |
| 编译后的标签 | `<config_core.hpp:162>` 等 6 个，不再含有目录。 |
| 反向检查：改过的两行断言配上 HEAD 的头文件 | 这两个测试文件共有 29 个用例，其中 21 个失败（230 个断言），失败的都是改过的那两行。 |

### D.6 修复之后需要重做的检查

1. 四套环境的 `cpl_test` 全部通过。用例数比 C.3 多 1（新的擦除测试）。F3 之后，令牌模块改过的两行断言在这四套环境里都通过。
2. `build_xp` 的标准配置（`BUILD.md:143` 的命令）没有 C4005。
3. F1 的反向检查。
4. F3 里 (a) 的反向检查：改过的两行断言配上修复之前的头文件必须失败。

向量、互通、`cert_demo` 和脚本不受这两个修复的影响，不需要重做。

### D.7 问题 1 的验证方法

用下面的方法可以重现 D.3 的表格。验收时用的临时程序已经删除。

1. 准备一把真实的私钥 `live`。取它的种子（Ed25519）或者私钥（Ed448）作为要查找的字节串。
2. 把一个 `alignas(Key)` 的字节缓冲区（长度是 `sizeof(Key)`）全部填成 `0xA5`。
3. 用定位 new 在这个缓冲区里复制构造一把私钥：`new (buffer) Key(live)`。
4. 析构它，或者从它移动构造（或移动赋值）另一把私钥。
5. 数出缓冲区里非零的字节数，并且在缓冲区里查找第 1 步的字节串。

编译命令与 `cpl_test` 相同（`g++ -I cpp -I . -I c -std=c++11`），并且链接 `libccl_c.a` 和 `-ladvapi32`。程序要分别在 `-O0` 和 `-O2` 下运行。要对照重构之前的版本，先用 `git archive 72ef2aa cpp c` 取出旧的文件，再把 `-I` 换成旧的目录。
