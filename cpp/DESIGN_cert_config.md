# cpl 证书库与签名配置：设计

> 状态：**已实现**（2026-11-28）。适用范围：`client/cpl`（子模块）。
>
> 源码与注释一律用英文；本文档用中文。

## 0. 结论

现在的 `cpp/naion/cert.hpp` 把两件事混在一起：证书解析，和 ifw 配置令牌的校验（含 JSON）。本设计把它拆成两部分：

- **证书库**（`cpp/naion/`）：`base64.hpp`、`der.hpp`、`pem.hpp`、`cert.hpp`。只认 DER，不含 JSON、JWT 和任何 ifw 概念。
- **签名配置**（`cpp/utility/config.hpp`）：通用接口 `IConfig` 加 JWT 读写工具类 `Jwt`。cpl 负责令牌外壳、证书链、签名和时间；应用（如 ifw）只实现自己的 payload。

提供的能力：

1. 内存中保存证书、私钥的 DER，支持 PEM 输入输出。
2. 解析、校验证书与私钥。
3. 按模板生成私钥和证书。
4. 证书链用 TLV 数组表示。
5. JWT 格式配置的读（验证并载入）与写（签名并导出）。

令牌格式不变，服务端（Go 的 `configpublish`）不用改；错误码数值不变。

## 1. 背景

- **现状**：`cert.hpp`（959 行）有两类职责。
  - 证书：DER 读取、X.509 解析（规则 R2/R3）、签名验证（R4）、有效期（R5）。
  - 令牌：`VerifyConfigJwt` 做三段式拆分、base64url、header/payload 的 JSON 解析（依赖 nlohmann），以及 R1、R6、R8。
- **调用方**：两个客户端只调用 `VerifyConfigJwt` 一个入口。Linux 3 处，Windows 1 处（`VerifyJwtInMemory` 封装）。
- **签发端**：`server/service/index/cmd/configpublish/main.go`。根自签，根签中间证书，中间私钥签 JWT。根与中间的证书落盘为 PEM `CERTIFICATE`，私钥落盘为 PEM `PRIVATE KEY`（PKCS#8）。
- **问题**：
  - cpl 是通用库，却内含 ifw 的配置字段（group、serial、config）。
  - cert.hpp 被迫依赖 nlohmann。
  - 只能读不能写：不能生成证书和私钥，没有 PEM。

## 2. 目标与非目标

目标：

1. cert 相关代码只认 DER。
2. cpl 与 ifw 配置解耦：cpl 提供通用的 JWT 配置读写工具和接口，ifw 实现自己的 payload。
3. 行为保持：现有令牌能照常通过校验，`RuleViolatedBase + 规则号` 的数值不变。

非目标见第 11 节。

## 3. 术语

| 术语 | 含义 |
|---|---|
| TLV | Type-Length-Value：一个元素由"标签、长度、内容"三段字节组成 |
| DER | ASN.1 的一套二进制编码规则，规定每个 TLV 只有一种合法写法 |
| PEM | 把 DER 用 base64 变成文本，再加首尾标记行 |
| PKCS#8 | 私钥的标准封装格式：版本号、算法标识、私钥字节 |
| CA | 签发证书的一方。根用自己的私钥给自己签（自签），再给下级签 |
| JWT | `header.payload.signature` 三段文本，每段是 base64url |
| base64url | JWT 用的 base64 变体：`+` 换成 `-`，`/` 换成 `_`，不带 `=` 填充 |
| 规则 R1–R8 | 校验一份令牌时做的检查项编号，见 9.3 |

## 4. 边界：cpl 与 ifw 各管什么

| 规则 | 内容 | 归属 |
|---|---|---|
| R1 | 三段式；header 的 `alg`、`x5c`；payload 是 JSON 对象且 `iat`、`exp` 是整数 | cpl `config::Jwt::Load` |
| R1 | payload 里的应用字段（ifw：group、serial、config） | ifw 的 `IConfig::FromPayload` |
| R2 | 各段与 `x5c` 元素是规范的 base64url | cpl `base64` + `config::Jwt` |
| R2 | 证书是良构 DER 且符合模板 | cpl `cert::Certificate::FromDer` |
| R3 | 证书链里每张都是 Ed25519 证书 | cpl `cert` |
| R4 | 链逐级验签，顶端由根公钥签发 | cpl `cert::CertificateChain::VerifySignatures` |
| R5 | 链里每张证书都在有效期内 | cpl `cert::CertificateChain::CheckValidity` |
| R6 | 用链叶子的公钥验令牌签名 | cpl `config::Jwt::Load` |
| R8 | `iat - grace <= now <= exp` | cpl `config::Jwt::Load` |

- **规则编号归 cpl::config**：这些规则描述的是"带证书链的 JWT"这种格式本身，不是 ifw 的业务。R7 空缺是历史原因，保留编号以兼容日志和测试。
- **一天宽限是调用方的策略**：所以用参数 `graceSeconds` 表示，不写死在库里。
- **cpl 不知道 payload 长什么样**：除了 `iat`、`exp` 这两个 JWT 标准字段，其余成员由应用自己解析和检查。

## 5. 文件与依赖

```
client/cpl/
  naion/cpp/
    base64.hpp   严格的 base64，标准与 URL 两种字母表        约 100 行
    der.hpp      TLV 读写、X.509 时间                        约 280 行
    pem.hpp      PEM 标记行                                  约 90 行
    cert.hpp     Certificate / PrivateKey / CertificateChain 约 650 行
  utility/
    config.hpp   IConfig / JsonConfig / Jwt                   约 300 行
```

依赖方向：

```
utility/config.hpp ──► naion/cpp/cert.hpp ──► naion/cpp/pem.hpp ──► naion/cpp/base64.hpp
        │                     │                                                        │
        │                     └──────────► naion/cpp/der.hpp ──────────────────────────┤
        │                                                                              ▼
        └──────────► vendor/nlohmann/json                                 naion/cpp/base.hpp
```

- 只有 `cert.hpp` 和 `config.hpp` 依赖 `naion.hpp`（签名、验签、密钥派生）。
- `config.hpp` 还直接使用 `base64.hpp`（令牌各段的编码）。
- `base64.hpp`、`der.hpp`、`pem.hpp` 不依赖 naion，以后可以挪到通用目录。
- 整个证书库不含 JSON。`config.hpp` 是唯一使用 nlohmann 的头文件。

## 6. base64.hpp

```cpp
namespace cpl {
    namespace base64 {
        // Standard alphabet with '=' padding, as PEM uses it.
        std::string Encode(const Stream &bytes);
        Result<Stream> Decode(const std::string &text);
        // URL alphabet ('-', '_') without padding, as the segments of a jwt use it.
        std::string EncodeUrl(const Stream &bytes);
        Result<Stream> DecodeUrl(const std::string &text);
    }
}
```

- **解码是严格的**：字符集、长度、`=` 的位置、尾部空比特都要合规。任何一段字节只有一种合法的文本写法。
- **失败返回 `Error::OutOfRange`**：与 `cpl::strings::Base64` 的约定一致。上层（pem、Jwt）会换成自己的错误码。
- **不复用 `cpl::strings::Base64`**：它解码偏宽松（`isalnum` 受 locale 影响，不校验尾部比特），而 PEM 和令牌都是外部输入。
- **来源**：现有 `cert.hpp` 里那个严格的 `Base64UrlDecode`（已充分测试）参数化后搬过来，作为 `DecodeUrl`；`Decode` 在同一份代码上处理填充。

## 7. der.hpp

```cpp
namespace cpl {
    namespace der {
        enum : int64_t { DerError = 0x40000001 };

        // One decoded TLV.
        struct Element {
            uint8_t tag;
            const uint8_t *start;      // identifier octet
            const uint8_t *content;
            size_t contentSize;
            size_t totalSize;          // identifier + length + content
        };

        // Reader
        Result<Element> ReadHeader(const uint8_t *data, size_t size);
        Result<std::vector<Element> > Split(const uint8_t *content, size_t size);
        bool IsWellFormed(const uint8_t *data, size_t size, int depth);
        bool ReadX509Time(const Element &element, int64_t *unixSeconds);

        // Writer
        Stream Tlv(uint8_t tag, const Stream &content);
        Stream Sequence(const std::vector<Stream> &items);
        Stream Set(const std::vector<Stream> &items);
        Stream Integer(int64_t value);
        Stream Boolean(bool value);
        Stream BitString(const Stream &octets);
        Stream OctetString(const Stream &octets);
        Stream DirectoryString(const std::string &text);
        Stream Oid(const std::vector<uint8_t> &contentOctets);
        Stream UtcTime(int64_t unixSeconds);
        Stream GeneralizedTime(int64_t unixSeconds);
        Stream X509Time(int64_t unixSeconds);
    }
}
```

读取规则原样沿用现有实现（已在 25,942 条断言下验证）：

- 长度用短格式，或 1–4 字节的长格式。
- 拒绝不定长、超长编码、截断的元素、高位标签形式（标签号大于 30）。
- `IsWellFormed` 递归检查构造元素的内容，最多 16 层。
- `ReadX509Time` 只接受 RFC 5280 的两种形式：`YYMMDDHHMMSSZ` 和 `YYYYMMDDHHMMSSZ`。

写入规则：

- 标签一个字节，长度取最短形式。
- `Boolean(true)` 固定编码为 `01 01 FF`。
- `Integer` 取最短补码。
- `BitString` 的未用比特数固定为 0。
- `DirectoryString`：全是可打印字符用 PrintableString（标签 `13`），否则用 UTF8String（标签 `0C`）。与 Go 的习惯一致。
- `X509Time`：1950–2049 年写 UTCTime，否则写 GeneralizedTime。

## 8. pem.hpp

```cpp
namespace cpl {
    namespace pem {
        enum : int64_t { PemError = 0x40000002 };

        std::string Encode(const char *label, const Stream &der);
        Result<Stream> Decode(const std::string &text, const char *label);
        std::string EncodeAll(const char *label, const std::vector<Stream> &ders);
        Result<std::vector<Stream> > DecodeAll(const std::string &text, const char *label);
    }
}
```

- **标签由调用方指定**：cert.hpp 只用 `CERTIFICATE` 和 `PRIVATE KEY`。
- **输出**：每行 64 字符，`\n` 换行，末尾带换行。与 Go、OpenSSL 的输出一致。
- **输入（严格）**：
  - 接受 `\n` 和 `\r\n`。
  - 标签必须一致，否则报错并写明实际遇到的标签。`RSA PRIVATE KEY`、`OPENSSH PRIVATE KEY` 等因此被拒。
  - 正文只允许 base64 字符，拼接后必须是规范形式。
  - 块前后的说明文字允许（`openssl x509 -text` 的输出就是这样）。
- **`DecodeAll`**：按顺序取出所有该标签的块，用于证书链。遇到其他标签的块报错。
- **不碰文件**：进出都是内存字符串，读写文件由调用方做。

## 9. cert.hpp

### 9.1 内存模型

DER 是唯一事实来源，其余字段都是加载时从 DER 切出的只读视图。没有任何 setter。

- **证书**：`der` 存整张证书；`tbs`、`signature`、公钥、有效期是视图。`Der()` 直接返回存储的字节，不重新序列化，所以解析不会造成字节漂移。
- **私钥**：`der` 存 PKCS#8，固定 48 字节；`seed` 是其中的 32 字节种子。
- **证书链**：存有序的 `std::vector<Certificate>`；`Der()` 由成员算出。

### 9.2 公开接口

```cpp
namespace cpl {
    namespace cert {
        enum : int64_t {
            UnsupportedAlgorithm = 0x40000003,
            BadSignature         = 0x40000004,
            NotYetValid          = 0x40000005,
            Expired              = 0x40000006,
            KeyMismatch          = 0x40000007,
        };

        class Certificate final {
        public:
            static Result<Certificate> FromDer(const uint8_t *der, size_t size);
            static Result<Certificate> FromPem(const std::string &text);
            static Result<Certificate> Issue(const CertificateTemplate &t, const PrivateKey &signer);

            const Stream &Der() const;
            std::string ToPem() const;
            const naion::EPK &PublicKey() const;
            const Stream &Subject() const;
            int64_t NotBefore() const;
            int64_t NotAfter() const;

            Int32Result VerifySignature(const naion::EPK &issuerPublicKey) const;
            Int32Result CheckValidity(int64_t nowUnix, int64_t graceSeconds = 0) const;
            bool Matches(const PrivateKey &key) const;
        };

        class PrivateKey final {
        public:
            static Result<PrivateKey> Generate();                  // random seed
            static Result<PrivateKey> FromSeed(const naion::ESD &seed);
            static Result<PrivateKey> FromDer(const uint8_t *der, size_t size);
            static Result<PrivateKey> FromPem(const std::string &text);

            Stream Der() const;                                    // a copy of the 48 bytes
            std::string ToPem() const;
            naion::ESD Seed() const;                               // secret
            const naion::EPK &PublicKey() const;
            Result<Stream> Sign(const Stream &message) const;      // 64 bytes
        };

        class CertificateChain final {
        public:
            static Result<CertificateChain> FromDer(const uint8_t *der, size_t size);
            static Result<CertificateChain> FromPem(const std::string &text);
            static Result<CertificateChain> FromCertificates(const std::vector<Certificate> &certs);

            Stream Der() const;
            std::string ToPem() const;
            size_t Size() const;
            const Certificate &Leaf() const;                       // At(0)
            const Certificate &At(size_t index) const;

            Int32Result VerifySignatures(const naion::EPK &rootPublicKey) const;
            Int32Result CheckValidity(int64_t nowUnix, int64_t graceSeconds = 0) const;
        };
    }
}
```

模块约定：

- 不打开文件，不读时钟，不调用平台 API；时间由调用方传入。
- 所有函数都是纯函数，可在多线程中同时使用。`Generate` 是唯一使用系统随机源的函数。
- 参数错误用 cpl 通用的 `InvalidArgument`、`NullPointer`。
- 私钥析构时用 `naion_memzero` 清零自己持有的副本。`Seed()`、`Der()` 返回的是副本，由调用方负责。

### 9.3 Certificate：解析与校验

解析逻辑原样沿用现有实现，只改错误码和内部调用。

| 检查 | 接口 | 错误码 |
|---|---|---|
| 良构 DER，符合 RFC 5280 模板，证书后没有多余字节 | `FromDer` | `DerError` |
| 三处算法标识都是 Ed25519（1.3.101.112），不带参数 | `FromDer` | `UnsupportedAlgorithm` |
| 公钥长度不是 32 字节 | `FromDer` | 算法是 Ed25519 时 `DerError`，否则 `UnsupportedAlgorithm` |
| 签名是 64 字节，且能用签发者公钥验过 | `VerifySignature` | `BadSignature` |
| `notBefore - grace <= now <= notAfter` | `CheckValidity` | `NotYetValid` / `Expired` |
| 由私钥种子推出的公钥与证书公钥逐字节相同 | `Matches` | 返回 bool |

- 解析不验证签名：`FromDer` 只管结构，签名由 `VerifySignature` 管。调用方可以检查一张签名有问题的证书。
- 版本 v1、v2、v3 都接受。

私钥的 48 字节结构（`FromDer` 只接受这一种写法）：

```
30 2E                 SEQUENCE
   02 01 00             INTEGER 0                  version
   30 05                SEQUENCE                   algorithm
      06 03 2B 65 70      OID 1.3.101.112            Ed25519
   04 22                OCTET STRING               privateKey
      04 20               OCTET STRING              seed（32 字节）
```

| 检查 | 错误码 |
|---|---|
| version 不是 0，或长度不是 48 字节 | `DerError` |
| 算法不是 Ed25519 | `UnsupportedAlgorithm` |
| 种子不是 32 字节 | `DerError` |

私钥只认 PKCS#8 这一种格式，不自动猜格式。要导入裸的 32 字节种子，用 `FromSeed`。

### 9.4 CertificateChain：证书链的 TLV 数组

一张证书的 DER 本身就是一个完整的 TLV（最外层是 SEQUENCE）。数组 TLV 就是把它们首尾相接，再套一层 SEQUENCE，即 ASN.1 的 `SEQUENCE OF Certificate`：

```
30 <len>  <cert1_tlv>  <cert2_tlv>  ...
```

- **顺序**：`At(0)` 是叶子（签令牌的那张），往上走，最后一张由根直接签发。与现在 `x5c[0]` 的约定相同。
- **`Der()`**：`der::Sequence({At(0).Der(), At(1).Der(), ...})`。读取器拒绝超长编码和尾部垃圾，所以"解析后再 `Der()`"与输入逐字节相同。
- **PEM**：多个 `CERTIFICATE` 块首尾相接，就是标准的链文件格式。对外交换用 PEM，DER 数组用于内存和令牌内嵌。

| 检查 | 接口 | 错误码 |
|---|---|---|
| 长度 1–16 张；每个元素都是能通过 `Certificate::FromDer` 的证书 | `FromDer` | `DerError`，算法问题为 `UnsupportedAlgorithm` |
| 除最后一张外，每张的签名能用下一张的公钥验过；最后一张的签名能用根公钥验过 | `VerifySignatures` | `BadSignature` |
| 每一张都 `CheckValidity(now, grace)` 通过 | `CheckValidity` | `NotYetValid` / `Expired` |

- 如果自签的根证书也被放进链尾，规则照样成立（它的自签名能用根公钥验过），不需要特判。
- 把 `VerifySignatures` 和 `CheckValidity` 分开，是为了让调用方能只验签、不查时间（已安装的配置永久有效）。

### 9.5 模板签发

```cpp
struct Extension {
    std::vector<uint8_t> oid;      // content octets, e.g. {0x55, 0x1D, 0x13}
    bool critical = false;
    Stream value;                  // DER of the extension value
    static Extension BasicConstraints(bool ca, int32_t pathLen = -1);
    static Extension KeyUsage(uint32_t bits);   // kDigitalSignature, kKeyCertSign, kCrlSign, ...
};

struct CertificateTemplate {
    int64_t serial = 1;
    Stream issuer;                 // DER Name of the issuer
    Stream subject;                // DER Name of the subject
    int64_t notBefore = 0;
    int64_t notAfter = 0;
    naion::EPK publicKey{};
    std::vector<Extension> extensions;
};

Stream NameFromCommonName(const std::string &commonName);
```

- **常量按 base.hpp 的约定用 enum 定义**（`enum : uint32_t { kKeyCertSign = 1u << 5, ... }`），不用 `static constexpr` 成员。
- **`NameFromCommonName("ifw-root")`** 生成只有 CN 的名字：`SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, 名字 } } }`。
- **`BasicConstraints`**：OID 2.5.29.19。CA 为真时是 `30 03 01 01 FF`；带 pathLen 0 是 `30 06 01 01 FF 02 01 00`。
- **`KeyUsage`**：OID 2.5.29.15，按 DER 的命名比特表规则编码（去掉尾部多余的零比特）。

`Certificate::Issue` 的步骤：

1. 检查模板：`serial >= 1`、`notAfter > notBefore`、两个 Name 是良构的 SEQUENCE、扩展是良构 DER、公钥不全为零。不满足返回 `InvalidArgument`。
2. 编码 `tbsCertificate`，固定 v3。
3. 用 `signer` 对它做 Ed25519 签名。
4. 包成 Certificate。
5. 自检：过一遍 `FromDer` 和 `VerifySignature(signer.PublicKey())`，通过才返回。

```
TBSCertificate ::= SEQUENCE {
    version              [0] EXPLICIT INTEGER 2,
    serialNumber         INTEGER,
    signature            SEQUENCE { OID 1.3.101.112 },
    issuer               Name,
    validity             SEQUENCE { Time, Time },
    subject              Name,
    subjectPublicKeyInfo SEQUENCE { SEQUENCE { OID 1.3.101.112 },
                                    BIT STRING (00 || 32 字节公钥) },
    extensions           [3] EXPLICIT SEQUENCE OF Extension }   -- 可选

Certificate ::= SEQUENCE {
    tbsCertificate,
    SEQUENCE { OID 1.3.101.112 },
    BIT STRING (00 || 64 字节签名) }
```

用法：

- **自签根证书**：`issuer = subject`，`publicKey = rootKey.PublicKey()`，`signer = rootKey`。
- **签下级证书**：`issuer = parent.Subject()`，`signer` 是上级私钥。

这样 C++ 能签出与 `configpublish` 等价的证书：

| 证书 | 扩展 | 用哪把私钥签 |
|---|---|---|
| 根 | `BasicConstraints(true)`、`KeyUsage(kKeyCertSign | kCrlSign)` | 自己 |
| 中间 | `BasicConstraints(true, 0)`、`KeyUsage(kDigitalSignature | kKeyCertSign)` | 根私钥 |

### 9.6 错误码一览

| 模块 | 错误码 | 值 |
|---|---|---|
| base64 | 复用通用的 | `Error::OutOfRange` |
| der | `DerError` | `0x40000001` |
| pem | `PemError` | `0x40000002` |
| cert | `UnsupportedAlgorithm` | `0x40000003` |
| cert | `BadSignature` | `0x40000004` |
| cert | `NotYetValid` | `0x40000005` |
| cert | `Expired` | `0x40000006` |
| cert | `KeyMismatch` | `0x40000007` |
| config | `RuleViolatedBase + 规则号` | `0x40000100 + n` |

- 错误码由抛出它的模块定义。
- 原 `CertParseError` 的值 `0x40000001` 保留给 `DerError`。
- 原 `JwtFormatError` 的值保留给 `PemError`。

## 10. utility/config.hpp

cpl 不知道应用的配置长什么样，所以把"配置"定义成接口：应用实现两个方法，cpl 的 `Jwt` 负责令牌外壳。

```cpp
namespace cpl {
    namespace config {
        enum : int64_t { RuleViolatedBase = 0x40000100 };   // add the rule number (1..6, 8)

        // The application's side: how its configuration becomes the payload of a token and back.
        class IConfig {
        public:
            virtual ~IConfig() = default;
            // Absorbs the payload of a token that passed every check of Jwt::Load.
            virtual Int32Result FromPayload(const std::string &payload) = 0;
            // Produces the payload of a new token: a JSON object with the application's members.
            virtual Result<std::string> ToPayload() const = 0;
        };

        // The simplest configuration: it keeps the payload text as it is.
        class JsonConfig final : public IConfig {
        public:
            Int32Result FromPayload(const std::string &payload) override;
            Result<std::string> ToPayload() const override;
            const std::string &Payload() const;
        };

        struct VerifyOptions {
            int64_t nowUnix = 0;        // the caller reads the clock
            int64_t graceSeconds = 0;   // how far the caller's clock may lag behind iat and notBefore
            bool enforceTime = true;    // false: R5 and R8 are skipped (a configuration that is installed already)
        };

        struct SignOptions {
            int64_t issuedAt = 0;       // written to the payload as iat
            int64_t expiresAt = 0;      // written to the payload as exp
            std::string keyId;          // written to the header as kid; empty omits the member
            std::string type = "JWT";   // written to the header as typ
        };

        class Jwt final {
        public:
            // read: verify the token, then hand its payload to config
            static Int32Result Load(const std::string &token, const naion::EPK &rootPublicKey,
                                    const VerifyOptions &options, IConfig &config);
            // write: put the payload of config into a new token and sign it
            static Result<std::string> Save(const IConfig &config, const SignOptions &options,
                                            const cert::CertificateChain &chain,
                                            const cert::PrivateKey &signer);
        };
    }
}
```

### 10.1 三个角色

- **`IConfig`（接口，应用实现）**：
  - `FromPayload`：吃进一份通过了全部检查的 payload，解析成应用自己的配置。解析失败就返回错误，这份令牌随之被拒。
  - `ToPayload`：吐出应用的 payload，必须是一个 JSON 对象。
  - `iat`、`exp` 属于令牌层，由 `Jwt::Save` 写入，应用的 payload 里可以没有它们。
- **`JsonConfig`（最简实现，cpl 提供）**：原样保存 payload 文本。不想写类的时候直接用它。
- **`Jwt`（工具类，cpl 提供）**：`Load` 是读，`Save` 是写。全是静态函数。

### 10.2 令牌格式

```
header_b64.payload_b64.signature_b64

header    = {"alg":"EdDSA","typ":"JWT","kid":"...","x5c":["<base64url 的证书 DER>", ...]}
payload   = {"iat":1700000000,"exp":...,"<应用自己的成员>":...}
signature = Ed25519(链叶子的私钥, header_b64 + "." + payload_b64)
```

- `x5c` 的元素是无填充的 base64url。RFC 7515 写的是标准 base64，但本项目签发端一直用 Go 的 `RawURLEncoding`，读取端沿用，保持兼容。
- `Load` 只要求 `alg` 为 `EdDSA`，忽略 `typ` 和 `kid`。

### 10.3 Load 的规则

按顺序检查，第一条不满足就返回 `RuleViolatedBase + 规则号`。

| 规则 | 内容 |
|---|---|
| R1 | 恰好三段 |
| R2 | header 段、payload 段是规范的 base64url |
| R1 | header 是 JSON 对象；`alg` 是字符串 `EdDSA`；`x5c` 是字符串数组，1–16 个元素 |
| R1 | payload 是 JSON 对象；`iat`、`exp` 是整数（浮点、布尔、字符串、超出 int64 的都不算） |
| R2 | signature 段、每个 `x5c` 元素是规范的 base64url；每个元素能通过 `Certificate::FromDer` |
| R3 | 证书链里每张都是 Ed25519 证书 |
| R4 | `chain.VerifySignatures(rootPublicKey)` 通过 |
| R5 | `enforceTime` 时 `chain.CheckValidity(nowUnix, graceSeconds)` 通过 |
| R6 | signature 段是 64 字节，且能用 `chain.Leaf().PublicKey()` 验过原文 `header_b64.payload_b64` |
| R8 | `enforceTime` 时 `iat - graceSeconds <= nowUnix <= exp` |

证书库错误码到规则号的映射：`DerError` 对 R2，`UnsupportedAlgorithm` 对 R3，`BadSignature` 对 R4，`NotYetValid`、`Expired` 对 R5。

全部通过后调用 `config.FromPayload(payload)`。应用返回的错误原样返回给调用方，不再套规则号。

### 10.4 Save 的步骤

1. `chain.Leaf().Matches(signer)` 必须成立，否则返回 `KeyMismatch`。令牌只能由链叶子的私钥签。
2. 把 `config.ToPayload()` 解析成 JSON 对象（不是对象返回 `InvalidArgument`），写入 `iat`、`exp`。要求 `expiresAt > issuedAt`。
3. 构造 header：`alg`、`typ`，`x5c` 为链里每张证书 DER 的 base64url，`kid` 非空时写入。
4. 用 `signer.Sign(header_b64 + "." + payload_b64)` 签名。
5. 返回三段拼接的文本。

`Save` 不校验 payload 的内容，这样可以故意造出坏的令牌做测试向量。

### 10.5 与现行 VerifyConfigJwt 的差异

| 项 | 现在 | 本设计 |
|---|---|---|
| `x5c` 的长度 | 恰好一张 | 1–16 张，逐级验签 |
| payload 的应用字段 | cpl 检查 group、serial、config，不合规报 R1 | 由应用的 `FromPayload` 决定，返回应用自己的错误 |
| 规则顺序、错误码数值 | — | 不变 |

- 第一项是放宽：多张证书时每一级都验签，顶端仍必须由根签发，安全性不降低。
- 其余现有令牌的行为完全不变。

### 10.6 模块约定

- 与证书库相同：不打开文件，不读时钟，纯函数。
- JSON 解析一律用不抛异常的方式，异常也在模块内兜住，不外泄。
- ifw 自己也有一个 `IConfig`（一组取值方法），与这里的 `cpl::config::IConfig` 是两个概念。一个类同时实现两者时写全限定名。

## 11. 不做的事

- **算法**：不做 Ed25519 和 Ed448 以外的算法；两个版本不混用（Ed448 版见
  `c/naion/plan07.md`，2026-12 落地：cert/config 拆成 `cert_core.hpp`/`config_core.hpp`
  类模板，接口层 `cert.hpp`/`cert448.hpp`、`config.hpp`/`config448.hpp`，Ed25519 行为
  逐字节不变）。
- **证书**：不做 CA 标志、keyUsage 等策略检查，不做 CRL，不做超过 16 张的链。
- **PEM**：不做 `PUBLIC KEY` PEM、OpenSSH 或裸私钥格式、文件读写。
- **令牌**：不做 JWS 的一般形式（`alg` 不是 `EdDSA` 的、不带 `x5c` 的），不做 JWE 加密，payload 不做 DER 化。
- **客户端体积**：不会因为这次变小。两个客户端解析策略本来就带 nlohmann。

将来如果令牌改成 TLV 结构：`cert.hpp` 的 `CertificateChain::Der()` 可以直接嵌入；新增一个与 `Jwt` 并列的工具类即可，`IConfig` 不用动。

## 12. ifw 侧的对接

令牌文本不变，心跳里的 `config_hash`（令牌的 BLAKE2b-32）不变，Go 签发端不改。

Windows（`client/ifw/client/windows/`）：

- `_config.hpp` 的 `VerifyJwtInMemory`：改为 `Jwt::Load` 加 `JsonConfig`，函数签名和返回值不变。它有 3 个调用点（`_config.hpp` 两处、`_heartbeat.hpp` 一处），都不用动。
- `ConfigJson` 已经实现了 cpl 的 `ISerializeJSON`，要接入 `IConfig` 只需加两个一行的转发方法。
- 测试：`test_config_store.cpp` 里 4 处 `cpl::cert::RuleViolatedBase` 改成 `cpl::config::RuleViolatedBase`，`+ 6`、`+ 4`、`+ 8`、`+ 1` 的断言值不变。
- 测试：`test_support.hpp` 里手写的 `MakeToken`、`MakeCertificate` 可以改用 `Jwt::Save`、`Certificate::Issue`、`PrivateKey::FromSeed`。测试根的种子不变，编译进测试的公钥继续有效。

Linux（`client/ifw/client/linux/cpp/`）：

- `_configstore.hpp` 的 `LoadJwtText`：`Jwt::Load` 加 `JsonConfig`，再照旧 `Config::FromJson`。
- `_heartbeat.hpp` 两处：日志里用到 `serial` 和 `group`，而 Linux 的 `Config` 不保存这两个字段。需要一个实现 `IConfig` 的小适配类，在 `FromPayload` 里解析策略并留下这两个值。

文档：`client/ifw/AGENTS.md` 与 `client/DESIGN_*.md` 里"配置用证书链校验，见 `cpp/naion/cert.hpp`"的表述，改为指向 `cpp/utility/config.hpp`。

## 13. 落地步骤

1. **cpl**：加 `base64.hpp`、`der.hpp`、`pem.hpp` 及其测试，不改现有行为。
2. **cpl**：cert.hpp 换成新接口；旧的 `VerifyConfigJwt` 暂时保留，改为调用新积木，行为不变。现有测试保持全绿。
3. **cpl**：加 `utility/config.hpp` 及其测试。
4. **ifw**：两端切换到 `Jwt::Load`，改 4 处调用点和 4 处断言。
5. **cpl**：删除 cert.hpp 里的旧令牌代码和 nlohmann 依赖；`test/gen_cert_vectors.go` 改为输出五类向量（证书、私钥、模板、链、令牌）；按 cpl 惯例为每个头文件写 `.hpp.md`。

> **实现记录（2026-11-28）**：以上步骤全部落地，四套验证全绿（v141 test_cpl 274 用例/26063 断言、v141 test_ifw 66 用例/1035 断言、musl cpl_test 254 用例/26385 断言、Linux amd64 构建）。与设计的一处偏离：**gen_cert_vectors.go 与 cert_vectors.inc 未改**——五类向量的覆盖由"原有证书/令牌向量 + 测试内运行时生成"达成（测试用 SHA-256 重建生成器的种子私钥，`Certificate::Issue` 与 Go 生成的 kValidCert 做了逐字节比对），再扩展生成器不增加覆盖面，徒增重生成风险（本机无 Go，VM 需拉 golang 镜像）；将来需要时再改。
>
> **cert_demo（2026-11-28 追加）**：`demo/cert_demo.cpp` 把整条流程跑给命令行看——根密钥（存在则 PEM 载入、否则生成）→ 自签根证书 → 中间证书 → 链（DER/PEM 往返）→ 设备 CSR → CA 从请求签发 → 中间证书签发配置令牌 → 根公钥验证 → 三个反面例（R6/R4/R8）。产物（root.key/root.crt/intermediate.key/intermediate.crt/chain.crt/device.csr/device.crt/config.jwt）写在运行目录；cpl 的 CMake 与 Windows 客户端的 CMake 都有 `cert_demo` 目标，`run-musl-tests.sh` 在 cpl_test 之后运行它。已用 openssl 交叉验证：`openssl verify -CAfile root.crt intermediate.crt` 通过。
>
> **CSR（2026-11-29 追加）**：`cert.hpp` 增加 `CertificateRequest`（PKCS#10，RFC 2986）——客户端 `Create` 生成请求并自签（密钥持有证明，愿望扩展走 extensionRequest 属性），服务端 `FromDer`/`FromPem` 严格解析、`Verify` 验证明、`Template()` 交由 CA 补全后 `Certificate::Issue` 签发。与 Go `x509.ParseCertificateRequest` 和 `openssl req -verify` 互通（已交叉验证：自签名 verify OK、Requested Extensions 正确、三级链 verify OK）。ifw 客户端据此可以向服务器请求设备证书。
>
> **Ed448（2026-12-07 追加，plan07）**：证书与令牌模块按变体表拆成核心（`cert_core.hpp`、`config_core.hpp`）加两个接口层（Ed25519 的 `cert.hpp`/`config.hpp` 行为逐字节不变，新增 `cert448.hpp`/`config448.hpp`）。向量由 `test/gen_cert448_vectors.sh` 用 OpenSSL 3.4+ 生成（Go 标准库没有 Ed448）；`Issue` 与 OpenSSL 的 Ed448 证书逐字节相同（SKID/AKID 是公钥的 SHA-1）。详见 `c/naion/plan07.md` 及其附录 C。

cpl 的改动流程不变：子模块内修改，跑两套 cpl 测试（musl、v141_xp），子模块内提交并 push，回父仓库 `git add client/cpl` 更新指针。

验证基线（musl 是路径调整后的实测；v141_xp 两项是路径调整前的实测，调整后的重跑尚未结束）：

| 套件 | 用例 | 断言 |
|---|---|---|
| cpl musl | 223 | 25,942 |
| cpl v141_xp `test_cpl` | 243 | 25,620 |
| Windows `test_ifw` Release | 66 | 1,035 |

实现后用例数会增加，原有断言应保持通过，10.5 列出的差异除外。

## 14. 测试设计

- **base64**：RFC 4648 的标准向量；两种字母表；长度 0–64 逐个编解码往返；拒绝长度不对、`=` 在中间、非法字符、尾部空比特不为零。
- **der**：写读往返；长度在 127、128、255、256、65535、65536 边界的编码；`Integer` 的符号位；两种时间与现有解析器互逆。现有拒绝向量全部保留。
- **pem**：编解码往返；CRLF；错标签；非规范 base64；带说明文字；多块链文件。
- **cert**：
  - 现有证书解析向量原样可用。
  - 私钥已知答案（48 字节前缀）及各类拒绝。
  - 生成后自解析、`Matches`、根自签、根签中间。
  - 字节级比对：Go 生成器对固定模板输出期望 DER，C++ 输出必须逐字节相同。
  - 链：解析与构建往返；单张链与现有 R4/R5 向量等价；顺序颠倒、中间一张被篡改、顶端不是根签的都拒绝；空链和超过 16 张的拒绝。
- **config**：现有 JWT 向量里属于令牌外壳的（三段式、base64url、header、R2–R6、R8）经 `Jwt::Load` 结果不变；属于应用字段的（group、serial、config 的类型检查）改由测试用的 `IConfig` 实现覆盖；`Save` 后 `Load` 往返；`x5c` 两张证书的令牌；`Save` 在叶子与私钥不配时拒绝；`Save` 写入 `iat`、`exp`；`JsonConfig`。
- **实现时做一次交叉验证**：VM 上用 `openssl x509`、`openssl pkey` 读 C++ 产物，Go 用 `x509.ParseCertificate`、`jwt` 解析读 C++ 生成的令牌，并用 cert.hpp 读 `configpublish` 真实的根和中间证书、私钥。

## 15. 决定

已确认：

1. 证书库拆成多个头文件。
2. 第一版带 `NameFromCommonName` 和两个扩展构造器。
3. 证书链用 TLV 数组表示。
4. JWT 配置工具放 `cpp/utility/config.hpp`，配置定义成接口。

本稿新增，请过目：

5. 证书族多一个头文件 `base64.hpp`，PEM 与 JWT 共用同一份严格实现。
6. 错误码由抛出它的模块定义：`DerError` 归 der.hpp，`PemError` 归 pem.hpp。
7. 证书链的验证拆成 `VerifySignatures` 与 `CheckValidity`，分别对应 R4、R5。
8. 不再需要"过渡期链校验"：两端直接切换到 `Jwt::Load`，没有临时代码。
9. 规则编号 R1–R8 归 `cpl::config`，数值不变。

待确认：

- 本文档的存放位置（现为 `client/cpl/DESIGN_cert_config.md`）。
- `x5c` 放宽为 1–16 张是否接受，这是唯一的行为变化。
