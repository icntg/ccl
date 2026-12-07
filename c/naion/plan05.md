# Naion Curve448 — naion448 设计文档

> 状态：已实施（2026-12-06，提交 `5d75d06` 到 `6374292`，共 6 个）。验收没有通过：有 2 个问题需要修复，见附录 C。
> 日期：2026-12-06
> 已确定的事项：签名和密钥交换采用标准的 Ed448（RFC 8032）和 X448（RFC 7748）；CSM 协议引擎做成共用一份；Go 和 Python 的同步改造不纳入本次工作。
> 影响：本方案新增 `naion448.h` 和 `csm_core.h`，并且把 `naion.h` 中 CSM 的实现移到 `csm_core.h`。naion 的对外 API、线格式和测试向量都保持不变。
> 与 plan03（Layer 5）和 plan04（nonce 隐式化）的关系：见「十二」。

---

## 〇、背景与动机

### 0.1 2026 年 12 月的官方表态

2026 年 12 月，美国官方就传统公钥密码的风险发布了两份文件：

- 12 月 1 日，NSA 发布网络安全通告《Immediate Actions to Push Toward PQC》。通告要求各单位清点并移除“不在 CNSA 2.0 或 CNSA 1.0 之内的算法”，并且举例如下：DSA、“P-384 和 P-521 之外的椭圆曲线”、EdDSA、已弃用的 DH 组和配对密码。
- 12 月 2 日至 3 日，ONCD、NSA 和 CISA 发布联合声明。Amazon、Anthropic、Apple、Cloudflare、Google、Meta、Microsoft、OpenAI 和 Oracle 九家公司也发布联合声明，它们支持尽快迁移到 NIST 的后量子密码标准。

关于攻击本身，公开的渠道没有任何技术细节。Filippo Valsorda 根据通告的措辞推测，这次进展是针对约 256 位群的经典攻击。Bruce Schneier 在博客中写道，他从可靠来源得知 P-256 已被破解。Adam Back 等专家则公开表示怀疑。

来源说明：在编写本文件的网络上，NSA 的一手 PDF 无法访问。上面引用的通告措辞来自三篇相互独立的二手文章，它们引用的是同一句原文。

### 0.2 curve448 能解决什么，不能解决什么

| 关注点 | curve448 的效果 |
|---|---|
| 256 位曲线被新的经典攻击削弱 | curve448 的安全强度约为 224 位，它比 Curve25519 的 128 位多出 96 位的余量。 |
| 官方是否认可 Curve448 | Curve448 不在 NSA 的认可清单里，官方也没有对它表态。“更大的群是安全的”这一判断是从“P-384 仍然被认可”推导出来的，它属于合理推断，不属于官方保证。 |
| 曲线常数是否藏有后门 | Curve25519 和 Curve448 的常数都是公开透明的构造。目前没有证据表明 Curve25519 存在问题。 |
| 量子计算机 | curve448 不能抵抗量子计算机。量子算法可以破解所有这一类椭圆曲线。 |
| 实现层面的漏洞 | 结果取决于实现。libdecaf 按照常量时间的要求设计（程序的运算时间不随密钥的内容而变化），本方案原样保留它的算法结构。 |

### 0.3 本方案在整体安全规划中的位置

naion448 是一份成本较低的短期保险。长期方案是后量子算法，但是后量子密钥交换的单个字段就有 768～1568 字节，它无法放进 CSM 的 1024 字节 UDP 包，所以后量子方案需要重新设计握手流程。在现有的包预算内，curve448 是短期内唯一可以落地的加固方式。

## 一、目标与非目标

### 1.1 目标

1. 本方案新增库 `naion448`。它用 Ed448 和 X448 替换 naion 的 Ed25519 和 X25519，并且提供与 naion 同名的 CSM、CSM-CA、CSM-SESSION 接口。
2. CSM 协议引擎只保留一份实现。naion 和 naion448 通过各自的提供方（提供曲线运算的那一层代码）共用这个引擎。
3. naion 的对外 API、线格式和测试向量保持不变。
4. naion448 可以在 MinGW、MSVC（v141_xp）和 musl 三种工具链下编译，并且它可以在 Windows XP 和 Linux 上运行。

### 1.2 非目标

- Go（cgl）和 Python（cpl）实现的同步改造。
- naion448 的 C++ 封装。
- `cert.hpp`、`plugins.hpp`、`config.hpp` 的证书格式向 Ed448 的迁移。
- Decaf 签名、Decaf 点运算的通用接口、Ed448 的 prehash 变体和 context 变体。
- 后量子算法和混合密钥交换。
- 针对特定 CPU 的优化后端。
- 协议层面的其他改动，例如为不同用途的签名增加域分离标签。

### 1.3 已确定的事项与被否决的方案

| 事项 | 决定 | 理由 |
|---|---|---|
| 签名和密钥交换的算法 | 采用标准的 Ed448 和 X448。 | Go 和 Python 都有现成的库可以与标准算法互通，RFC 也提供官方测试向量。Decaf 是 libdecaf 自有的非标准方案，其他库基本不支持它。 |
| CSM 引擎 | 做成共用一份。 | 如果 naion448.h 复制一份 CSM 实现，那么以后修复一个安全漏洞时就需要改动两处代码。 |
| Go 和 Python 的改造 | 不纳入本次工作。 | 这一项由用户决定。在这两种实现同步之前，naion448 的包不能发给 Go 或 Python 节点。 |
| naion448 与 naion 的关系 | naion448 是新增的可选变体，它不替换 naion。 | 现有部署仍然依赖 naion，并且迁移期需要新旧两种变体同时存在。 |
| 编译期开关方案（否决） | 否决“用一个宏在 naion 内部切换曲线”的做法。 | 那种做法使一个程序无法同时使用两种变体，并且它使 naion 的线格式随编译选项而变化。 |
| 公共声明的方式 | 两个头文件各自手写公共声明，只有实现是共用的。 | 手写的声明清晰易读，并且 IDE 可以正常跳转。 |

## 二、libdecaf 的分析结论

### 2.1 基本信息

- libdecaf 的作者是 Mike Hamburg，它的许可证是 MIT 许可证，所以修改后的版本可以放进本仓库。
- ccl 的许可证是 GPLv3。MIT 许可证与 GPLv3 兼容，条件是保留原有的版权声明和许可声明。因此 `naion448.h` 的文件头必须带上 libdecaf 的 MIT 声明（Copyright (c) 2014-2017 Cryptography Research, Inc.）。
- 本方案以镜像仓库 `potatosalad/ed448goldilocks`（SourceForge 官方仓库的镜像）的分支 `features-20261025-v1.0.5` 为基准，提交号是 `a63abfb5ee16ec9a37ab40c302be70e7a5e576c0`。
- 该分支的变更记录包含以下与安全相关的修复：v1.0.1（2020 年 10 月）修复验签的可延展性问题；v1.0.2（2022 年 7 月）弃用“私钥和公钥分开传入”的签名接口；v1.0.4（2026 年 9 月）修复 RFC 7748 的公钥最高位掩码问题。
- 上游的 CMake 脚本在 MSVC 上只使用纯 32 位的域运算实现（`arch_32`）。

### 2.2 curve448 在 libdecaf 中的三套用法

| 用法 | 函数前缀 | 所属标准 | 本方案是否采用 |
|---|---|---|---|
| Decaf 签名 | `decaf_448_*` | 无（libdecaf 自有） | 不采用 |
| Ed448 签名 | `decaf_ed448_*` | RFC 8032 | 采用 |
| X448 密钥交换 | `decaf_x448` | RFC 7748 | 采用 |

### 2.3 源码形态与移植方式

libdecaf 的大部分 C 源码由 Python 生成器套用模板产出，并且它同时包含两条曲线和五种 CPU 架构的实现。因此本方案不直接拷贝源码。移植按照下面的步骤进行：

1. 实施者在开发时用上游的生成器生成 `ed448goldilocks` 曲线的具体代码。生成的结果提交到仓库，所以构建时不需要 Python。
2. 实施者删除与 RFC 8032 和 RFC 7748 无关的函数。附录 A 列出了保留的函数。
3. 实施者把剩余的函数改写成本仓库的代码风格，并且把它们合并到 `naion448.h` 中。

算法公式本身不做任何改动。正确性由 RFC 的官方测试向量、以及与上游库的差分测试来保证。

### 2.4 代码量

| 部分 | 上游行数 | 移植后的估计行数 |
|---|---|---|
| 域运算（`arch_32` 的 `f_impl`、`f_generic`、`f_arithmetic`、`f_field`） | 399 | 约 400 |
| 标量运算（`scalar.tmpl.c`） | 332 | 约 270 |
| 点运算和签名编码（`decaf.tmpl.c`，移植时只取需要的部分） | 1622 | 约 850 |
| Ed448 签名和验签（`eddsa.tmpl.c`） | 411 | 约 150 |
| SHAKE256（上游的 `shake.c`，不含 Keccak 置换本身） | 187 | 约 120 |
| 常量时间辅助函数（`word.h` 和 `constant_time.h`，移植时只取 32 位部分） | 664 | 约 80 |
| 预计算表（`decaf_tables.c`） | 354 | 约 354 |
| 合计 | | 约 2200 |

作为对照，`naion.h` 中 Ed25519、X25519 和 SHA-512 的实现一共约 1070 行，其中 SHA-512 约 210 行。

## 三、总体架构

### 3.1 分层

| 层 | naion（现状） | naion448（新增） |
|---|---|---|
| Layer 1 | XChaCha20、BLAKE2b、随机数 | 复用 naion.h |
| Layer 2 | XChaCha20-Poly1305 AEAD | 复用 naion.h |
| Layer 3 | Ed25519、X25519、CSM | Ed448、X448、CSM |
| Layer 4 | CSM-CA | CSM-CA |
| Layer 5 | CSM-SESSION | CSM-SESSION |

Layer 3 到 Layer 5 的协议引擎是同一份代码（`csm_core.h`）。两种变体各自向引擎提供曲线运算。

`naion448.h` 包含 `naion.h`，并且它只使用 `naion.h` 第 1、2 层的公开接口：AEAD 加密和解密、`naion_memzero`、随机数提供方和 `naion_init`。如果程序不需要 Ed25519，那么它可以在包含 `naion448.h` 之前定义 `NAION_LAYER_CSM=0`，这样 Ed25519 的代码不会被编译进来。

### 3.2 文件结构

| 文件 | 动作 | 内容 |
|---|---|---|
| `c/naion/csm_core.h` | 新增 | CSM 协议引擎的实现。`naion.h` 和 `naion448.h` 各包含它一次。 |
| `c/naion/naion448.h` | 新增 | naion448 的公共 API，以及 Ed448、X448、SHAKE256 的实现。 |
| `c/naion/naion.h` | 修改 | CSM、CSM-CA、CSM-SESSION 的实现区（当前是第 5047～6521 行）移到 `csm_core.h`。公共部分不变。 |
| `c/ccl.h`、`c/ccl.c` | 修改 | 登记 naion448：`ccl.h` 包含 `naion/naion448.h`，`ccl.c` 定义 `NAION448_IMPLEMENTATION`。 |
| `c/test/test_naion448.c` | 新增 | naion448 的单元测试（cutest）。 |
| `c/test/entry.c`、`c/CMakeLists.txt` | 修改 | 把新的测试套件加入 `ccl_test`。 |
| `c/naion/PROTOCOL.md` | 修改 | 新增“curve448 变体”一节。 |
| `c/naion/CLAUDE.md`、`BUILD.md`、`README.md` | 修改 | 同步模块表和测试清单。 |

### 3.3 两种变体的共存

`ccl.h` 同时包含 `naion.h` 和 `naion448.h`，所以使用 C 层的程序可以同时调用两种变体。naion448 的全部符号都带有 `naion448_` 前缀，因此两种变体不会发生符号冲突。

## 四、CSM 协议引擎（csm_core.h）

### 4.1 引擎的边界

`csm_core.h` 只包含实现，它不包含公共声明。两个头文件各自保留手写的结构体定义和函数原型。

`csm_core.h` 不能单独被包含。提供方头文件必须在实现区里先定义 4.2 节列出的宏，然后包含它，最后取消这些宏的定义。`csm_core.h` 不使用包含保护。如果同一个提供方包含它两次，那么编译器会因为重定义而报错。

引擎里的每一个符号（包括静态函数）都必须经过前缀宏生成。只有这样，同一个编译单元里的两次包含才不会发生重定义。

### 4.2 提供方接口

引擎使用四个前缀宏。下面的名称是拟定名称，实施时可以微调：

```c
/* The provider defines these macros before it includes csm_core.h. */
#define NAION_CSM_SYM(x)    naion_csm_##x        /* public functions and struct types */
#define NAION_CSM_CONST(x)  NAION_CSM_##x        /* enum constants and public size macros */
#define NAION_CSM_PROV(x)   naion_csm_prov_##x   /* provider functions */
#define NAION_CSM_LEVEL     5                    /* 3: CSM; 4: + CSM-CA; 5: + CSM-SESSION */
```

naion448 提供方把前三个宏分别展开为 `naion448_csm_##x`、`NAION448_CSM_##x` 和 `naion448_csm_prov_##x`，它的 `NAION_CSM_LEVEL` 固定为 5。

提供方必须定义的尺寸宏：

| 宏 | naion | naion448 |
|---|---|---|
| `NAION_CSM_PROV_SEED_BYTES` | 32 | 32 |
| `NAION_CSM_PROV_SIGN_PK_BYTES` | 32 | 57 |
| `NAION_CSM_PROV_SIGN_SK_BYTES` | 64 | 57 |
| `NAION_CSM_PROV_SIGN_BYTES` | 64 | 114 |
| `NAION_CSM_PROV_X_PK_BYTES` | 32 | 56 |
| `NAION_CSM_PROV_X_SK_BYTES` | 32 | 56 |

提供方必须实现的函数。每个函数在成功时返回 0，在失败时返回非 0：

| 函数 | 含义 | naion 的实现 | naion448 的实现 |
|---|---|---|---|
| `seed_keypair(pk, sk, seed)` | 由身份种子生成密钥对 | `naion_sign_ed25519_seed_keypair` | `naion448_sign_keypair` |
| `sign_detached(sig, msg, len, sk)` | 产生分离签名 | `naion_sign_ed25519_detached` | `naion448_sign` |
| `verify_detached(sig, msg, len, pk)` | 验证分离签名 | `naion_sign_ed25519_verify_detached` | `naion448_sign_verify` |
| `pk_to_x(xpk, pk)` | 把身份公钥转换为密钥交换公钥 | `naion_sign_ed25519_pk_to_curve25519` | `naion448_sign_pk_to_x448` |
| `sk_to_x(xsk, sk)` | 把身份私钥转换为密钥交换私钥 | `naion_sign_ed25519_sk_to_curve25519` | `naion448_sign_sk_to_x448` |
| `x_keypair(xpk, xsk)` | 生成一次性的密钥交换密钥对 | `naion_box_keypair` | `naion448_x448_keypair` |
| `x_shared(shared, xsk, xpk)` | 计算共享密钥 | `naion_scalarmult_curve25519` | `naion448_x448` |
| `packet_kdf(ekey, nonce, shared, xpk)` | 由数据包的共享密钥导出 AEAD 密钥和 nonce | 两次 `hchacha20` 调用，与现状相同 | SHAKE256，见 6.3 |
| `session_kdf(key, shared, client_xpk, server_xpk)` | 由会话的共享密钥导出 AEAD 密钥 | `hchacha20`，与现状的 `beforenm` 相同 | SHAKE256，见 6.3 |

对称层的接口不随曲线变化，所以引擎直接调用 `naion.h` 的公开函数 `naion_aead_xchacha20poly1305_ietf_encrypt_detached`、`naion_aead_xchacha20poly1305_ietf_decrypt_detached` 和 `naion_memzero`。AEAD 密钥（32 字节）、MAC（16 字节）和 nonce（24 字节）的尺寸也属于对称层，引擎直接取 `naion.h` 的常量。

### 4.3 naion.h 的改动

1. `naion.h` 在 Layer 3 的实现区里新增 4.2 节的 9 个提供方函数。它们都是对现有原语的薄封装。
2. CSM、CSM-CA、CSM-SESSION 的实现区移到 `csm_core.h`。移动时的改动只有三类：
   - 符号名改为经过前缀宏生成；
   - 对原语的直接调用改为对提供方函数的调用；
   - 会话层和 CA 握手里 6 处直接调用 Ed25519 签名或验签的地方，改为调用引擎内部的 `internal_sign` 和 `internal_verify`。
3. `naion.h` 根据它自己的分层开关（`NAION_LAYER_CSM`、`NAION_LAYER_CSM_CA`、`NAION_LAYER_CSM_SESSION`）计算出 `NAION_CSM_LEVEL`，然后在原来的位置包含 `csm_core.h`。naion 的分层开关因此保持有效。

naion 提供方的 `packet_kdf`、`session_kdf` 和 `x_shared` 必须与现有代码的计算过程逐步相同，这样 naion 的线格式和测试向量才能逐字节不变。特别是 `x_shared` 不加入全零检查，因为这个检查会改变 naion 的行为。

### 4.4 naion448.h 的声明方式

`naion448.h` 的公共部分手写以下内容。它们的名称、参数顺序和语义都与 naion 的对应项相同，只有前缀和尺寸不同：

- 错误码枚举 `NAION448_CSM_OK` 和 `NAION448_CSM_ERR_*`。它们的取值与 naion 的对应项相同。
- 尺寸宏，例如 `NAION448_CSM_PACKET_OVERHEAD_EX` 和 `NAION448_CSM_CA_CERT_BYTES`。
- 六个结构体：`naion448_csm_client`、`naion448_csm_server`、`naion448_csm_ca_client`、`naion448_csm_ca_server`、`naion448_csm_sess_client`、`naion448_csm_sess_server`。
- CSM、CSM-CA、CSM-SESSION 的全部公共函数原型。

六个结构体的字段名与 naion 的对应结构体相同，只有数组尺寸不同。字段名保持不变是共用引擎的前提，因为引擎通过字段名访问结构体。`ed_seed`、`ed_public_key` 这些字段名对 Ed448 同样适用，因为 Ed448 属于 EdDSA 签名体系。

naion448 的结构体与引擎的期望不一致时，编译器会报错。公共原型与引擎里的定义不一致时，调用方在链接时会报错。单元测试会调用每一个公共函数，所以这类错误在测试阶段就会暴露。

## 五、naion448 的原语

### 5.1 公共 API

```c
#define naion448_SEEDBYTES              32U
#define naion448_sign_PUBLICKEYBYTES    57U
#define naion448_sign_SECRETKEYBYTES    57U
#define naion448_sign_BYTES             114U
#define naion448_x448_PUBLICKEYBYTES    56U
#define naion448_x448_SECRETKEYBYTES    56U

typedef struct naion448_sign_keypair {
    uint8_t public_key[naion448_sign_PUBLICKEYBYTES];
    uint8_t secret_key[naion448_sign_SECRETKEYBYTES];
} naion448_sign_keypair;

int32_t naion448_sign_keypair(naion448_sign_keypair *kp, const uint8_t seed[naion448_SEEDBYTES]);
int32_t naion448_sign(uint8_t sig[naion448_sign_BYTES], const naion448_sign_keypair *kp,
                      const uint8_t *msg, size_t len);
int32_t naion448_sign_verify(const uint8_t sig[naion448_sign_BYTES],
                             const uint8_t pk[naion448_sign_PUBLICKEYBYTES],
                             const uint8_t *msg, size_t len);
int32_t naion448_sign_pk_to_x448(uint8_t xpk[naion448_x448_PUBLICKEYBYTES],
                                 const uint8_t pk[naion448_sign_PUBLICKEYBYTES]);
int32_t naion448_sign_sk_to_x448(uint8_t xsk[naion448_x448_SECRETKEYBYTES],
                                 const uint8_t sk[naion448_sign_SECRETKEYBYTES]);
int32_t naion448_x448_keypair(uint8_t xpk[naion448_x448_PUBLICKEYBYTES],
                              uint8_t xsk[naion448_x448_SECRETKEYBYTES]);
int32_t naion448_x448(uint8_t shared[naion448_x448_PUBLICKEYBYTES],
                      const uint8_t xsk[naion448_x448_SECRETKEYBYTES],
                      const uint8_t xpk[naion448_x448_PUBLICKEYBYTES]);
int32_t naion448_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
```

输出参数排在输入参数之前，这与本仓库的约定一致。CSM、CSM-CA 和 CSM-SESSION 的函数与 naion 的对应函数只有前缀不同（前缀是 `naion448_csm_`），它们的参数和语义都相同。

### 5.2 返回值

原语的返回值遵循本仓库的约定：

| 常量 | 值 | 类别 | 含义 |
|---|---|---|---|
| `NAION448_OK` | 0 | 无异常 | 成功 |
| `NAION448_ERR_VERIFY` | 1 | 业务异常 | 签名无效 |
| `NAION448_ERR_INVALID_KEY` | 2 | 业务异常 | 对方的公钥不是合法的曲线点，或者共享密钥为全零 |
| `NAION448_ERR_INVALID_ARGUMENT` | −1 | 系统异常 | 参数是空指针 |
| `NAION448_ERR_RANDOM_PROVIDER` | −2 | 系统异常 | 随机数提供方不可用 |
| `NAION448_ERR_CRYPTO` | −3 | 系统异常 | 内部运算失败 |

CSM 层的错误码沿用 naion 的名称和取值，这样共用的引擎不需要区分两套错误码。

### 5.3 密钥派生

- 身份种子保持 32 字节，它与 naion 相同。Ed448 私钥（57 字节）是 `SHAKE256(seed)` 的前 57 字节。
- 签名和密钥交换共用同一个身份。X448 私钥是 `SHAKE256(Ed448 私钥)` 的前 56 字节。X448 公钥由 Ed448 公钥的 y 坐标经过有理映射得到：`u = y² · (1 − d·y²) / (1 − y²)`，其中 d = −39081。这两个转换公式都来自 libdecaf。
- `naion448_sign_pk_to_x448` 在转换之前先验证 Ed448 公钥。如果公钥不是规范编码，或者它不对应曲线上的点，那么函数返回 `NAION448_ERR_INVALID_KEY`。libdecaf 的转换函数不做这项验证，本方案补上了它。

已知取舍：按照上面的派生方式，Ed448 的签名标量和 X448 的密钥交换标量是同一个整数。naion 现有的 Ed25519→X25519 转换也是这种情况。目前没有已知的攻击可以从 Ed448 签名中恢复标量。这一取舍换来的是每个身份只需要传输一个 57 字节的公钥。

### 5.4 Ed448 签名

- 签名和验签按照 RFC 8032 实现。dom4 取固定的形式：`"SigEd448" || 0x00 || 0x00`，也就是没有 prehash，也没有 context。
- 签名是确定性的。同一个密钥对同一条消息总是产生同一个签名。
- 签名函数只接受密钥对结构。它不接受分开传入的私钥和公钥，所以调用方不可能把公钥配错。
- 验签采用严格模式，它包含下面三项检查：
  1. 签名的 S 部分必须小于群阶 L，否则拒绝。
  2. 公钥 A 和点 R 必须是规范编码的曲线点，否则拒绝。
  3. 引擎直接检查等式 `[S]B = R + [k]A`。RFC 8032 允许用这个等式代替乘以余因子的等式。这个检查比 RFC 的默认检查更严格，并且它接受所有诚实生成的签名。
- 验签的运算对象全部是公开数据，所以验签路径可以使用非常量时间的算法（上游的 wNAF 算法）。

### 5.5 X448 密钥交换

- 本方案采用 RFC 7748 的蒙哥马利梯子，基点是 u = 5，曲线参数 A 是 156326。标量的处理方式与 RFC 相同：清除最低两位，并且置位第 447 位。
- 对方的 u 坐标可以是非规范值（不小于 p 的值）。函数按照 RFC 的要求把它当作模 p 之后的值来处理。
- 共享密钥为全零时，函数返回 `NAION448_ERR_INVALID_KEY`。
- 生成 X448 公钥时，函数直接对基点使用梯子算法。libdecaf 另外提供一种借助 Edwards 曲线和预计算表来生成公钥的函数（`decaf_x448_derive_public_key`）。本方案不移植它，因为这个函数不能用于计算对方的公钥，并且梯子算法更简单。

### 5.6 SHAKE256

- 实现包含 Keccak-f[1600] 置换和海绵结构。码率是 136 字节，填充规则遵循 FIPS 202。
- 公共接口只有一次性函数 `naion448_shake256`。签名和验签在内部使用流式接口。
- SHAKE256 同时服务于三个用途：Ed448 本身、CSM 的密钥派生、身份私钥的扩展。

### 5.7 域运算后端和预计算表

- 本方案只移植 `arch_32`。它使用 16 个 28 位的肢体，乘法只用 32×32→64 的整数乘法。它在所有目标平台上都能编译，并且它不依赖字节序。
- 预计算表从上游的 `decaf_tables.c` 原样复制。它包含基点的 comb 表（240 个域元素）和 wNAF 表（96 个域元素），二进制大小约 22 KB。表中的数据与字节序无关。
- 上游的 `gf_sqr` 直接调用 `gf_mul`。本方案保持这个做法。

### 5.8 常量时间和清零

- 所有依赖私钥的运算都来自 libdecaf，它们包括 Ed448 签名、X448 梯子、标量乘法和预计算表的查表。这些运算的分支和访存位置不依赖私钥的值。移植时不改变这些函数的控制流程。
- 移植时不对涉及私钥的代码做优化。例如，实施者不能把常量时间的选择改成普通分支。
- 涉及私钥的栈上临时变量在所有退出路径上都被清零。公共函数按照本仓库的 `goto __ERROR__` / `__FREE__` 结构组织清零逻辑。
- 移植时删除上游的 `abort()` 调用，并且删除那些调用了已删除函数的 `assert()`。

## 六、线格式和大小预算

### 6.1 不变的规则

下面的内容都与 PROTOCOL.md 现有的规定相同：

- 包布局和方向性明文布局；
- 签名的覆盖范围，以及 AAD 的取值；
- nonce 模式的语义；
- 接收方的校验规则；
- CA 握手流程和 SESSION 握手流程。

### 6.2 尺寸变化

| 项目（字节） | naion | naion448 | 变化 |
|---|---|---|---|
| 签名 | 64 | 114 | +50 |
| 一次性 X 公钥 | 32 | 56 | +24 |
| 身份公钥 | 32 | 57 | +25 |
| 固定开销（派生 nonce / 随机 nonce） | 112 / 136 | 186 / 210 | +74 |
| 最小包长，客户端→服务端（派生 / 随机） | 144 / 168 | 243 / 267 | +99 |
| 客户端→服务端最大载荷（派生 / 随机） | 880 / 856 | 781 / 757 | −99 |
| 服务端→客户端最大载荷（派生 / 随机） | 912 / 888 | 838 / 814 | −74 |
| CA 证书 | 96 | 171 | +75 |
| SESSION 握手（client_hello / server_response） | 128 / 192 | 227 / 341 | +99 / +149 |
| SESSION 每包开销 / 最大载荷 | 104 / 920 | 154 / 870 | +50 |

所有消息都在 1024 字节以内。

### 6.3 密钥派生函数

X448 的共享密钥是 56 字节，而 naion 现有的 HChaCha20 派生只接受 32 字节的密钥。因此 naion448 的密钥派生改用 SHAKE256。

数据包（Layer 3 和 Layer 4）：

```text
kdf_out[56] = SHAKE256("naion448.csm.kdf" || shared[56] || xpk[56])
ekey  = kdf_out[0 .. 32)
nonce = kdf_out[32 .. 56)
```

`shared` 是本包的 X448 共享密钥。`xpk` 是本包的一次性 X448 公钥，它与 AEAD 的 AAD 是同一个值。在随机 nonce 模式下，nonce 取自随机数并且随包传输，`ekey` 的计算方式不变。

会话（Layer 5）：

```text
aead_key[32] = SHAKE256("naion448.csm.sess.kdf" || shared[56] || client_xpk[56] || server_xpk[56])[0 .. 32)
```

`client_xpk` 和 `server_xpk` 是握手双方的会话 X448 公钥。它们的顺序固定为客户端在前，所以双方计算出相同的结果。

把公钥纳入派生输入是一种低成本的加固。派生密钥因此除了依赖共享密钥之外，还依赖包里的公钥字段。这种做法与其他协议（例如 Noise）的通行做法一致。

### 6.4 测试向量

- PROTOCOL.md 现有的测试向量继续属于 naion。
- 第 3 步用 C 实现生成一组 naion448 的向量，并且把它们写入 PROTOCOL.md 的“curve448 变体”一节。输入规则与现有向量相同：Client 种子是 0x01×32，Server 种子是 0x02×32，随机数提供方每次填充 0x5A，载荷是 16 字节的递增序列。
- 在 Go 和 Python 的实现同步之前，文档明确标注“这组向量目前只有 C 实现可以复现”。

## 七、简化清单

| 来源 | 移除的内容 | 理由 |
|---|---|---|
| libdecaf | Curve25519 的全部代码 | naion 已经提供 Ed25519 和 X25519。 |
| libdecaf | Decaf 点运算的通用接口：点的编码和解码、Elligator 隐写、哈希到曲线、运行时生成预计算表、通用的可变基点标量乘法、双标量乘法的其他变体 | CSM 不需要这些接口。 |
| libdecaf | 四种带 SIMD 或汇编的架构实现（`arch_x86_64`、`arch_ref64`、`arch_arm_32`、`arch_neon`） | 纯 32 位实现在所有平台上都能编译。 |
| libdecaf | Python 生成器、CMake、C++ 封装、SHA-512、`spongerng` | 构建时不需要它们。 |
| naion | libsodium 兼容接口：`naion_box_*`、`naion_kx_*`、匿名密封、XSalsa20、运行时切换开关、兼容别名 | CSM 只用到 AEAD，这些接口属于兼容层。 |
| libdecaf | Ed448 的 prehash 变体和 context 变体 | CSM 的消息不超过 1024 字节，并且协议不使用 context。 |

## 八、测试计划

### 8.1 原语（test_naion448.c）

| 测试组 | 内容 |
|---|---|
| SHAKE256 | NIST 发布的 SHAKE256 已知答案测试向量（来源是 NIST CAVP 的 Secure Hashing 页面）。分段输入与一次性输入的结果必须相同。输出长度取 1、135、136、137 和 512 字节。 |
| Ed448 已知向量 | RFC 8032 第 7.4 节中不带 context 的向量。这些向量的消息长度分别是 0、1、11、12、13、64、256 和 1023 字节。 |
| Ed448 负面用例 | 篡改签名或消息的任意一个字节后，验签必须失败。S 不小于 L 时，验签必须拒绝。公钥或 R 点不是规范编码时，验签必须拒绝。公钥不对应曲线上的点时，验签必须拒绝。使用错误的公钥时，验签必须失败。 |
| Ed448 确定性 | 同一个密钥对同一条消息签名的结果必须相同。 |
| X448 已知向量 | RFC 7748 第 5.2 节的两个向量和迭代向量，以及第 6.2 节的密钥协商向量。迭代向量在 1 次和 1000 次迭代之后的检查点必须一致。1000000 次迭代的检查点耗时很长，所以它只在手动验证时运行。 |
| X448 负面用例 | 对方的 u 坐标是非规范值时，结果必须与规范值的结果相同。对方的公钥使共享密钥为全零时，函数必须返回 `NAION448_ERR_INVALID_KEY`。 |
| 密钥转换的一致性 | 对 1000 组随机种子，下面两个值必须相等：由 `naion448_sign_sk_to_x448` 得到的私钥对基点求出的 X448 公钥，以及 `naion448_sign_pk_to_x448` 的输出。 |
| 密钥转换的负面用例 | Ed448 公钥不是规范编码，或者它不对应曲线上的点时，`naion448_sign_pk_to_x448` 必须返回 `NAION448_ERR_INVALID_KEY`。 |
| 参数检查 | 空指针必须返回 `NAION448_ERR_INVALID_ARGUMENT`。随机数提供方不可用时，`naion448_x448_keypair` 必须返回 `NAION448_ERR_RANDOM_PROVIDER`。 |
| 差分测试 | 对 1000 组随机的种子、消息、标量和公钥，比较本实现与上游 libdecaf 的输出。比较的对象是 Ed448 公钥、签名、验签结果、X448 结果和两种密钥转换。差分测试的程序放在临时目录里，它不提交到仓库。 |

### 8.2 CSM

- CSM 的测试与现有 CSM 测试的覆盖范围一一对应。它们包括创建、往返、空载荷、篡改每一个字节、截断、重放、nonce 模式不匹配和 UDP 预算边界。
- CA 握手的测试包括证书长度、错误的 CA 公钥和被篡改的证书。
- SESSION 的测试包括握手往返、错误的握手顺序、握手完成之前发起的加密请求和重放。
- 负面用例包括对方的身份公钥不是合法的 Ed448 点，以及随机数提供方不可用时加密函数返回错误而不是发出包。
- 共存测试检查两件事：同一个进程里 naion 和 naion448 的 CSM 同时工作，并且它们互不干扰。
- 互斥测试检查两件事：naion 的客户端无法解开 naion448 的包，反过来也一样。

### 8.3 工具链和目标机器

| 环境 | 方法 | 检查内容 |
|---|---|---|
| MinGW gcc | BUILD.md 第 2 节的命令 | 编译无警告。`ccl_test`、`naion_test` 和 `cpl_test` 全部通过。 |
| MSVC v141_xp（x86） | `build_cl.bat` | 编译无警告。全部测试通过。 |
| musl（Alpine 容器） | BUILD.md 第 3 节的命令 | 静态链接的测试程序全部通过。 |
| Windows XP（10.0.0.37） | 复制 `ccl_test.exe` 之后运行 | 测试通过。 |
| Linux（10.0.0.35） | 复制 musl 静态程序之后运行 | 测试通过。 |

### 8.4 性能和栈占用

- 第 0 步记录基线数字。第 3 步在同样的环境下记录 naion448 的数字，并且把它们与 naion 的数字对照。
- 实施者用 `-fstack-usage`（GCC）测量验签和签名路径的最大栈占用。完成标准是不超过 32 KB。

## 九、实施步骤和完成标准

| 步骤 | 内容 | 完成标准 |
|---|---|---|
| 0. 验证基线 | 在临时目录里构建上游 libdecaf，运行它的测试，并且测量性能 | 两种编译器都构建成功，测试通过，基线数字记录在附录 B。 |
| 1. 抽出 CSM 引擎 | 按 4.3 修改 `naion.h`，新增 `csm_core.h` | naion 的对外 API 不变，现有测试和跨语言向量逐字节不变。 |
| 2. 移植 448 原语 | 按 2.3 和附录 A 完成 `naion448.h` 的原语部分 | 8.1 的测试全部通过，差分测试全部一致。 |
| 3. 接入 CSM | 用 naion448 的提供方实例化引擎，并且登记到构建系统和文档 | 8.2 和 8.3 的测试全部通过，8.4 的数字有记录。 |
| 4. 清理 | 删除临时目录，补全实施记录 | 仓库里没有残留的临时文件。 |

### 9.1 第 0 步的细节

- 构建时强制使用 `arch_32`，因为上游的 CMake 在 x86_64 上默认选择 `arch_x86_64`。
- 测量的对象是 Ed448 签名、Ed448 验签和 X448。同一个进程里也测量 naion 的 Ed25519 签名、Ed25519 验签和 X25519，作为对照。
- 这一步会运行下载的第三方代码，所以它只能在用户同意之后执行。它不改动仓库里任何受跟踪的文件。

### 9.2 第 1 步的细节

- 这一步的改动单独成一个提交，便于审查和回退。
- `git diff` 不涉及 `naion.h` 的公共声明区。
- 回归的门槛是：`naion_test` 的 166 个测试、`ccl_test` 和 `cpl_test` 全部通过。`test_csm_cross_language_vectors` 覆盖了跨语言向量。

### 9.3 第 2 步的细节

- 生成的代码只存在于临时目录里。进入仓库的只有 `naion448.h`。
- 实施者运行上游的 `decaf_tables` 目标重新生成预计算表，并且把它与仓库里的表逐字节比较。
- 完成标准还包括：MinGW 和 MSVC 编译时都没有警告。

### 9.4 第 3 步的细节

- `naion448.h` 在实现区定义提供方宏，然后包含 `csm_core.h`。
- 实施者登记 `ccl.h`、`ccl.c` 和 `c/CMakeLists.txt`，并且新增 `c/test/test_naion448.c`。
- 实施者生成测试向量，并且把它们写入 PROTOCOL.md。
- 实施者同步 CLAUDE.md、BUILD.md、README.md 和 `ccl.h` 文件头的注释。

## 十、风险和对策

| 风险 | 影响 | 对策 |
|---|---|---|
| 448 位的运算在 32 位目标机器上过慢 | 每个包的签名、验签和密钥交换耗时增加 | 第 0 步先实测。暂定的门槛是：最慢的目标机器上单次验签不超过 20 ms。如果超过门槛，那么实施者必须停下来与用户商量。可选的提速手段是补上专用的平方函数 `gf_sqr`。 |
| 验签路径的栈占用偏大 | 在小栈线程上验签时可能发生栈溢出 | 用 `-fstack-usage` 测量。如果超过 32 KB，那么把 wNAF 的预计算表改为由调用方提供缓冲区。 |
| 重构 `naion.h` 引入回归 | 现有的 naion 用户受影响 | 重构与新增功能分开提交。现有的 166 个测试和跨语言向量作为回归门槛。 |
| 新旧节点的包互相无法识别 | 迁移期间的配置错误导致通信失败 | 两种包的长度区间有重叠，所以不能靠长度区分。迁移时使用不同的端口，或者由应用层的版本号区分。 |
| 载荷上限变小 | 接近旧上限的应用载荷放不进一个包 | 应用层需要确认客户端→服务端的单包载荷不超过 781 字节。 |
| Go 和 Python 的实现尚未同步 | 这两种实现无法解开 naion448 的包 | PROTOCOL.md 明确标注这一点。在同步完成之前，naion448 不能用在需要与这两种实现互通的节点上。 |
| “Curve448 是安全的”只是推断 | 安全预期可能落空 | 文档如实写明这一判断的来源和性质。长期方案仍然是后量子算法。 |
| 移植时破坏常量时间性质 | 私钥可能通过时间侧信道泄露 | 原样保留上游的控制流程。代码审查时逐个核对涉及私钥的分支和访存。后续可以用专门的工具做一次检查。 |
| MSVC（v141_xp）的 C 方言差异 | 编译失败 | 代码保持纯 C，不使用 `__attribute__` 等编译器扩展。第 0 步和第 2 步都在 MSVC 上验证。 |

## 十一、影响面和需要同步的文档

### 11.1 对应用层的影响

- 客户端→服务端的单包载荷上限从 880 字节降到 781 字节（派生 nonce 模式）。
- 新旧两种变体的包互不兼容。应用层需要选择变体，并且在迁移期区分两种节点。

### 11.2 对 C++ 层的影响

- `cpp/naion/naion.hpp` 全部通过宏取得尺寸。它继续封装 naion，所以它不受影响。
- `cpp/naion/cert.hpp` 把公钥尺寸（32）和签名尺寸（64）写死，并且它检查 Ed25519 的 OID。`cpp/plugins.hpp` 和 `cpp/utility/config.hpp` 直接调用 `naion_sign_ed25519_verify_detached`。本期不改动这三个文件。

### 11.3 对 Go 和 Python 实现的影响

Go 和 Python 的改造不纳入本次工作。为了给后续工作留下依据，这里记录已经核实的事实：

- Go 的标准库 `crypto/ecdh` 只支持 P-256、P-384、P-521 和 X25519，并且 Go 的标准库没有 Ed448。Go 需要引入 Cloudflare 的 CIRCL（`sign/ed448` 和 `dh/x448`）。
- Python 现在使用的 PyNaCl 不支持 Ed448 和 X448。Python 需要换成 `cryptography`（Ed448 从 2.6 版开始支持，X448 从 2.5 版开始支持）。
- 两种语言都需要手写 5.3 的公钥转换公式和 6.3 的密钥派生。

### 11.4 需要同步的文档

| 文档 | 需要同步的内容 |
|---|---|
| `c/naion/PROTOCOL.md` | 新增“curve448 变体”一节，内容包括算法、尺寸表、密钥派生函数和测试向量。 |
| `c/naion/CLAUDE.md` | 模块表增加 naion448。架构说明增加“CSM 引擎共用”和 Layer 5。 |
| `BUILD.md` | 测试清单增加 `test_naion448.c`。 |
| `README.md` | C 层的说明增加 naion448。 |
| `c/ccl.h` | 文件头的清单增加 `naion/naion448.h`。 |

## 十二、与 plan03 和 plan04 的关系

- plan03（Layer 5，CSM-SESSION）的实现属于引擎的一部分，所以 naion448 自动获得 SESSION 层。
- plan04（nonce 隐式化，状态是未实现）如果以后实施，它的改动应该落在 `csm_core.h` 里，这样两种变体同时受益。plan04 的线格式变化对两种变体都是破坏性变更，所以它的编译期开关在两种变体里都需要存在。

## 十三、后续工作（不在本次范围内）

1. Go 和 Python 实现的同步改造，依据见 11.3。
2. naion448 的 C++ 封装 `cpp/naion/naion448.hpp`。有调用方需求时再做。
3. 证书格式支持 Ed448（OID 是 1.3.101.113，定义在 RFC 8410）。
4. 常量时间的辅助检查，例如 valgrind 插件或 dudect 类的工具。
5. 64 位平台的优化域运算后端。性能成为瓶颈时再做。
6. 后量子混合握手方案的可行性研究。

## 十四、参考

- libdecaf：[SourceForge 项目页](https://sourceforge.net/projects/ed448goldilocks)；[镜像仓库](https://github.com/potatosalad/ed448goldilocks)的分支 `features-20261025-v1.0.5`，提交 `a63abfb5ee16ec9a37ab40c302be70e7a5e576c0`。
- Decaf 论文：[Decaf: Eliminating cofactors through point compression](https://eprint.iacr.org/2015/673)。
- [RFC 7748](https://www.rfc-editor.org/info/rfc7748)：X25519 和 X448。
- [RFC 8032](https://www.rfc-editor.org/info/rfc8032)：Ed25519 和 Ed448。
- [RFC 8410](https://www.rfc-editor.org/info/rfc8410)：Ed448 和 X448 的算法标识符。
- FIPS 202：SHA-3 标准和 SHAKE 函数。
- SHAKE256 的测试向量：[NIST CAVP 的 Secure Hashing 页面](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)。
- NSA 通告（本网络无法直接访问）：[CSA: Immediate Actions to Push Toward PQC](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)；[NSA 新闻稿](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation)；[三方联合声明](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and)。
- [九家公司的联合声明](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)。
- 二手分析：[Filippo Valsorda](https://words.filippo.io/nsa-advisory)；[Bruce Schneier](https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html)；[Cloudflare](https://blog.cloudflare.com/pq-is-still-safe)。
- 跨语言库：[CIRCL sign/ed448](https://pkg.go.dev/github.com/cloudflare/circl/sign/ed448)；[CIRCL dh/x448](https://pkg.go.dev/github.com/cloudflare/circl/dh/x448)；[cryptography Ed448](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed448/)；[cryptography X448](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x448/)。

## 附录 A：从 libdecaf 移植的函数清单

下面的清单以提交 `a63abfb` 的模板文件为准。清单里的函数名省略了上游的前缀宏。

这份清单是计划保留的集合。裁剪之后实际保留的集合以生成的具体代码为准，实施者在第 2 步完成后更新本附录。（附录 C.4 观察 4 补记：本附录最终没有更新，它是计划的清单。实际保留的函数以 `naion448.h` 为准；清单里的 `point_add`、`point_sub`、`point_negate`、`precompute_wnafs`、`sc_montsqr` 和 `point_base` 并不存在。）

| 部分 | 保留的函数 |
|---|---|
| 域运算（`f_field.tmpl.h`、`f_generic.tmpl.c`、`f_arithmetic.c`、`arch_32/f_impl.*`） | `gf_copy`、`gf_add_RAW`、`gf_sub_RAW`、`gf_bias`、`gf_weak_reduce`、`gf_strong_reduce`、`gf_add`、`gf_sub`、`gf_mul`、`gf_mulw_unsigned`、`gf_sqr`、`gf_isr`、`gf_eq`、`gf_lobit`、`gf_serialize`、`gf_deserialize`，以及常量 `MODULUS`、`ZERO`、`ONE` |
| 域运算辅助函数（`include/field.h`） | `gf_sqrn`、`gf_add_nr`、`gf_sub_nr`、`gf_mulw`、`gf_cond_neg`、`gf_cond_swap`、`gf_cond_sel` |
| 域运算辅助函数（`decaf.tmpl.c` 的开头部分） | `gf_invert`，以及常量 `point_identity` |
| 标量运算（`scalar.tmpl.c`） | `sc_subx`、`sc_montmul`、`sc_montsqr`、`scalar_decode_short`、`scalar_mul`、`scalar_add`、`scalar_sub`、`scalar_decode`、`scalar_decode_long`、`scalar_encode`、`scalar_halve`、`scalar_destroy`、`scalar_copy`，以及常量 `sc_p` 和 `MONTGOMERY_FACTOR` |
| 点运算（`decaf.tmpl.c`） | `point_add`、`point_sub`、`point_double`、`point_negate`、`point_eq`、`cond_neg_niels`、`pt_to_pniels`、`pniels_to_pt`、`niels_to_pt`、`add_niels_to_pt`、`sub_niels_from_pt`、`add_pniels_to_pt`、`sub_pniels_from_pt`、`constant_time_lookup_niels`、`precomputed_scalarmul`、`recode_wnaf`、`prepare_wnaf_table`、`precompute_wnafs`、`base_double_scalarmul_non_secret`、`point_destroy` |
| Ed448 编码（`decaf.tmpl.c`） | `point_mul_by_ratio_and_encode_like_eddsa`、`point_decode_like_eddsa_and_mul_by_ratio` |
| X448（`decaf.tmpl.c`） | `decaf_x448`（蒙哥马利梯子）、`decaf_ed448_convert_public_key_to_x448` |
| Ed448（`eddsa.tmpl.c`） | `clamp`、`hash_init_with_dom`、`decaf_ed448_sign_internal`、`decaf_ed448_verify`、`decaf_ed448_derive_public_key`、`decaf_ed448_convert_private_key_to_x448` |
| 预计算表（`decaf_tables.c`） | `point_base`、`precomputed_base_as_fe`、`precomputed_wnaf_as_fe` |
| SHAKE256（`shake.c` 和 Keccak 置换） | 只保留 SHAKE256 这一个实例，并且重写为简洁的可移植 C 代码 |

上游的版本要求在构建时运行生成器，而本方案只运行它一次，然后保存生成结果。

## 附录 B：实施记录

实施者已在 2026-12-06 完成全部四个步骤。

### B.1 第 0 步的基线数字

测量环境：Windows 主机，Intel Core Ultra 5 125U，MinGW-w64 gcc 16.2.0（`-O2`，x86-64）。上游 libdecaf 按 `arch_32` + `-DDECAF_WORD_BITS=32` 构建（见 B.2 第 1 条）。每个数字是 N=100 次的平均值；同一程序多次运行的波动约为 ±20%（笔记本功耗策略）。

最终配对测量（两个基准程序背靠背运行）：

| 操作 | 上游 libdecaf | naion448 移植（第 3 步） | naion 对照 |
|---|---|---|---|
| Ed448 签名（64 字节消息） | 97.8 µs | 153.9 µs | — |
| Ed448 验签（64 字节消息） | 465.5 µs | 507.6 µs | — |
| X448 | 394.5 µs | 449.4 µs | — |
| Ed25519 签名 | — | — | 2211.0 µs |
| Ed25519 验签 | — | — | 4247.8 µs |
| X25519 | — | — | 1172.6 µs |
| CSM c2s 加密+解密（64 字节载荷） | — | 2293.3 µs | 10183.7 µs |
| CSM s2c 加密+解密（64 字节载荷） | — | 2144.6 µs | 9591.4 µs |

结论：移植版的验签耗时约为上游的 1.09 倍，远优于 20 ms 的门槛；比 naion 的 Ed25519 验签快约 8 倍；CSM 往返约为 naion 的 1/5（naion 的 Ed25519 是其主要瓶颈）。

### B.2 实施过程中的决定

1. **统一 32 位字长。** 上游只支持“架构字长 = 平台字长”的配置。强制 `arch_32` 之后，x86-64 平台默认的 `DECAF_WORD_BITS=64` 与 32 位域肢体混用，标量乘法静默损坏（derive/sign 输出错误，verify 正常）。修复方法是 MinGW 构建显式加 `-DDECAF_WORD_BITS=32`；MSVC x86 原生 32 位无需处理。移植版按 32 位肢体自包含，不存在此问题。
2. **dom4 常量。** RFC 8032 的纯无 context 变体要求 `dom4 = "SigEd448" || 0x00 || 0x00`。上游用 `2 + word_is_zero(0) + word_is_zero(0)` 生成后两个字节，全 1 掩码截断到 `uint8_t` 恰好等于 0。移植版直接写 10 字节常量。
3. **测试向量的预期修正。** y=0 是 curve448 上合法的 4 阶点（编码合法，密钥转换拒绝；附录 C.4 观察 2 更正：原文误写 “2 阶点”，(x=1, y=0) 的两倍 (0, −1) 才是 2 阶点）；y=11 不在曲线上。最初的测试预期把这两条写反了（用 Python 验证时把分子符号写反），已按曲线上实际的点修正。
4. **`ERR_RANDOM_PROVIDER` 不可达。** `naion_get_random_provider` 永不返回 NULL（未设置时回退系统提供方），所以加密路径不会产生该错误。测试改为覆盖提供方的正常路径。
5. **类型改名。** 上游 `decaf_eddsa_448_keypair_t` 直译为 `naion448_sign_keypair` 会与同名函数冲突，类型改名为 `naion448_keypair`。
6. **上游测试的编译补丁（仅临时目录内）。** MinGW/MSVC 编译上游 C++ 测试需要 `_aligned_malloc` 替代 `posix_memalign`、`_CRT_RAND_S` 替代 `rand()`、补 `<algorithm>` 头。这些补丁只影响上游测试，不影响移植的代码。
7. **篡改测试的错误码预期。** 引擎的 server 解密是“先解密后验签”：签名区单字节翻转报 `ERR_VERIFY_FAILED`（-4），密文体翻转报 `ERR_CRYPTO`（-3）。同理，跨变体互斥测试中 naion 服务端解 naion448 包也报 -3 而非 -4。测试按实际语义断言“必须失败”。
8. **CA 客户端 `create` 只存储服务器公钥。** Ed448 点校验延迟到首次使用（`encrypt` 报 `ERR_CRYPTO`），与 naion 引擎的既有行为一致。
9. **测试向量增加 CA 种子。** 计划只规定了 Client/Server 两个种子；CA 证书和 SESSION 握手需要 CA 密钥，所以向量输入增加 `CA 种子 = 0x03×32`，已同步写入 PROTOCOL.md。
10. **musl 静态构建的既有失败。** `cpl_test` 的 11 个 `cpl::plugin::loader` 断言在完全静态的 musl 二进制上失败（`dlopen("libc.so")` 不可能成功）。用第 2 步提交（4d2c8ca）的基线源码复测，失败集合完全相同，证明这是与本次改动无关的环境限制。其余 250 个用例全部通过。
11. **MSVC v141_xp 的验证路径。** 仓库里的 `build_cl.bat` 和 BUILD.md 第 1 节指向另一台机器的 VS 路径。本机用 VS2022 BuildTools 等价复现：命令行构建用 `-vcvars_ver=14.16`（否则 v141 链接器与新版 CRT 库出现 `___guard_eh_cont_table` 未解析）；XP 构建用 VS 生成器 `-T v141_xp`（BUILD.md 第 4 节原样可用）。
12. **8.1 差分测试没有记录。**（附录 C.4 观察 3 补记）8.1 节的差分测试在临时目录里运行，比较了多少组、有没有差异都没有写进本附录；临时程序删除之后结果无法复查。BUILD.md 里相应的一句已经删去。

### B.3 工具链验证结果（8.3）

| 环境 | 版本 | 结果 |
|---|---|---|
| MinGW gcc | 16.2.0，x86-64，`-O2` | C 层编译无警告。`ccl_test` 31/31、`naion_test` 144/144、`cpl_test` SUCCESS。 |
| MSVC v141（命令行） | 14.16.27023，x86 | C 层编译无警告。`ccl_test` 31/31、`naion_test` 144/144、`cpl_test` SUCCESS（236 用例）。 |
| MSVC v141_xp（VS 生成器） | 同上，7.1A SDK，静态 CRT | 构建成功（仅 MSB8051 弃用提示），本机运行全部通过。 |
| musl（Alpine 容器） | gcc 15.2.0，全静态 | C 层零警告。`ccl_test` 31/31、`naion_test` 144/144、`cpl_test` 250/261（11 个 plugin dlopen 失败为既有限制，见 B.2 第 10 条）。 |
| Linux（10.0.0.35） | Debian 13，内核 6.12.118 | 静态 musl 二进制直接运行：`ccl_test` OK（31）、`naion_test` 144/144。 |
| Windows XP（10.0.0.37） | XP SP3（5.1.2600） | `build_xp` 产物运行：`ccl_test` OK（31）、`naion_test` 144/144。 |

### B.4 性能和栈占用（8.4）

性能数字见 B.1 的配对表。栈占用用 `gcc -O2 -fstack-usage`（x86-64）测量，按调用链求和取最深路径：

| 入口函数 | 最大栈占用 |
|---|---|
| `naion448_sign` | 2384 字节 |
| `naion448_sign_verify` | 6320 字节 |
| `naion448_x448` | 896 字节（附录 C.4 观察 5 更正：原记录是 576 字节；验收用同样的方法复测为 `naion448_x448` 48 + `n448_x448_ladder` 848 = 896 字节，结论不变） |
| `naion448_csm_client_encrypt` | 2912 字节 |
| `naion448_csm_server_decrypt` | 6816 字节 |
| `naion448_csm_sess_server_handshake` | 6592 字节 |

全部远低于 32 KB 的完成标准（最大约为门槛的 21%）。对照：`naion_csm_server_decrypt` 为 3248 字节。

### B.5 更正记录（2026-12-06，plan06 核实后发现）

核实验签语义时发现本计划的实现有两处偏差：

1. **第 5.4 节的规定与实现不一致。** 本计划规定引擎“直接检查等式 `[S]B = R + [k]A`”，`naion448.h` 的注释也写着 "Strict verification"。实际的实现照搬了上游路径：先把点经 4-isogeny 映射到内部曲线，再做精确比较。这个映射有 4 个元素的核，所以实际的等式等价于两边乘以余因子 4（RFC 8032 允许的形式）。对正常的密钥，两种等式接受完全相同的签名。
2. **B.2 第 3 条的记录不准确。** 该条写着“（y=0 是合法的 2 阶点，编码合法，密钥转换拒绝）”（附录 C.4 观察 2 更正：引文里的 “2 阶点” 应为 “4 阶点”，(x=1, y=0) 的两倍 (0, −1) 才是 2 阶点；B.2 第 3 条已经改正）。实际上 `naion448_sign_pk_to_x448` 当时对 y=0 的两个编码返回成功，并输出全零的 X448 公钥（全零结果随后会被 `naion448_x448` 拒绝，所以 CSM 引擎本身仍然安全）。

**伴随的弱点与修复。** 含余因子的等式使 `naion448_sign_verify` 接受小阶公钥（y=0 的两个编码）上不需要私钥的“签名”。plan06（`plan06.md` 第 D9 节）已修复：验签和密钥转换现在用字节级检查拒绝全部四个小阶编码；验签保持含余因子的等式（对混合阶公钥的行为不变，而为这种公钥生成签名必须知道私钥）。修复的回归用例在 `c/test/test_naion448.c` 的 `test_naion448_ed448_small_order`。

## 附录 C：验收记录

验收的日期是 2026-12-07。验收的对象是 `5d75d06` 到 `6374292` 的 6 个提交。本附录里的行号对应 `5d55594`。验收用的临时程序在验收之后已经删除，重现的方法见 C.7。

### C.1 结论

**验收没有通过。** plan05 的功能目标都达到了：原语、共用的 CSM 引擎、线格式和测试向量都通过了独立的核对，五套环境的测试全部通过（C.2）。但是验收发现了 2 个需要修复的问题（C.3）。问题 1 是本计划的缺陷：`naion448.h` 不能按照它自己的注释和 3.1 节所说的方法单独编译。问题 2 是 CSM 引擎原有的弱点：解密成功之后，长期身份密钥的密钥交换私钥还留在栈上。5.8 节要求清除这类临时变量，而且引擎现在集中在一个文件里，修复它只需要删除 4 行。另外有 7 条观察（C.4）。

### C.2 已经核实合格的项目

| 项目 | 结果 |
|---|---|
| 提交的结构 | 6 个提交。前 3 个对应「九」的第 1 到第 3 步：`5d75d06` 只把引擎移到 `csm_core.h`，`4d2c8ca` 加入原语和测试，`b2cd2f3` 接入提供方并且同步文档。后 3 个是附录 B、小阶公钥修复（plan06 的 D9）和基准程序。 |
| x86-64 MinGW gcc 16.2 | `naion_test` 144 个通过，加 `--full` 是 151 个。`ccl_test` 33 个。C 层只有 4 个既有的 `GetProcAddress` 强转警告（`naion.h` 的第 2576、2600、2601、2602 行），数量与 `d015f70` 相同。 |
| MSVC v141 x86（命令行） | `ccl_test` 33 个，`naion_test` 144 个。库的编译没有警告。`test.c` 有 2 个既有的 C4244 警告（第 730 行和第 738 行，来自提交 `034e36f`）。 |
| MSVC v141_xp x86（本机） | `naion_test` 144 个，`ccl_test` 33 个。 |
| Windows XP SP3 实机 | `naion_test` 144 个，`ccl_test` 33 个。基准 14 行都完成。 |
| musl（Alpine 容器，`-Werror`） | `ccl_test` 33 个，`naion_test` 144 个，`cpl_test` 310 个用例和 29586 个断言，`cert_demo` 的两条流程都返回 0。5 个既有的警告在 `base.hpp`（3 个）和 `crypto.hpp`（2 个），它们与 naion448 无关。 |
| Linux 宿主机（10.0.0.35） | 验收没有单独重跑这一套环境。B.3 里的数字是实施者记录的。 |
| RFC 向量（8.1） | 验收从 RFC 的原文里提取向量，然后与 HEAD 对比，结果全部一致：Ed448 的 8 个不带 context 的向量（消息长度是 0、1、11、12、13、64、256、1023 字节）；X448 的 2 个向量；迭代向量在 1 次和 1000 次迭代之后的检查点；第 6.2 节的密钥协商向量。 |
| PROTOCOL.md 的 curve448 向量 | 独立的复算全部一致：60 项检查，0 项失败。复算用纯 Python 实现 Ed448、X448、SHAKE256、ChaCha20-Poly1305 和密钥派生，用 OpenSSL 3.5.9 做交叉验证，不调用仓库的 C 代码。复算的范围是 Ed448 密钥、CA 签名、CA 握手包、CA 证书、SESSION 握手、会话密钥和 SESSION 数据包。 |
| Ed448 到 X448 的密钥转换 | 验收用独立的点运算核对了 30 把密钥，下面三个值全部一致：Ed448 公钥；由私钥转换得到的 X448 公钥（RFC 7748 的梯子）；由公钥算出的 u 坐标（RFC 7748 第 4.2 节的有理映射 u = y² / x²）。符号位不参与转换。仓库里的 `test_naion448_key_conversion` 对 1000 把密钥做了同样的比较。 |
| 小阶公钥（plan06 的 D9，提交 `30390e3`） | 验收为 4 个小阶 Ed448 公钥构造了 12 个不需要私钥的签名（原理见 C.7）。HEAD 拒绝全部 12 个，`naion448_sign_pk_to_x448` 拒绝全部 4 个公钥，诚实的签名照常通过。同样的 12 个签名在 `d015f70` 上有 6 个被接受，所以这种构造方法是有效的。 |
| 栈占用（8.4） | B.4 记录的最大值是 6816 字节，低于 32 KB 的完成标准。验收只重新测量了 `naion448_x448` 一项，见 C.4 的观察 5。 |
| 源文件 | 13 个 C 源文件只含 ASCII 字符，没有回车符（CR），没有制表符（Tab）。 |
| 与上游 libdecaf 的差分测试（8.1）和 B.1 的配对性能 | 验收不能重做这两项，因为它们依赖的临时程序没有保留。附录 B 也没有记录差分测试的结果（见 C.4 的观察 3）。 |

### C.3 需要修复的问题

#### 问题 1（必须修复）：`naion448.h` 不能按照文档所说的方法单独编译

- **文档的说法。** `naion448.h:5-9` 的注释说它是 “a self-contained single-header library”，在一个编译单元里定义 `NAION448_IMPLEMENTATION` 就能编译出实现。`c/naion/CLAUDE.md:146` 的说法相同。本计划的 3.1 节说，`naion448.h` 只使用 `naion.h` 第 1、2 层的公开接口；不需要 Ed25519 的程序可以定义 `NAION_LAYER_CSM=0`。
- **现象。** 一个编译单元只定义 `NAION448_IMPLEMENTATION`，然后包含 `naion/naion448.h`。MinGW gcc 报告下面的错误。加上 `NAION_LAYER_CSM=0` 之后，错误相同。

```text
c/naion/naion448.h:2234:9: error: implicit declaration of function 'naion_is_zero'
c/naion/csm_core.h:433:33: error: implicit declaration of function 'malloc'
c/naion/csm_core.h:466:9: error: implicit declaration of function 'free'
```

- **原因。** 有两处。第一，`naion_is_zero` 的原型在 `naion.h:1033-1034`，它位于 `#if defined(NAION_IMPLEMENTATION)` 的块里（这个块从第 944 行开始）。`naion448.h:2234` 和 `csm_core.h` 的第 1198 行、第 1272 行调用这个函数，所以在只定义 `NAION448_IMPLEMENTATION` 的编译单元里，这个原型不可见。第二，`csm_core.h` 在第 433、466、525、552、605、651 行调用 `malloc` 和 `free`，但是它不包含 `<stdlib.h>`。`naion.h` 只在 `NAION_IMPLEMENTATION` 里包含这个头文件（第 946 行和第 958 行）。
- **影响。** 仓库自己的构建不受影响，因为 `c/ccl.c:2-3` 同时定义了两个宏。受影响的是按照头文件注释单独使用 `naion448.h` 的程序：它们不能编译。验收只在 MinGW gcc 上重现了这个问题。
- **修复要求。** 有两处改动，共 3 行。第一，在 `naion.h` 里，把 `naion_memcmp` 和 `naion_is_zero` 的两行原型移到公开声明区。这两个函数本来就是对外的函数，只是原型放错了位置。第二，在 `naion448.h` 的实现区里，在包含 `csm_core.h` 之前（第 2711 行）加上 `#include <stdlib.h>`。验收已经在一份临时副本上验证过这个修复：只定义 `NAION448_IMPLEMENTATION` 的编译单元在两种配置下都用 `-Wall -Wextra -Werror` 编译通过，`ccl.c` 的编译结果不变。
- **测试要求。** 增加一个固定的编译测试，防止这个问题再次出现。新增文件 `c/test/naion448_standalone.c`，它定义 `NAION448_IMPLEMENTATION`，然后包含 `c/naion/naion448.h`。在 `c/CMakeLists.txt` 里把这个文件编译成两个目标库（object library），并且都开启“警告视为错误”：一个用默认的配置，另一个定义 `NAION_LAYER_CSM=0`。

#### 问题 2（必须修复；这个问题在 plan05 之前就存在）：成功的路径不清零私钥的临时变量

- **位置。** `csm_core.h` 里有四个函数：`client_encrypt_ex`（第 455 行）、`client_decrypt_ex`（第 543 行）、`server_decrypt_ex`（第 641 行）和 `server_encrypt_ex`（第 721 行）。每个函数在成功时执行 `goto __FREE__`，于是它跳过了 `__ERROR__` 标签下面的清零代码（第 457-463 行、第 545-549 行、第 643-648 行、第 723-726 行）。
- **现象。** 函数成功返回之后，下面的变量还留在栈上或堆上：解密函数里的 `client_xsk` 或 `server_xsk`，它是长期身份密钥的密钥交换私钥（naion 是 32 字节，naion448 是 56 字节）；加密函数里的 `session_xsk`，它是一次性的密钥交换私钥；堆上的 `plain_payload` 或 `opened_buf`，它是明文的副本。
- **证据。** 方法见 C.7。`naion_csm_server_decrypt` 成功返回之后，验收在栈上找到了服务器长期身份密钥的 X25519 私钥：32 个字节全部相同，找到 1 处。`-O0` 和 `-O2` 的结果相同。
- **影响。** 服务器每解密一个包，长期密钥的一个副本就留在栈上，直到这块栈被别的内容覆盖。攻击者如果能得到进程内存的转储（例如让程序崩溃之后读取转储文件，或者利用某个内存泄露的缺陷），就可能拿到私钥。这个问题与 plan07 附录 D 的问题 1 属于同一类。
- **来源。** 这个结构在 plan05 之前就有：提交 `5d75d06` 之前的 `naion.h`（第 5406-5703 行）是同样的写法。第 1 步移动代码时没有改动这个结构，所以它符合 4.3 节的规定。但是 5.8 节规定“涉及私钥的栈上临时变量在所有退出路径上都被清零”，现在的实现不满足这一条。
- **修复要求。** 删除这四个函数在成功路径上的 `goto __FREE__`，让成功的路径落入（fall through）`__ERROR__` 标签下面的清零代码。`__FREE__` 里的 `free` 保持不变。验收已经在一份临时副本上验证过这个修复：删除这 4 行之后，栈上找不到私钥（`-O0` 和 `-O2` 都是 0 处），`naion_test` 144 个通过，`ccl_test` 33 个通过。解密函数在跳转之前已经把明文复制到调用方的缓冲区，所以清零 `opened_buf` 不影响输出。
- **测试要求。** 不要求固定的运行时测试，因为函数返回之后编译器可以随时复用这块栈，这样的测试不稳定。完成标准里用 C.7 的验证程序做一次性的检查。

### C.4 观察（不影响验收，建议处理）

**观察 1：`n448_ed448_convert_public_key_to_x448` 里的掩码常量是死的，注释不准确。**

- `naion448.h:1889` 定义 `const uint8_t mask = (uint8_t) (0xFEU << 7);`。`0xFE << 7` 是 `0x7F00`，把它转成 `uint8_t` 之后是 0，所以这个掩码不做任何事情。第 1888 行的注释说 “mask off the sign bit of the y coordinate”。实际上符号位在第 56 字节的最高位，而 `n448_gf_deserialize` 只读取前 56 个字节（y 坐标的 448 位），符号位不会被读取。功能是正确的，C.2 的密钥转换核对证明了这一点。
- 建议：把这个参数写成 0，并且把注释改成 “the sign bit is in byte 56 and is not read”。

**观察 2：小阶点的阶写错了。**

- `c/test/test_naion448.c` 的第 433 行和第 451 行说全零的公钥是 “order-2 point (x=1, y=0)”。实际上 (1, 0) 是 4 阶点：它的两倍是 (0, −1)，后者才是 2 阶点。B.2 第 3 条和 B.5 第 2 条有相同的错误。plan06 的 D9 写的是对的。
- 建议：把这四处改成“4 阶点”。

**观察 3：BUILD.md 说的测试不存在。**

- `BUILD.md:204` 说 `test_naion448.c` 包含“与上游 libdecaf 的一致性抽样”。这个文件里没有这样的测试。8.1 节本来就规定差分测试放在临时目录里，不提交。
- 附录 B 没有记录 8.1 节差分测试的结果（比较了多少组，有没有差异）。临时程序删除之后，这个结果无法复查。
- 建议：从 `BUILD.md:204` 里删去这一项。如果差分测试的输出还有保留，就把结果的摘要补进附录 B；如果没有保留，就在附录 B 里写明“没有记录”。

**观察 4：附录 A 没有按照它自己的说明更新。**

- 附录 A 第 538 行说“实施者在第 2 步完成后更新本附录”。实际没有更新。清单里的 `point_add`、`point_sub`、`point_negate`、`precompute_wnafs`、`sc_montsqr` 和 `point_base` 在 `naion448.h` 里都不存在。`naion448.h:2242` 的注释也写着 “point_base is not needed by this port”。
- 建议：按实际保留的函数更新附录 A，或者在附录 A 的开头加一句说明“这是计划的清单，实际保留的函数以 `naion448.h` 为准”。

**观察 5：B.4 的一个数字与现在的代码不符。**

- B.4 写 `naion448_x448` 的最大栈占用是 576 字节。验收用同样的方法（gcc `-O2 -fstack-usage`，沿调用链求和）量到的是 896 字节：`naion448_x448` 是 48，`n448_x448_ladder` 是 848。结论不变，它远低于 32 KB。
- 建议：更新这个数字。

**观察 6：`n448_sc_montmul` 的局部数组没有清零。**

- `naion448.h:1133` 的 `accum` 数组保存了标量乘积的中间值，函数返回之前没有清零它。签名路径会调用这个函数（第 2018 行用它计算挑战值与私钥标量的乘积），所以按照 5.8 节的规定，这个数组应该被清零。
- 建议：在函数返回之前清零 `accum`。

**观察 7：文档里缺少三部分内容。**

- PROTOCOL.md 没有写 Ed448 公钥到 X448 的 u 坐标的换算公式（u = y² / x² = y²(1 − dy²) / (1 − y²)，d = −39081）。独立实现要靠读源码才能复算。
- PROTOCOL.md 没有 SESSION 的章节。验收用独立实现复算了 SESSION 的向量，文档只给出了结果。这不是 plan05 的范围，但是 curve448 一节的 SESSION 向量依赖这些规则。
- `c/naion/CLAUDE.md:140` 说 SESSION 的数据包只含 “nonce(24) | mac(16) | ciphertext”，是 “104 bytes overhead, no signatures”。实际上每个 SESSION 数据包都带一个分离签名（`csm_core.h:1047-1051` 的注释）：签名 64 字节、nonce 24 字节、MAC 16 字节，正好是 104 字节。所以数字是对的，但是包的组成和“没有签名”的说法是错的。
- 建议：在 curve448 一节写明换算公式；补一个 SESSION 章节（握手、数据包的布局、密钥派生）；更正 `CLAUDE.md:140`。

### C.5 修复步骤和完成标准

| 步骤 | 内容 | 完成标准 |
|---|---|---|
| G1 | 修复问题 1，并且加入单独编译的测试 | 新的两个编译目标在 8.3 节的全部编译器上都编译通过。反向检查：撤回修复之后，新的编译目标必须失败。 |
| G2 | 修复问题 2 | C.7 的验证程序在修复之后报告 0 处。五套环境的 `naion_test` 和 `ccl_test` 全部通过。 |
| G3 | 观察 1 到 7 的更正 | 见 C.4 的建议 |

每一步单独成一个提交。G2 改动的是两种变体共用的引擎，所以它同时修复 naion 和 naion448。G2 与 plan07 附录 D 的 F1（私钥对象销毁之后不清零）属于同一类问题，建议连续完成。

### C.6 修复之后需要重做的检查

1. 8.3 节的五套环境：`ccl_test` 和 `naion_test` 全部通过。
2. G1 和 G2 的反向检查。
3. PROTOCOL.md 的 curve448 向量不变。G2 的清零发生在输出完成之后，所以包的内容不变；`test_naion448.c` 的向量用例可以证明这一点。

### C.7 验证方法

**问题 1。** 把下面的内容存成一个 C 文件：

```c
#define NAION448_IMPLEMENTATION
#include "naion/naion448.h"
```

然后在仓库的根目录下编译它：`gcc -O2 -std=gnu11 -Wall -Wextra -Werror -I c -I . -c standalone.c`。修复之前，编译器报告 C.3 的问题 1 列出的三个错误。再加 `-DNAION_LAYER_CSM=0` 编译一次。

**问题 2。**

1. 准备一次 CSM 第 3 层的通信：用两个种子生成客户端和服务端，客户端加密一个 16 字节的消息。
2. 调用 `naion_sign_ed25519_sk_to_curve25519`，由服务端的 64 字节私钥得到 32 字节的 X25519 私钥。这是要在栈上查找的字节串。
3. 定义一个函数 `paint_scan(mode)`，它有一个 64 KB 的局部数组。`mode` 是 0 时，它把这个数组填成 `0xA5`；`mode` 是 1 时，它在数组里查找第 2 步的字节串。
4. 在 `main` 里连续做三次调用，中间不调用其他的函数：`paint_scan(0)`；一个不内联的函数 `run()`，它调用 `naion_csm_server_decrypt`；`paint_scan(1)`。三次调用的栈深度相同，所以库的栈帧落在被填充的区域里。
5. 在 `run()` 里放一个 1 KB 的局部数组，这样库的栈帧一定落在被填充的区域之内。
6. 在 `-O0` 和 `-O2` 下各运行一次。

**Ed448 的小阶公钥（C.2）。** Ed448 的余因子是 4。一个用含余因子的等式来比较的验签函数，对任何小阶公钥 A 都接受签名 (R, S)，这里 R = [S]B + T，T 是四个小阶点里的任何一个，因为 [4]([S]B − R − [k]A) = [4](−T − [k]A) 是单位点。验收用纯 Python 的点运算对 4 个小阶公钥和 3 个非单位的小阶点构造了 12 个这样的签名（S = 1）。
