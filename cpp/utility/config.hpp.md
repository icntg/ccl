# config.hpp（utility）

签名配置令牌：载荷（payload）由应用定义的 JWT。cpl 不知道"配置"长什么样，应用用
`IConfig` 描述它；令牌外壳（三段式、证书链、签名、时间）是本模块的事。

本文件是 `config_core.hpp` 的 **Ed25519 接口层**（plan07）：`Jwt` 是核心里的类模板，
这里定义变体表并恢复平名。Ed448 的对应层是 `config448.hpp`（见 `config448.hpp.md`），
`alg` 写 `"EdDSA"`、只接受 `"EdDSA"`；Ed448 版写 `"Ed448"`、接受 `"Ed448"` 和
`"EdDSA"`。`IConfig` 等与算法无关的类型留在 `cpl::config`。

## 三个角色

- **`IConfig`（接口，应用实现）**：`FromPayload` 吸收一份通过了全部检查的载荷；
  `ToPayload` 产出新令牌的载荷（JSON 对象）。`iat`/`exp` 属于令牌层，由 `Jwt` 写入。
- **`JsonConfig`（cpl 提供）**：原样保存载荷文本，不想写类时直接用。
- **`Jwt`（工具类）**：`Load` 验证并载入；`Save` 签名并导出。全是静态函数。

## 令牌格式

```
header_b64.payload_b64.signature_b64
header  = {"alg":"EdDSA","typ":"JWT","kid":"...","x5c":["<证书 DER 的 base64url>", ...]}
payload = {"iat":...,"exp":...,"<应用自己的成员>":...}
signature = Ed25519(链叶子私钥, header_b64 + "." + payload_b64)
```

`x5c` 是证书链，叶子在前：1–16 张，逐级验签，最后一张由调用方内置的根签发。各段与
`x5c` 元素都是无填充的规范 base64url（`base64.hpp`）。

## Load 的规则（按序）

| 规则 | 内容 |
|---|---|
| R1 | 恰好三段；header 是 JSON 对象、`alg` 是 `EdDSA`、`x5c` 是 1–16 个字符串的数组；payload 是 JSON 对象、`iat`/`exp` 是整数 |
| R2 | 各段与 `x5c` 元素是规范 base64url；每个元素能通过 `Certificate::FromDer` |
| R3 | 链上每张证书都是 Ed25519 证书 |
| R4 | 链逐级验签，顶端由根签发 |
| R5 | 链上每张证书都在有效期内（`enforceTime` 时） |
| R6 | 签名段 64 字节，且链叶子公钥能验过原文 `header_b64.payload_b64` |
| R8 | `iat - graceSeconds <= nowUnix <= exp`（`enforceTime` 时） |

R7 空缺是历史编号，保留以兼容日志与测试。第一条被违反的规则以
`RuleViolatedBase + <规则号>`（`0x40000100 + n`）报告。规则全部通过后才调用
`config.FromPayload`；应用的错误原样返回，不套规则号。

## Save 的行为

1. 链叶子的私钥必须是签名者（否则 `KeyMismatch`）。
2. `ToPayload` 必须给出 JSON 对象；`iat`/`exp` 写入其中，要求 `exp > iat`。
3. header 写 `alg`、`typ`（非空时）、`kid`（非空时）、链上每张证书的 base64url。
4. Ed25519 签名后拼出三段文本。

`Save` 不校验载荷内容，可以故意造出 `Load` 拒绝的令牌做测试向量。

## 与旧 VerifyConfigJwt 的差异

- `x5c` 从"恰好一张"放宽为 1–16 张（每级都验签，顶端仍须由根签发，安全性不降）；
- payload 的应用字段（ifw 的 group/serial/config）不再由 cpl 检查 R1，改由应用的
  `FromPayload` 决定；
- 其余行为、规则顺序、错误码数值不变。

## 模块约定

不打开文件、不读时钟、纯函数；JSON 解析一律不抛异常（异常也在模块内兜住）。测试：
`test/test_config.cpp`（含与 Go 生成的全部令牌向量的比对；Ed448 版在
`test/test_config448.cpp`）。
