# config448.hpp（utility）

`cpl::config448`：Ed448 签名的配置令牌。令牌格式、规则 R1–R8、错误码与
`cpl::config`（Ed25519）完全相同——两个头文件都是 `config_core.hpp` 的接口层；差别只
在证书类型（`cpl::cert448`）、签名尺寸（114 字节）、验签入口和 `alg` 名字。角色划分
（`IConfig`/`JsonConfig`/`Jwt`）、规则顺序、`Save` 的行为见 `config.hpp.md`。

## 与 cpl::config 的差别

| 项 | config（Ed25519） | config448（Ed448） |
|---|---|---|
| `x5c` 里的证书 | `cpl::cert` 的 | `cpl::cert448` 的 |
| 签名段长度 | 64 字节 | 114 字节 |
| `alg` 写出 | `"EdDSA"`（RFC 8037） | `"Ed448"`（RFC 9864） |
| `alg` 接受 | 仅 `"EdDSA"` | `"Ed448"` 与 `"EdDSA"`（plan07 D7） |
| reason 前缀 | `[X] config: ` | `[X] config448: ` |

`IConfig`、`JsonConfig`、`VerifyOptions`、`SignOptions`、`RuleViolatedBase` 与算法无关，
定义留在 `cpl::config`，本名字空间用 `using` 引出；一个 `IConfig` 实现同时服务两个
版本。两个版本不混用：Ed25519 的证书放进 Ed448 的 `x5c` 违反 R3，反之亦然。

签名段长度的差别有一个测试上的体现：Ed25519 的签名段去掉一个字符后长度模 4 为 1，是
非规范 base64url（R2）；Ed448 的 152 字符去掉一个仍是规范长度，解出 113 字节，归 R6。

## 依赖

`cpp/utility/config_core.hpp`（全部逻辑）、`cpp/naion/cert448.hpp`。测试：
`test/test_config448.cpp`（14 个镜像用例 + Ed25519 证书入 `x5c` 的 R3 用例；向量来自
`test/cert448_vectors.inc`，生成器无法表达的拒绝向量由 `cert_test_util.hpp` 运行时拼装）。
