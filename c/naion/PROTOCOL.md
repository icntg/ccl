# Naion CSM 协议

本文档描述以下实现共同遵循的运行时包协议：

- `naion.h`（CSM + CSM-CA，原 `csm.h` 已合并入 naion）
- `naion.py`（Python，在 `cpl` 仓库的 `naion/` 目录）
- `naion.go`（Go，在 `cgl` 仓库的 `naion/` 目录）

CSM 是一个小型客户端/服务端安全通信层。它只负责身份绑定、包加密、包签名，以及基础的请求/响应密钥发现。协议版本、时间戳、重放拒绝、消息类型、应用层 flags 等更高层元数据，应该放在 CSM 之上的应用 payload 中处理。

CSM 有两种部署形态，对应 naion 的 Layer 3 与 Layer 4：

- **CSM（Layer 3）**：Client 预先持有 Server 的 Ed25519 公钥。这是本文档后续描述的基础包协议。
- **CSM-CA（Layer 4）**：Client 只持有一个内置 CA 公钥，通过一次握手从服务端获得经 CA 签名的 Server 公钥（见末尾「CA 握手」一节），握手后即复用 Layer 3 的包格式。

实现说明：`naion.h` 与 `naion448.h` 里的 CSM 状态结构体（`naion_csm_client` 等）
不属于线格式。它们带有 pk→x 转换的缓存成员（plan06 D5），布局随实现演进，序列化的
只有本文档定义的包。直接改写结构体里的对端公钥字段是允许的：缓存会检测到不一致并
重新计算。

## 概览

信任模型：

- Client 持有 Server 的 Ed25519 公钥（CSM-CA 下改为持有 CA 公钥，握手后获得 Server 公钥）。
- Server 在收到有效 Client 包之前，不知道 Client 的公钥。
- 第一个有效 Client 包会在加密明文中携带 Client 的 Ed25519 公钥。
- 之后 Server 可以使用这个 Client 身份加密响应包。

密码构件：

- 身份/签名：Ed25519 detached signature
- 密钥交换：X25519
- 密钥派生：X25519 共享密钥经过 HChaCha20
- Payload 加密：XChaCha20-Poly1305-IETF
- AEAD 附加认证数据：当前包的 `session_x25519_public_key`

## 包布局

两个方向使用相同的外层包布局。布局由 nonce 模式决定（见「nonce 模式」一节）。

随机模式（`nonce_mode != 0`，nonce 随包传输）：

```text
signature(64) | session_x25519_public_key(32) | nonce(24) | mac(16) | ciphertext(variable)
```

派生模式（`nonce_mode = 0`，也称为压缩模式，包内没有 nonce 字段）：

```text
signature(64) | session_x25519_public_key(32) | mac(16) | ciphertext(variable)
```

字段含义：

- `signature`：Ed25519 detached signature，签名覆盖它之后的全部内容。
- `session_x25519_public_key`：当前包的一次性 X25519 公钥。
- `nonce`：24 字节 XChaCha20-Poly1305-IETF nonce。只有随机模式包含这个字段。
- `mac`：16 字节 Poly1305 认证标签。
- `ciphertext`：加密后的 CSM 明文。

`session_x25519_public_key` 同时会作为 AEAD associated data 传入，因此它既被 AEAD tag 认证，也被 detached signature 认证。

固定外层开销：

```text
随机模式：64 + 32 + 24 + 16 = 136 bytes
派生模式：64 + 32 + 16      = 112 bytes
```

接收方必须按照与发送方约定的 nonce 模式解析包。包本身不携带模式标记。

## 加密前明文布局

### Client -> Server

```text
client_ed25519_public_key(32) | application_payload(variable)
```

### Server -> Client

```text
application_payload(variable)
```

这种方向不对称是有意设计：

- Client 已经从配置中知道 Server 公钥。
- Server 从第一个解密成功的 Client 包中学习 Client 公钥。
- 因此 Server 响应包不需要再次携带 Client 公钥。

## 加密流程

### Client Encrypt

1. 将 Server Ed25519 公钥转换为 X25519 公钥。
2. 为当前包生成一组临时 X25519 keypair。
3. 构造明文：
   `client_ed25519_public_key || payload`
4. 派生共享密钥：
   `X25519(session_x25519_secret_key, server_x25519_public_key)`
5. 使用 HChaCha20 派生 AEAD key。
6. 使用 XChaCha20-Poly1305-IETF 加密明文：
   `aad = session_x25519_public_key`
7. 构造 body：
   `session_x25519_public_key || [nonce ||] mac || ciphertext`（`nonce ||` 只存在于随机模式）
8. 使用 Client Ed25519 私钥签名 body。
9. 输出最终包：
   `signature || body`

### Server Decrypt

1. 将包拆分为 `signature` 和 `body`。
2. 从 `body` 中读取 `session_x25519_public_key`。
3. 将 Server Ed25519 私钥转换为 X25519 私钥。
4. 派生共享密钥：
   `X25519(server_x25519_secret_key, session_x25519_public_key)`
5. 使用 HChaCha20 派生 AEAD key。
6. 解密 `[nonce ||] mac || ciphertext`（nonce 字段只存在于随机模式）：
   `aad = session_x25519_public_key`
7. 从解密后的明文中读取 `client_ed25519_public_key`。
8. 使用 Client Ed25519 公钥验证 body 的 detached signature。
9. 保存该 Client 公钥，用于后续响应。
10. 返回剩余的 application payload。

### Server Encrypt

1. 确认已经从之前的 Client 包中学习到 Client 公钥。
2. 将已保存的 Client Ed25519 公钥转换为 X25519 公钥。
3. 为当前包生成一组临时 X25519 keypair。
4. 派生共享密钥：
   `X25519(session_x25519_secret_key, client_x25519_public_key)`
5. 使用 HChaCha20 派生 AEAD key。
6. 使用 XChaCha20-Poly1305-IETF 加密 payload：
   `aad = session_x25519_public_key`
7. 构造 body：
   `session_x25519_public_key || [nonce ||] mac || ciphertext`（`nonce ||` 只存在于随机模式）
8. 使用 Server Ed25519 私钥签名 body。
9. 输出最终包：
   `signature || body`

### Client Decrypt

1. 将包拆分为 `signature` 和 `body`。
2. 使用 Server Ed25519 公钥验证 body 的 detached signature。
3. 从 `body` 中读取 `session_x25519_public_key`。
4. 将 Client Ed25519 私钥转换为 X25519 私钥。
5. 派生共享密钥：
   `X25519(client_x25519_secret_key, session_x25519_public_key)`
6. 使用 HChaCha20 派生 AEAD key。
7. 解密 `[nonce ||] mac || ciphertext`（nonce 字段只存在于随机模式）：
   `aad = session_x25519_public_key`
8. 返回 application payload。

## 方向性身份规则

Client 侧：

- 发送包之前必须知道 Server Ed25519 公钥。
- 出站包使用 Client Ed25519 私钥签名。
- 入站包使用 Server Ed25519 公钥验签。

Server 侧：

- 第一个入站包之前不需要知道 Client 公钥。
- 从第一个解密成功的 Client 包中学习 Client Ed25519 公钥。
- 使用该包中携带的 Client Ed25519 公钥验证入站 Client 包。
- 使用已保存的 Client 公钥加密后续响应。

## nonce 模式

每个 CSM 包都使用一次性的 X25519 密钥对，因此每个包的共享密钥都是新的。nonce 模式决定 nonce 的来源：

- **派生模式**（`NAION_CSM_NONCE_DERIVED`，值为 0，是默认值）。nonce 由本包的共享密钥派生，并且不随包传输。这种模式也称为压缩模式，包里没有 nonce 字段。
- **随机模式**（`NAION_CSM_NONCE_RANDOM`，值为 1）。nonce 是 24 字节随机数，并且随包传输。

派生模式下的计算方式如下。`shared` 是 `X25519(self_x25519_secret_key, peer_x25519_public_key)` 的 32 字节原始输出。

```text
ekey  = HChaCha20(key = shared, in = 0x00 × 16)                    // AEAD key
nonce = HChaCha20(key = shared, in = "naion.csm.nonce.")[0 .. 23]  // 前 24 字节
```

`"naion.csm.nonce."` 是 16 字节的 ASCII 字符串。两次 HChaCha20 的输入不同，所以 nonce 不泄露 `ekey` 的信息。随机模式下 `ekey` 的计算方式相同，nonce 则取自随机源。

约束：

- 发送方和接收方必须使用同一个 nonce 模式。如果两端的模式不同，那么 AEAD 验证失败，接收方返回解密错误。
- 包里没有模式标记。通信双方必须在带外约定模式。
- CSM-SESSION（`naion_csm_sess_*`）在握手后使用固定的会话密钥，所以 CSM-SESSION 必须始终使用随机 nonce。nonce 模式不适用于 CSM-SESSION。

API 约定（C 实现）：

- 带 `_ex` 后缀的函数多一个 `int nonce_mode` 参数，例如 `naion_csm_client_encrypt_ex()`。
- 不带 `_ex` 后缀的原函数保留原签名，并且等价于 `nonce_mode = NAION_CSM_NONCE_DERIVED`。
- CSM-CA 的加解密函数和计算包大小的函数遵循相同的约定。
- 实现中使用的宏：`NAION_CSM_NONCE_FIELD_BYTES(mode)`、`NAION_CSM_PACKET_OVERHEAD_EX(mode)`、`NAION_CSM_MAX_CLIENT_PAYLOAD_BYTES_EX(mode)`、`NAION_CSM_MAX_SERVER_PAYLOAD_BYTES_EX(mode)`。

## 大小预算

UDP 包预算固定为 1024 字节。

| | 随机模式 | 派生模式（压缩模式） |
|---|---|---|
| 外层固定开销 | 136 bytes | 112 bytes |
| Client -> Server 方向额外的 Client 公钥 | 32 bytes | 32 bytes |
| Client -> Server 最大 application payload | `1024 - 136 - 32 = 856 bytes` | `1024 - 112 - 32 = 880 bytes` |
| Server -> Client 最大 application payload | `1024 - 136 = 888 bytes` | `1024 - 112 = 912 bytes` |

实现中使用的参考常量：

- 随机模式：`NAION_CSM_PACKET_OVERHEAD = 136`、`NAION_CSM_MAX_CLIENT_PAYLOAD_BYTES = 856`、`NAION_CSM_MAX_SERVER_PAYLOAD_BYTES = 888`。
- 派生模式：`NAION_CSM_COMPACT_PACKET_OVERHEAD = 112`、`NAION_CSM_COMPACT_MAX_CLIENT_PAYLOAD_BYTES = 880`、`NAION_CSM_COMPACT_MAX_SERVER_PAYLOAD_BYTES = 912`。
- `NAION_CSM_MAX_UDP_DATAGRAM_BYTES = 1024`。

超过方向性 payload 上限的数据不应该通过这个 UDP 包格式发送。

## 测试向量

下面的向量由固定的输入产生。三个实现（`naion.h`、`csm.go`、`csm.py`）都必须逐字节复现这些结果。

输入：

```text
Client Ed25519 seed = 32 字节，每个字节是 0x01
Server Ed25519 seed = 32 字节，每个字节是 0x02
随机源              = 每次调用都把整个缓冲区填成 0x5A
payload             = 16 字节：00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
```

期望输出：

```text
server_ed_pk (32 bytes) = 8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394
client_ed_pk (32 bytes) = 8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c

# nonce_mode = 0（派生模式，压缩模式）
c2s_compact (160 bytes) = 676f9b6a8cdfa755841a467b2709b5b3cbe4249665bca1f30922237678aedf6e714b553b0f27fc4dfff8b1d0ca68d00c8333eaf1c12abf1ce72e8b85bac0100ab0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c1f639c2334f0089bcb0a7d5da997c2016e84fa6a6df29e24e4aa8d4b394b9b980e0e11f7bf5b7f4fbce4435ba5d50e4fd432f7121f2b9b97d7fa83a0431d3b5d
s2c_compact (128 bytes) = 0c4c0249692bc2852662efe431530e03f94237b589ad2c53ed758101eca18f2c139ef42b1437b77c775dfd59e93dd1dcc48f44547cd631f4fcbc31f266dc6708b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c86345b488d8ff6fdec5f09c153d04202f0db445448e1f320021649bb4d717143

# nonce_mode != 0（随机模式）
c2s_random (184 bytes) = 987f308ffecb2c195194c1f81b1c78db264b1d47073a009853869bb1f5ccfe84048317f7173b61bc57a91e6bf194221ebcbb6166dc6ccd83d7916ea7246dbd0cb0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5afbae93e8305a23e3a08f3f6d4cec110a364beb3d7e7c30a008b53895752c490bf48fab438eb09a71e7584cb6b0b7d9f0f6907d93f078090e34e100884d11ca5f
s2c_random (152 bytes) = 82b009cb900f66e2004ad257680ed111c586517cffcaae8cf9c0c020b628c5eac8700f4af571821ddf8442e7358f60b221f782aa5b8a6a3f2f2392a0a4365808b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5af77b969223bfbf7eb79137cb22dad8aba92a7a99f5d08ba76c494c33b0d09b6f
```

注意：

- 随机模式的两个向量与引入 nonce 模式之前的 `naion.h` 产生的包完全相同。随机模式与旧实现保持兼容。
- 同一方向的两个向量使用相同的一次性 X25519 密钥对，因为固定的随机源每次都返回相同的字节。

## 校验规则

接收方应拒绝以下情况：

- 总包大小小于该方向的最小预期大小。
- 签名验证失败。
- AEAD 解密失败。如果发送方和接收方的 nonce 模式不一致，那么 AEAD 验证也会失败。
- Client 包明文太短，无法包含 `client_ed25519_public_key`。
- Server 在尚未学习到 Client 公钥前尝试加密响应。
- 明文超过该方向的 UDP payload 预算。

## CA 握手（CSM-CA / Layer 4）

CSM-CA 允许 Client 不预先持有 Server 公钥，而是只内置一个 CA 的 Ed25519 公钥。Client 在通信前先完成一次握手，从服务端拿到经 CA 签名的 Server 公钥证书，验签通过后即按上方 Layer 3 的包格式通信。

服务端的密钥持有证明不需要额外字段——后续能正确解密 Client 发来的 CSM 包并加密响应，本身就证明了服务端持有对应私钥。

### 证书结构（96 字节）

```text
server_ed25519_public_key(32) | ca_signature(64)
```

CA 离线使用其 Ed25519 私钥对 `server_ed25519_public_key` 这 32 字节做 detached 签名，得到 `ca_signature`。证书预置在服务端（`naion_csm_ca_server` 的 `ca_signature` 字段）。

### 握手流程

```text
1. Client -> Server：发起请求（传输层负责，不含密码学载荷）
2. Server -> Client：m1 = server_ed_pk(32) | ca_signature(64)   （96 字节，明文）
3. Client 验证：
   Ed25519_verify_detached(ca_signature, server_ed_pk, 32, ca_ed_pk)
   通过后存储 server_ed_pk，标记 server_key_verified = 1
4. 后续按上方 CSM 包格式通信。包的布局由双方约定的 nonce 模式决定（见「nonce 模式」）。
```

握手响应固定为 96 字节（`NAION_CSM_CA_CERT_BYTES`）。验签失败时 Client 不得进入后续通信。

### 握手后的通信

握手成功后，CSM-CA 的 encrypt/decrypt 直接复用 Layer 3 的包格式与方向性规则（Client 出站包明文仍携带 Client 公钥，Server 从首个解密成功的包中学习 Client 公钥）。其 API（`naion_csm_ca_client_*` / `naion_csm_ca_server_*`）在内部委托给同一套 CSM 加解密实现。

## SESSION 会话（CSM-SESSION / Layer 5）

SESSION 在 CA 信任模型之上加入一次性（ephemeral-ephemeral）密钥交换：每个会话双方各生成一对临时 X 公钥，会话密钥由临时共享密钥派生，握手完成后不再做密钥交换（每个会话具备完全前向保密，双向身份经签名确认）。Client 预先内置 CA 的身份公钥；Server 预置 CA 对自己身份公钥的签名（即上面 Layer 4 证书里的 `ca_signature`）。API 前缀 `naion_csm_sess_*`。

### 握手流程

```text
1. Client 生成一次性 X 密钥对 (client_session_xpk, client_session_xsk)
   Client -> Server：CLIENT_HELLO（128 字节）
   CLIENT_HELLO = client_session_xpk(32) | client_ed_pk(32) | sig(64)
   其中 sig 是 client_ed_sk 对 client_session_xpk 这 32 字节的分离签名。

2. Server 先验证 CLIENT_HELLO 的签名（覆盖 client_session_xpk，用 client_ed_pk）；
   失败则不改变状态直接拒绝。通过后生成自己的一次性 X 密钥对。
   Server -> Client：SERVER_RESPONSE（192 字节）
   SERVER_RESPONSE = server_session_xpk(32) | sig(64) | server_ed_pk(32) | ca_signature(64)
   其中 sig 是 server_ed_sk 对 server_session_xpk 这 32 字节的分离签名。

3. Client 验证两级链：CA(ca_ed_pk) -> server_ed_pk -> server_session_xpk；
   任一环节失败则不进入会话。

4. 双方派生会话密钥（见下），标记 handshake_complete = 1。
```

### 会话密钥派生

```text
shared = X25519(client_session_xsk, server_session_xpk)
       = X25519(server_session_xsk, client_session_xpk)
aead_key(32) = HChaCha20(shared, 0^16)
```

派生与 Layer 3 的 beforenm 相同；两个临时公钥不参与（保持与既有实现逐字节一致）。

### 会话数据包

```text
sig(64) | nonce(24) | mac(16) | ciphertext
```

- 每个 SESSION 数据包都带一个分离签名：发送方用身份私钥对 `nonce || mac || ciphertext` 整体签名。
- nonce 每包随机生成；没有派生 nonce 模式，「nonce 模式」一节不适用于 SESSION。
- 解密是先验签后解密（verify-then-AEAD）：双方在握手里已经持有对端身份公钥，两个方向对称。
- 每包固定开销 104 字节，最大会话载荷 920 字节（1024 字节 UDP 预算内）。

### curve448 变体的差异

- 尺寸：CLIENT_HELLO 227 字节、SERVER_RESPONSE 341 字节（字段换成 56/57/114 字节的对应值）；每包开销 154 字节，最大载荷 870 字节。
- 会话密钥：`aead_key[32] = SHAKE256("naion448.csm.sess.kdf" || shared(56) || client_xpk(56) || server_xpk(56))[0..32)`，两个临时公钥按客户端在前的固定顺序参与（见「curve448 变体」的密钥派生函数一节）。
- 其余规则（验证链、签名覆盖范围、先验签后解密、随机 nonce）不变。

## curve448 变体（naion448）

`naion448.h` 实现本协议的 curve448 变体。该变体把椭圆曲线从 curve25519 换成 curve448，其余规则保持不变。Go 和 Python 的实现尚未同步，所以该变体目前只有 C 实现可以互通。在同步完成之前，naion448 不能用在需要与这两种实现互通的节点上。

“curve448 比量子攻击之外的威胁更安全”是一种推断，不是经过证明的结论。长期方案仍然是后量子算法。

### 算法

| 项目 | naion | naion448 |
|---|---|---|
| 签名 | Ed25519（RFC 8032，纯无 context） | Ed448（RFC 8032，纯无 context） |
| 密钥交换 | X25519（RFC 7748） | X448（RFC 7748） |
| 哈希 | SHA-512 | SHAKE256（FIPS 202） |
| AEAD | XChaCha20-Poly1305 | XChaCha20-Poly1305（不变） |

Ed448 使用 RFC 8032 的纯无 context 变体，dom4 前缀是 `"SigEd448" || 0x00 || 0x00`。签名时实现必须检查 S 小于群阶 L。验证时实现必须拒绝非规范编码的点和小阶点（y=0、y=1、y=p−1 的编码）；等式检查采用 RFC 8032 允许的含余因子形式。密钥转换同样拒绝小阶点的编码。

X448 共享密钥等于全零时，本变体直接把该次运算当作加密或解密失败处理（curve25519 版本不检查这一点）。全零结果说明对端公钥属于小阶子群。

Ed448 公钥与 X448 的 u 坐标之间的换算（`naion448_sign_pk_to_x448` 与引擎内部的私钥转换使用同一公式）：

```text
x² = (1 − y²) / (1 − d·y²)                 （由曲线方程 x² + y² = 1 + d·x²·y² 解出）
u  = y² / x² = y²·(1 − d·y²) / (1 − y²)    （mod p）
d = −39081，p = 2^448 − 2^224 − 1
```

`y` 是 Ed448 公钥编码里的 448 位 y 坐标（编码第 57 字节的最高位是 x 的符号位，换算不读它）。分母在 y² = 1（y = 1 或 y = p−1 的编码）时为零；这些编码属于小阶点，转换之前的字节级检查已经拒绝它们，所以公式中的除法总有定义。

### 不变的规则

下面的规则都与 curve25519 版本完全相同：

- 包布局和方向性明文布局。
- 签名的覆盖范围，以及 AEAD associated data 的取值。
- nonce 模式的语义，以及两种模式的大小预算推导方式。
- 接收方的校验规则。
- CA 握手流程和 SESSION 握手流程。
- UDP payload 大小预算（1024 字节）。

### 尺寸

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
| SESSION 每包开销 / 最大载荷 | 104 / 920 | 154 / 870 | +50 / −50 |

所有消息都在 1024 字节以内。

### 密钥派生函数

X448 的共享密钥是 56 字节，而 HChaCha20 派生只接受 32 字节的密钥。因此本变体的密钥派生改用 SHAKE256。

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

### 测试向量

输入（与 curve25519 版本相同的规则，外加 CA 种子）：

```text
Client Ed448 种子 = 32 字节，每个字节是 0x01
Server Ed448 种子 = 32 字节，每个字节是 0x02
CA Ed448 种子     = 32 字节，每个字节是 0x03
随机源            = 每次调用都把整个缓冲区填成 0x5A
payload           = 16 字节：00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
```

期望输出：

```text
server_ed_pk (57 bytes) = 2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e2900
client_ed_pk (57 bytes) = b95982b46f9bebc5675733aafe2f92f059660869ec93bcd50ec83d3d714c3ca5cc341c9e0ad4594d281982938cdf2d2b195f4c19698a093500
ca_ed_pk (57 bytes) = 514c9911da1e082313bccebb9129571ac1cd6e73f4e6543fafb9f40334c9e4396ad006589694301e0d715f4f3c841cc0ab558a37fb3e4acc00
ca_signature(server_ed_pk) (114 bytes) = b8e71828e173f1d59d03ca110a9427a828949f400680a8ab48ed438ceb357e7336930175a937b246ad2cea53ac30d3fd1dd8a9a6fc4a4b78005df5ba0dca63e5b7d68c08998edc2ceb0c6a22c939ff25101a4e0de866297b107df163d0017a50f927f8d428f25b55f779745774c6e0c83700

# nonce_mode = 0（派生模式，压缩模式）
c2s_derived (259 bytes) = 2d815c896674f0b4b639d651bc13c86d4054e3b537bfeb56c334b34269f34b813c4a2ffb393ce97cbc96a13a05f28b6f656cfec3efd2fbbb00fb18e6f537d054b52b664dc541f096077fb92ebb7b901736556f87e79fc686a5e090e1dd4249bda0f6b431b35edae1b2239a221a2641bf2e000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f7fe30d562e1a7ea6842c3659459eb6bce34b486e41527e210a1404764be9071dcb7f99d5a33ddbb53f4a97bc91aff3c597a6364b0b5f3a755d2b48600591d65c93002069b6f15e9bd7e5f45ae7731682f77eee5845a12d3e411
s2c_derived (202 bytes) = 25f427b1e9cd0bb2ca85afa39fec0bda5b86006277015630a29858eaf61e3686e30b2ef0db0623baef461b98fb2139a111bfac0480d73c7980c3477af21e1654a35e79e9dbea2a90100ecdce6f91e66986071e601d6db56548d8b11ee1dd1751e9525bbc4eeff34c5f07234ee3ef33963f000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f7a2fb63f9453739d838c394a881d1e5d3fbde3ececd0c40be7cc6f604097afaf8

# nonce_mode != 0（随机模式）
c2s_random (283 bytes) = b3b2cd94f18770ccccf51e193412b169cdb243349aac8fa5b24c6b7d0d5d8d8df9872c369db570a27bfffb500a1e5ec4aa0e3ace9abb57338036e51d56a5516caebdee3368b0ccc8f7a309b6e3d8dae3e5c517022685e36273f8f2b3ef860fb5bc0ddaad21b29f1f74233ded5bbcbe3a21000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f75a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a988a2a8ad4f33fdef1813a08917b042a31eb4a5010bc0810b796f341c32cf72a3ed65e74f6cb9dca8f3ff3d90f6c2632f04e5b77f2c0d9ca4e85800084bce1936a9f9438d1b46236f3a752e32d28b7ca7763c65ea157a65fac
s2c_random (226 bytes) = 4ae6ecfb7f4f2c8bcbf5cbe0405fd31963c16536f66ce212eb8852e4027a4147020435cfd982f5d872fdb2037e674dea33ee524f4115ad53003bb96b3e6255297d3991172226a120d6b2b5011dbbfcc839c5bd122490a1f936b1f274c9d62056eb34f675287a8ecf4ce96a22f23f11dd26000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f75a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a8b2c709d5e932c8db67c4fce1748fc35ab077e5fa41300a426ae452beb446fb9

# CA 握手响应（171 字节，明文）= server_ed_pk | ca_signature
ca_cert (171 bytes) = 2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e2900b8e71828e173f1d59d03ca110a9427a828949f400680a8ab48ed438ceb357e7336930175a937b246ad2cea53ac30d3fd1dd8a9a6fc4a4b78005df5ba0dca63e5b7d68c08998edc2ceb0c6a22c939ff25101a4e0de866297b107df163d0017a50f927f8d428f25b55f779745774c6e0c83700

# SESSION 握手
session_client_hello (227 bytes) = 0bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f7b95982b46f9bebc5675733aafe2f92f059660869ec93bcd50ec83d3d714c3ca5cc341c9e0ad4594d281982938cdf2d2b195f4c19698a0935002d0b4c5c45983f759d567adc689ddfd531e16e29ef0d3ac941adf2a62965e511f94bd81921415efdfbeb6aedee8029d21704be7d4e7d6a4c004b520196cbaeb39777e16ba5552eb132ed99be7927e9d67b5a3d65e4a0a11abc1b37cbc006b651b83adb0b9ec7fa3553e76fd710a457282d00
session_server_response (341 bytes) = 0bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f7a086de619b7ea1563813be8eb8e49880a86ad7f7e2a73fadb05072730aeded320dde0bb598d641bd44126bf854e4d4a7dc59cfeae20d490000b5bc28f050cd55303fa2713ac97e33494be5c1495dbb216142287bd4bdc0a72c8d8d18c05546cc0156a9f0816c82d49737540929e9abd030002eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e2900b8e71828e173f1d59d03ca110a9427a828949f400680a8ab48ed438ceb357e7336930175a937b246ad2cea53ac30d3fd1dd8a9a6fc4a4b78005df5ba0dca63e5b7d68c08998edc2ceb0c6a22c939ff25101a4e0de866297b107df163d0017a50f927f8d428f25b55f779745774c6e0c83700
session_aead_key (32 bytes) = 42c5a478e4b23f83147f5f0f1b30ea5cb6448936d17ce73a8c4a02160e90df94

# SESSION 数据包（固定会话密钥 + 随机 nonce = 24 字节的 0x5A）
session_c2s (170 bytes) = 4978c7560b73f31791da7b3d8efc4f836f96428b02ec5077b228d6dda926f3b8e9675d419c2530e4b33b96deb12b0a26be9963755aa9af3d80b84498a80c8762cae150f2d6d0bd0c68854a93a80eab4bc289637373f60dba564b1be65d6df5842618e41a5c983b7fb4828a617c0e01c11c005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a2b058073dd6238fcfea2429d88cdef85d7a6fab9e90e6b6b432f3b9cd1ac3e8a
session_s2c (170 bytes) = 81afe1309263696339a58c28c83217276a94070b0b1c28e798004d1f04a5811cb633dd62e9c2ad35a5769719e0ff23f73b89be6ddd19ac60804599500d9e6f680670e7894a465ecd54945935a7b7148cd13be58d84a8bcf5c6d1f68c90cd66c4aaa6985330c5b9eb967ab356511184ab30005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a2b058073dd6238fcfea2429d88cdef85d7a6fab9e90e6b6b432f3b9cd1ac3e8a
```

注意：

- 这组向量目前只有 C 实现可以复现。Go 和 Python 的实现同步之后，它们也必须逐字节复现这些结果。
- CA 握手后的第一个数据包与 Layer 3 派生模式的 `c2s_derived` 完全相同。两种层的身份密钥相同，并且派生模式不消耗随机数。
- SESSION 的数据包始终使用随机 nonce，所以两个方向的包都含有 24 字节的 0x5A。
- 同一方向的两个向量使用相同的一次性 X448 密钥对，因为固定的随机源每次都返回相同的字节。

## 混合变体（naionmix）

`c/naion/naionmix.h` 实现本协议的混合变体：**身份签名用 Ed448，密钥交换用 X25519**（plan08 的 M1）。"mix" 指两种角色落在两条曲线上——每个数据包用 Ed448 身份密钥签名，每次 Diffie–Hellman 都在 X25519 上进行。它不是 M3 那种"两套算法并行再合并"的混合：每个任务只用一条曲线。

选择这种组合的理由与部署方式见 plan08。该变体目前只有 C 实现。

### 密钥

静态 X25519 密钥由身份种子派生，所以部署和备份都不变：

```text
identity seed (32)
  ed key pair : naion448_sign_keypair(seed)            (Ed448, pk 57 / sk 57)
  static x key pair:
    static_xsk = SHAKE256("naionmix.csm.key" || seed)[0 .. 32)
    static_xpk = X25519(static_xsk, base point)        (32)
one-time x key pair per packet : naion_box_keypair     (32 / 32)
```

静态公钥无法从 Ed448 公钥算出来，所以它跟着身份公钥一起传输（见下）。到达时不做额外检查：坏的静态公钥在它被用于 X25519 时报错（naion 的 X25519 拒绝小阶公钥）。

### 线格式

包模式（Layer 3 和 Layer 4）：

```text
packet      = signature(114) | session_xpk(32) | [nonce(24) |] mac(16) | ciphertext
c2s plain   = client_ed_pk(57) | client_xpk(32) | payload
s2c plain   = payload
```

- `signature` 是发送方身份私钥对它之后全部内容的 Ed448 签名；`session_xpk` 是本包的一次性 X25519 公钥，同时是 AEAD 的 AAD。
- 共享密钥是 `X25519(发送方的一次性私钥, 接收方的静态公钥)`。
- Layer 3 的客户端配置要同时放服务器的两个公钥（`naionmix_csm_client_create` 比 `naion448_csm_client_create` 多一个参数）。

CA 握手（Layer 4）：

```text
m1 = server_ed_pk(57) | server_xpk(32) | ca_signature(114)      (203 bytes)
ca_signature = Ed448_sign(ca_sk, server_ed_pk || server_xpk)   (message length 89)
```

SESSION（Layer 5）：

```text
client_hello    = client_session_xpk(32) | client_ed_pk(57) | signature(114)      (203 bytes)
server_response = server_session_xpk(32) | signature(114) | m1(203)               (349 bytes)
data packet     = signature(114) | nonce(24) | mac(16) | ciphertext
```

会话密钥由两个临时 X25519 公钥的共享密钥派生（见下）；`m1` 与 CA 握手的证书是同一种格式。其余规则（验证链、签名的覆盖范围、先验签后解密、随机 nonce）与 SESSION 一节相同。

### 尺寸

| 项目（字节） | naion | naion448 | naionmix |
|---|---|---|---|
| 签名 | 64 | 114 | 114 |
| 一次性 X 公钥 | 32 | 56 | 32 |
| 身份公钥 | 32 | 57 | 57 |
| 静态 X 公钥（随包或随证书传输） | 不传输 | 不传输 | 32 |
| 固定开销（派生 nonce / 随机 nonce） | 112 / 136 | 186 / 210 | 162 / 186 |
| 客户端到服务端的明文前缀 | 32 | 57 | 89 |
| 最小包长，客户端到服务端（派生 / 随机） | 144 / 168 | 243 / 267 | 251 / 275 |
| 客户端到服务端最大载荷（派生 / 随机） | 880 / 856 | 781 / 757 | 773 / 749 |
| 服务端到客户端最大载荷（派生 / 随机） | 912 / 888 | 838 / 814 | 862 / 838 |
| CA 证书 | 96 | 171 | 203 |
| SESSION 握手（client_hello / server_response） | 128 / 192 | 227 / 341 | 203 / 349 |
| SESSION 每包开销 / 最大载荷 | 104 / 920 | 154 / 870 | 154 / 870 |

所有消息都在 1024 字节以内。三个变体的派生标签互不相同，收错变体的包一定失败。

### 密钥派生函数

形式与 naion448 相同（SHAKE256、`xpk` 参与派生），但标签不同：

```text
数据包（Layer 3 和 Layer 4）：
kdf_out[56] = SHAKE256("naionmix.csm.kdf" || shared[32] || xpk[32])
ekey  = kdf_out[0 .. 32)
nonce = kdf_out[32 .. 56)

会话（Layer 5）：
aead_key[32] = SHAKE256("naionmix.sess.kdf" || shared[32] || client_xpk[32] || server_xpk[32])[0 .. 32)
```

`xpk` 是本包的一次性 X25519 公钥（与 AAD 同值）；`client_xpk` 和 `server_xpk` 是握手双方的临时公钥，顺序固定为客户端在前。

### 测试向量

输入（与 curve448 版本相同的规则）：

```text
Client 种子 = 32 字节，每个字节是 0x01
Server 种子 = 32 字节，每个字节是 0x02
CA 种子     = 32 字节，每个字节是 0x03
随机源      = 每次调用都把整个缓冲区填成 0x5A
payload     = 16 字节：00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
```

期望输出（身份公钥与 naion448 的向量相同，因为 Ed448 的种子派生一致；静态公钥和其余全部不同）：

```text
server_ed_pk (57 bytes) = 2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e2900
client_ed_pk (57 bytes) = b95982b46f9bebc5675733aafe2f92f059660869ec93bcd50ec83d3d714c3ca5cc341c9e0ad4594d281982938cdf2d2b195f4c19698a093500
ca_ed_pk (57 bytes) = 514c9911da1e082313bccebb9129571ac1cd6e73f4e6543fafb9f40334c9e4396ad006589694301e0d715f4f3c841cc0ab558a37fb3e4acc00
server_xpk (32 bytes) = 13f466fdd758f12b3ff76077fef68a741d107ffdd620dc51fcda2464afdf066a
client_xpk (32 bytes) = 26ff916f09678674fbb66c9d67051c522562c0413476114eb9dc3f7e48d83d40
ca_signature(server_ed_pk || server_xpk) (114 bytes) = 7e3455a8cc23296cf03c76df77e19e74369098de962898e8b53eecd203d8556fb54831856ad4c21773895fab952b99e7eab1f09e849b95c78026f66a832b268d60d78c04c5569453009ef0e510cf50e6ce7f6c0dcb3069afc9a29cc52f18999b4040e3cc0d52947ad4363780a4ccbe6c2e00

# nonce_mode = 0（派生模式，压缩模式）
c2s_derived (267 bytes) = 4472993ced15787581f5b3aeaaaa83a9841a3fc4c4492c7e585eae696c2efcb4f172b5e4d47c93da1e4b5e507b54eade8b08e85c8867aea200e4551c2daf3c3c93f37f447fb886bb7dd4fab370949f0b1eca42258ea2bc8d42f967a098edc08087c7590c6c085f600a690f23f63987a61e00b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c0c590c973586a6fb552f5155bcb1c6c71c5923e0f5b21e9f31da19b4a790b248114fecabf3b81179c6dafa87a467e54ab8d7acd16d97a1c82609d48351f4b9ce821ed1f31d82484239e19d2eaf7939418f3c6039f66063e1c35139d57b4334935f23d3c3cc2cdaaa998c800a2670d8311dafac02d28b315784
s2c_derived (178 bytes) = b0ab43d0dd3c944fb6b2bed94128344ac7b054738baa9a3caaa17fa76a80c1e4715ea9fc835e7b99f752e91ce5907a40ea99b5ca6996c84080d116d205f954f5a315ea8d316aba4372c9f3699fa84c50085fdbc63e1aad0238f8ac9e73106e3377efc2a6e2793845bfc94988a8cbab400700b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c32dc396efb7d963e46724cb5f0de5b7ece7dfacd785f6e13e5f8d7222a798d7e

# nonce_mode != 0（随机模式）
c2s_random(291) = 4643dbbc0e552e868475a373b67c09692219f854fd9335b478c85307e7fbdc5162e2410284f757317484e1048ccdcba528560f614bed877280299a564d1ae07f5c3f43c344aa9bcffd97220cf1d9a5d29d27e0b58fe05469b597a9247b177136a217d92611f577ee9e3e205958be5eef2d00b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5ac85bcad5fdee00719fe6fc588df14921ed1e2e0da05c8eda9cd34199304fa4245150926a13c2b7a4794796c5544665cdd5bc7ec0b04ce4e25237eb1aa7b20c876ade3c26a19ab1399ca3a185202ce3c5f5634174e85b6605800e2211f8466f074db0741d5ef824b37905d89bd3978d9eb6cc4e0d17f4060cf1
s2c_random (202 bytes) = 09ee8aa23c45a0b91936dce014a69b6c8afad8039db1df656e9de6427a172cacef2eea621682453097bc8d55137aceb55401ce27d6c49fc280f43ccf1c2ef2ee1ea9fd27977885ee7eac428bfeec1bd2feded5d912005297420675b7775ad864b4f2238c348b2cf863636797d3e21f521500b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a03543fa7b49e2519e7965e0ac2775c7fff5f605cd69f05b4a02d4f0b6f3d1f1b

# CA 握手响应（203 字节，明文）= server_ed_pk | server_xpk | ca_signature
ca_cert (203 bytes) = 2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e290013f466fdd758f12b3ff76077fef68a741d107ffdd620dc51fcda2464afdf066a7e3455a8cc23296cf03c76df77e19e74369098de962898e8b53eecd203d8556fb54831856ad4c21773895fab952b99e7eab1f09e849b95c78026f66a832b268d60d78c04c5569453009ef0e510cf50e6ce7f6c0dcb3069afc9a29cc52f18999b4040e3cc0d52947ad4363780a4ccbe6c2e00

# SESSION 握手
session_client_hello (203 bytes) = b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2cb95982b46f9bebc5675733aafe2f92f059660869ec93bcd50ec83d3d714c3ca5cc341c9e0ad4594d281982938cdf2d2b195f4c19698a0935004c71e184f6c5bb40aa6d011062112c64f2a057e9579fd1433104ea2972d3f2618d873be0f5d8c3e6a1edb41692d519a7e655b3b316530641805915a0ede1f8eaa55491a0b7c4f807772900890dbc81fe538d225360d38012362ac1d5119cc0ed7a251f17bcb3f9ba833a8c0e64e135213400
session_server_response (349 bytes) = b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2cfe9e5baf3ee32b5f19a26b11b34c94334ada580d047876cee1d6ca8605f45c1eb444a67b15fad04815b340b895f9e53b9fc928e19bf18670002e8e53df6922982aeee55352f8a6966d60c4fc060428f5c3c0103e6a6dc3a70176e977fcd99817cefadffe32f5733cecdc9c0064d81d1f0b002eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e290013f466fdd758f12b3ff76077fef68a741d107ffdd620dc51fcda2464afdf066a7e3455a8cc23296cf03c76df77e19e74369098de962898e8b53eecd203d8556fb54831856ad4c21773895fab952b99e7eab1f09e849b95c78026f66a832b268d60d78c04c5569453009ef0e510cf50e6ce7f6c0dcb3069afc9a29cc52f18999b4040e3cc0d52947ad4363780a4ccbe6c2e00
session_aead_key (32 bytes) = a48fc68529aeca44f7be56bc01ab0ffe6bebe67aa82dec117fb16341bca71c73

# SESSION 数据包（固定会话密钥 + 随机 nonce = 24 字节的 0x5A）
session_c2s (170 bytes) = 1c2b1995805c4c8a9a58a5c52bd910e749c5cae1316850365936468a82987b94f2a658bcf52c2604d7125dbc410bf894e253ce047991a80000ac158edb52455b60f00fc6ca0d87f8c57557196bfddc230d8c5213432c315d32abe476f83f7d68881aa8cd0995d817c72a1345f23118930d005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a78020ed4cfc49a6319cf980bae893fa162aa7bcb3df196b4f6d49ccee7ef08b9
session_s2c (170 bytes) = b3a840951cc07cd36797fb6164062919e4dc2b928ad4824ae0f4ada7e12a950f26a9da905bfbed8ee84ace190c350c39071b0e05b13af7390051c417af7d355696cb011d60a4a4351124f3a9a76b952d2a84b436dd52f63177fd65fd024624b3768e82e10dd49282961099955c924b9a04005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a78020ed4cfc49a6319cf980bae893fa162aa7bcb3df196b4f6d49ccee7ef08b9
```

注意：

- 这组向量目前只有 C 实现可以复现，已用纯 Python（标准库）独立复算核对（逐字节相同），向量里的全部 Ed448 签名已用 OpenSSL 独立验证（plan08 10.3）。
- CA 握手后的第一个数据包与 Layer 3 派生模式的 `c2s_derived` 完全相同（两种层的身份密钥相同，派生模式不消耗随机数）。
- SESSION 的数据包始终使用随机 nonce，两个方向的包都含有 24 字节的 0x5A；两个临时密钥对来自同一个固定的随机源，所以 `client_hello` 和 `server_response` 开头的临时公钥相同。
- 同一方向的两个数据包向量使用相同的一次性 X25519 密钥对，因为固定的随机源每次都返回相同的字节。

## 跨语言一致性

`naion.h`、`csm.py`、`csm.go` 应实现同一协议：

- 相同的外层包布局。
- 相同的方向性明文布局。
- 相同的 AEAD associated data。
- 相同的 detached signature 覆盖范围。
- 相同的 nonce 模式语义，以及相同的派生 nonce 计算方式。
- 相同的 UDP 大小预算。
- 都逐字节复现「测试向量」一节里的结果。

## 本协议不包含的内容

本文档不定义：

- 应用层消息类型。
- 协议版本元数据。
- 时间戳或重放拒绝策略。
- 多 Client 的 Server session table 行为。
- HTTP、HTTPS 或 raw UDP socket 等传输绑定方式。

这些都属于 CSM 之上的服务侧或应用侧策略。

