# pem.hpp

PEM：DER 的文本形式，带标签的标记行。纯头文件、平台无关、C++11。

## 形式

```
-----BEGIN CERTIFICATE-----
<AQID...base64 体，每行 64 字符>
-----END CERTIFICATE-----
```

## 接口

```cpp
namespace cpl::pem {
    enum : int64_t { PemError = 0x40000002 };

    std::string  Encode(const char *label, const Stream &der);
    Result<Stream> Decode(const std::string &text, const char *label);
    std::string  EncodeAll(const char *label, const std::vector<Stream> &ders);
    Result<std::vector<Stream>> DecodeAll(const std::string &text, const char *label);
}
```

- 标签由调用方传入：cert.hpp 只用 `CERTIFICATE` 与 `PRIVATE KEY`。
- **输出**：每行 64 字符、`\n` 换行、末尾带换行——与 Go/OpenSSL 输出一致。
- **输入（严格）**：
  - 接受 `\n` 与 `\r\n`；块前后的说明文字允许（`openssl x509 -text` 的输出）；
  - 标签必须与期望一致，否则报错并写明实际遇到的标签（`RSA PRIVATE KEY`、
    `OPENSSH PRIVATE KEY` 等因此被拒）；
  - 体只允许 base64 字符，拼接后必须是规范 base64（交给 `base64.hpp` 校验）；
  - 空体、缺 END 行、BEGIN 行残缺都是错误。
- `EncodeAll`/`DecodeAll` 处理同一标签的多个块——证书链文件的形态。
- 不碰文件：进出都是内存字符串。

## 错误

失败返回 `PemError`，reason 形如 `[X] pem: <缺陷> pem.hpp:<行>`。

## 依赖

`cpl/base.hpp` 与 `cpl/naion/cpp/base64.hpp`。测试：`test/test_pem.cpp`。
