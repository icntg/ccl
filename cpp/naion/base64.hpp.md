# base64.hpp

严格的 base64（RFC 4648）：标准字母表（带 `=` 填充）与 URL 字母表（`-`、`_`，无填充）。
纯头文件、平台无关、C++11。

## 为什么必须"严格"

一段字节只有一种合法文本。PEM 体、JWT 的三段都是**被签名的文本**：如果两段文本能
解码出相同字节，攻击者就可以改写文本而不破坏签名。所以解码只接受规范形式：

- 只允许字母表字符；`=` 只能作为最后一组的填充（标准字母表）；
- 长度是 4 的倍数（标准），或不 ≡1 (mod 4)（URL）；
- 最后一组多出的比特必须为零（`AA` 合法、`AB` 非法：二者解码同值，但只有 `AA` 规范）。

## 接口

```cpp
namespace cpl::base64 {
    std::string     Encode(const Stream &bytes);      // 标准，带填充
    Result<Stream>  Decode(const std::string &text);
    std::string     EncodeUrl(const Stream &bytes);   // URL，无填充（JWT 段的形式）
    Result<Stream>  DecodeUrl(const std::string &text);
}
```

- 失败返回 `Error::OutOfRange`，reason 以 `[X] base64: ` 开头并写明是哪个字母表。
- 空串是"零字节"的规范文本：编解码都合法。
- 不打开文件、不调用平台 API。

## 与 cpl::strings::Base64 的关系

`cpl::strings`（`cpl::codec::Base64`）是宽松的通用工具（`isalnum` 受 locale 影响、不校验
尾部比特），适合内部数据。本模块面向**外部输入**，与它互为独立参照：测试用例
（`test/test_base64.cpp`）在合法文本上比对两者一致，在非法文本上只有本模块拒绝。
