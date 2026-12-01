# der.hpp

DER（ASN.1 的唯一编码规则）：一次读写一个 TLV（Tag-Length-Value）。
纯头文件、平台无关、C++11。

## 读取

```cpp
namespace cpl::der {
    enum : int64_t { DerError = 0x40000001 };

    Result<Element>              ReadHeader(const uint8_t *data, size_t size);
    Result<std::vector<Element>> Split(const uint8_t *content, size_t size);
    bool                         IsWellFormed(const uint8_t *data, size_t size, int depth);
    bool                         ReadX509Time(const Element &element, int64_t *unixSeconds);
}
```

读取器只接受 DER 允许的形式：

- 一个标识字节（标签号 ≤ 30），拒绝高位标签形式；
- 长度用短格式，或 1–4 字节且编码值 ≥ 128 的长格式；拒绝不定长（`0x80`）、保留字节
  （`0xFF`）、超长编码（前导零、短值用长式）、截断。

`Element` 里的指针指向输入缓冲区，不复制。

## 写入

```cpp
    Stream Tlv(uint8_t tag, const Stream &content);   // 最短长度形式
    Stream Sequence(const std::vector<Stream> &items);
    Stream Set(const std::vector<Stream> &items);
    Stream Integer(int64_t value);                    // 最短补码
    Stream Boolean(bool value);                       // 01 01 FF / 01 01 00
    Stream BitString(const Stream &octets);           // 未用比特数为 0
    Stream OctetString(const Stream &octets);
    Stream DirectoryString(const std::string &text);  // 可打印→PrintableString，否则 UTF8String
    Stream Oid(const std::vector<uint8_t> &contentOctets);
    Stream UtcTime(int64_t unixSeconds);
    Stream GeneralizedTime(int64_t unixSeconds);
    Stream X509Time(int64_t unixSeconds);             // 1950–2049 用 UTCTime
```

写入函数不会失败，直接返回字节。**写即读之逆**：读过的内容再写出来逐字节相同
（读取器拒绝一切非最短形式）。

## X.509 时间

只接受 RFC 5280 的两种形式：UTCTime `YYMMDDHHMMSSZ`（YY≥50 为 19XX，否则 20XX）与
GeneralizedTime `YYYYMMDDHHMMSSZ`。无小数秒、无时区偏移、无闰秒。年份超出 0–9999 的
时刻无法编码——`Certificate::Issue` 通过"写后读回"校验拒绝这种模板。

## 错误

读取失败返回 `DerError`，reason 形如 `[X] der: <缺陷> der.hpp:<行>`。

## 依赖

只依赖 `cpl/base.hpp`（`Stream`/`Result`）。不依赖 naion，将来可挪到通用目录。
测试：`test/test_der.cpp`（含与逐日计数参考实现的互逆验证）。
