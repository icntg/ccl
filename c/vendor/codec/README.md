hex 与 base64 编码

base64 由一个引擎实现：`Codec$$$Base64Encode` / `Codec$$$Base64Decode`，用 flags 选择字母表
（`CODEC_BASE64_URL`）、是否填充（`CODEC_BASE64_NO_PAD`）和严格模式（`CODEC_BASE64_STRICT`：只接受一个
字节串的规范文本）。`Codec$$$UrlSafeBase64*` 是 C 层一直在用的形式：url 字母表，带 `=` 填充。

hex：`Codec$$$HexEncode`（小写，或大写）和 `Codec$$$HexDecode`（两种大小写都接受）；
`Codec$$$Base16Encode` 是小写编码。
