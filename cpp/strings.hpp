#ifndef CPL_STRINGS_HPP_JUSTICE_TENSION_STRONGER_MOISTURE_BRIGHTLY_CULTURE_ENCHANTED_GALLERY
#define CPL_STRINGS_HPP_JUSTICE_TENSION_STRONGER_MOISTURE_BRIGHTLY_CULTURE_ENCHANTED_GALLERY

#include <cinttypes>
#include "base.hpp"
#include "../../c/utility/crypto/crypto.h" // the length codec of the C layer
#include "../../c/vendor/codec/base64.h"
#include <string>
#include <vector>
#include <cstdarg>
#include <tuple>
#include <cstring>
#include <cwchar>
#include <cctype>

namespace cpl {
    namespace strings {
        class Errors final {
        public:
            static constexpr int64_t base = static_cast<int64_t>(1) << 32;
            static constexpr cpl::Error::CodeDef UnHexlifyStringLengthOdd = {base | 1};
            static constexpr cpl::Error::CodeDef DecodeLengthAsUTF8 = {base | 2};
            static constexpr cpl::Error::CodeDef StringFormat = {base | 3};
            static constexpr cpl::Error::CodeDef UTF16LEBytesToWStringLengthOdd = {base | 6};
        };

        // Forward declaration
        inline Result<std::string> Format(const char *tpl, ...);

        inline Result<std::wstring> Format(const wchar_t *tpl, ...);
    }

    namespace codec {
        // hexlify test pass
        // Both codecs are implemented in the C layer (c/vendor/codec/base64.c); the classes keep the
        // C++ interface, its error codes and the forms of text each one accepts.
        class Hex final {
        public:
            static Result<std::string> Hexlify(_In_ const void *in, _In_ const size_t size) noexcept {
                if (!in || size == 0) {
                    return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                }
                std::string out{};
                try {
                    out.resize(size * 2);
                    Codec$$$HexEncode(&out[0], in, size, 1);
                } catch (...) {
                    return cpl::Err(cpl::Error(cpl::Error::OutOfMemory, CPL_FILE_AND_LINE));
                }
                return out;
            }

            static Result<std::string> Hexlify(_In_ const Stream &in) {
                return Hexlify(in.data(), in.size());
            }

            static Result<Stream> UnHexlify(_In_ const char *in) {
                if (!in) {
                    return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                }
                const auto n = strlen(in);
                if (n % 2 != 0) {
                    return Err(cpl::Error(strings::Errors::UnHexlifyStringLengthOdd, CPL_FILE_AND_LINE));
                }
                Stream out{};
                out.resize(n / 2);
                size_t errorPos = 0;
                if (0 != Codec$$$HexDecode(out.data(), &errorPos, in, n)) {
                    return Err(cpl::Error(cpl::Error::InvalidArgument, "[X] UnHexlify invalid character" CPL_FILE_AND_LINE));
                }
                return out;
            }

            static Result<Stream> UnHexlify(_In_ const std::string &in) {
                return UnHexlify(in.data());
            }
        };

        // base64encode test pass
        class Base64 final {
        protected:
            // Forms of text: the standard alphabet with '=' padding, and the url alphabet without padding.
            // Decoding is lenient: padding bits that are not zero are ignored.
            enum : uint32_t {
                STANDARD = 0,
                URL = CODEC_BASE64_URL | CODEC_BASE64_NO_PAD
            };

            static Result<std::string> Encode(_In_ const void *in, _In_ const size_t size, const uint32_t flags) {
                if (!in || size == 0) {
                    return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                }
                std::string out{};
                size_t length = 0;
                Codec$$$Base64EncodedSize(&length, size, flags);
                out.resize(length);
                Codec$$$Base64Encode(&out[0], in, size, flags);
                return out;
            }

            // Decodes with the C codec. The reason names the length that is wrong, or the character at fault.
            static Result<Stream> DecodeText(_In_ const char *in, const uint32_t flags) {
                const auto inLen = strlen(in);
                Stream out{};
                out.resize(inLen / 4 * 3 + (inLen % 4 == 2 ? 1 : inLen % 4 == 3 ? 2 : 0));
                size_t outSize = 0;
                size_t errorPos = inLen;
                // An empty text has no length of encoded text.
                const int32_t r = 0 == inLen ? CODEC_ERROR_LENGTH
                                        : Codec$$$Base64Decode(out.data(), &outSize, &errorPos, in, inLen, out.size(), flags);
                if (0 != r) {
                    Result<std::string> es = (CODEC_ERROR_LENGTH == r)
                            ? cpl::strings::Format(
                                "[X] Base64Decode length[%lu] error" CPL_FILE_AND_LINE,
                                static_cast<uint32_t>(inLen)
                            )
                            : cpl::strings::Format(
                                "[X] Base64Decode character at [%lu] is error" CPL_FILE_AND_LINE,
                                static_cast<uint32_t>(errorPos)
                            );
                    if (!es) {
                        return Err(es.error().Append(CPL_FILE_AND_LINE));
                    }
                    return MakeErr(Error::OutOfRange, es.value());
                }
                out.resize(outSize);
                return out;
            }

        public:
            static Result<std::string> Base64Encode(_In_ const void *in, _In_ const size_t size) {
                return Encode(in, size, STANDARD);
            }

            static Result<Stream> Base64Decode(_In_ const char *in) {
                if (!in) {
                    return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                }
                return DecodeText(in, STANDARD);
            }

            // Padding is neither written nor required; text that carries it decodes as well.
            static Result<std::string> UrlSafeBase64Encode(
                _In_ const void *in,
                _In_ const size_t size
            ) {
                return Encode(in, size, URL);
            }

            static Result<std::string> UrlSafeBase64Encode(_In_ const Stream &in) {
                return UrlSafeBase64Encode(in.data(), in.size());
            }

            static Result<Stream> UrlSafeBase64Decode(_In_ const char *in) {
                if (!in) {
                    return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                }
                return DecodeText(in, URL);
            }
        };

        class Length final {
        public:
            /**
             * length codec as utf-8
             */
            static Result<Stream> Encode(_In_ const int64_t length) {
                uint8_t buffer[8] = {};
                size_t nBytes = 0;
                if (0 != Crypto$$$EncodeInteger(length, buffer, &nBytes)) {
                    auto es = cpl::strings::Format(
                        "[X] input length [%" PRId64 "] is out of range" CPL_FILE_AND_LINE, length
                    );
                    if (!es) {
                        return Err(es.error().Append(CPL_FILE_AND_LINE));
                    }
                    return MakeErr(Error::OutOfRange, es.value());
                }
                Ok(Stream(buffer, buffer + nBytes))
            }

            /**
             * length codec as utf-8
             */
            static Result<std::tuple<int64_t, uint8_t> > Decode(_In_ const Stream &stream) {
                if (stream.empty()) {
                    return cpl::Err(cpl::Error(cpl::Error::NoData, CPL_FILE_AND_LINE));
                }
                // Size of the length field, from the leading bits of its first byte. The C decoder
                // takes no size and reads the whole field, so the stream is checked against that
                // size here first.
                uint8_t nBytes = 0;
                const uint8_t header = stream[0];
                if (stream[0] >> 7 == 0) {
                    nBytes = 1;
                } else {
                    for (size_t i = 0; i < 7; i++) {
                        const size_t rn = 7 - i;
                        if (((header >> rn) & 1u) == 0u) {
                            nBytes = i;
                            break;
                        }
                    }
                    if (nBytes == 0) {
                        return cpl::Err(cpl::Error(strings::Errors::DecodeLengthAsUTF8,
                                                   "Invalid UTF-8 length prefix" CPL_FILE_AND_LINE));
                    }
                }
                if (stream.size() < nBytes) {
                    return cpl::Err(cpl::Error(cpl::Error::OutOfRange,
                                               "Insufficient bytes for length field" CPL_FILE_AND_LINE));
                }
                int64_t decodedLength = 0;
                size_t used = 0;
                if (0 != Crypto$$$DecodeInteger(stream.data(), &decodedLength, &used)) {
                    return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "Invalid continuation byte"));
                }
                return std::tuple<int64_t, uint8_t>{decodedLength, static_cast<uint8_t>(used)};
            }
        };

        /**
         * LEB128 (Little-Endian Base 128) unsigned varint codec.
         *
         * Unlike Length's UTF-8 style variable-length encoding: the low 7 bits of each byte are payload, the top
         * bit (0x80) is the continuation bit - set means more bytes follow. Little-endian: low bits first.
         *
         * Value range [0, 1<<63), at most 9 bytes. Used for the length field of dispatchwire TLV
         * (modeled on the multi-byte encoding idea of dhcp packet extension).
         */
        class Leb128 final {
        public:
            static Result<Stream> Encode(_In_ const int64_t value) {
                if (value < 0) {
                    auto es = cpl::strings::Format(
                        "[X] leb128 input [%" PRId64 "] is negative" CPL_FILE_AND_LINE, value
                    );
                    if (!es) {
                        return Err(es.error().Append(CPL_FILE_AND_LINE));
                    }
                    return MakeErr(Error::OutOfRange, es.value());
                }
                Stream out{};
                out.clear();
                uint64_t v = static_cast<uint64_t>(value);
                do {
                    const uint8_t byte = static_cast<uint8_t>(v & 0x7fu);
                    v >>= 7u;
                    if (v != 0u) {
                        // More significant bits remain; set the continuation bit
                        out.push_back(byte | 0x80u);
                    } else {
                        out.push_back(byte);
                    }
                } while (v != 0u);
                // LEB128 encoding of a uint64 takes at most 10 bytes (a 63-bit payload needs 9; the 10th byte holds only the top bit);
                // but this implementation limits the value range to [0, 1<<63), so at most 9 bytes. If a negative value bypassed the check above
                // and kept v non-zero for more than 9 loop iterations - this cannot happen in theory (value<0 is already rejected).
                Ok(out)
            }

            static Result<std::tuple<int64_t, uint8_t> > Decode(_In_ const Stream &stream) {
                if (stream.empty()) {
                    return cpl::Err(cpl::Error(cpl::Error::NoData, CPL_FILE_AND_LINE));
                }
                uint64_t result = 0;
                uint8_t shift = 0;
                uint8_t nBytes = 0;
                for (size_t i = 0; i < stream.size(); i++) {
                    if (nBytes >= 9) {
                        // Still not finished after 9 bytes; the value would exceed [0, 1<<63)
                        return cpl::Err(cpl::Error(cpl::Error::OutOfRange,
                                                   "LEB128 exceeds 9 bytes" CPL_FILE_AND_LINE));
                    }
                    const uint8_t byte = stream[i];
                    result |= static_cast<uint64_t>(byte & 0x7fu) << shift;
                    shift += 7u;
                    nBytes++;
                    if ((byte & 0x80u) == 0u) {
                        return std::tuple<int64_t, uint8_t>{static_cast<int64_t>(result), nBytes};
                    }
                }
                // The stream ended with the continuation bit still set -> truncated
                return cpl::Err(cpl::Error(cpl::Error::OutOfRange,
                                           "LEB128 truncated (continuation bit set at end)" CPL_FILE_AND_LINE));
            }
        };
    }

    namespace strings {
        inline Result<std::string> VFormat(
            _In_ const char *tpl,
            _In_ va_list ap
        ) {
            static constexpr auto delta = 256;
            if (tpl == nullptr) {
                return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
            }
            std::vector<char> buffer{};
            size_t len = strlen(tpl) + delta;

            while (true) {
                buffer.resize(len);
                va_list ap_copy;
                va_copy(ap_copy, ap);
                const int nWritten = vsnprintf(buffer.data(), len, tpl, ap_copy);
                va_end(ap_copy);

                if (nWritten < 0) {
                    len = len * 2;
                    if (len > (1u << 20)) {
                        return cpl::Err(cpl::Error(Errors::StringFormat, "vsnprintf failed" CPL_FILE_AND_LINE));
                    }
                    continue;
                }
                if (static_cast<size_t>(nWritten) >= len) {
                    len = static_cast<size_t>(nWritten) + delta;
                    continue;
                }
                return std::string{buffer.data(), static_cast<size_t>(nWritten)};
            }
        }

        inline Result<std::wstring> VFormat(
            _In_ const wchar_t *tpl,
            _In_ va_list ap
        ) {
            static constexpr auto delta = 256;
            if (tpl == nullptr) {
                return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
            }
            std::vector<wchar_t> buffer{};
            size_t len = wcslen(tpl) + delta; // initial buffer size
            while (true) {
                buffer.resize(len);
                va_list ap_copy;
                va_copy(ap_copy, ap);
                const int nWritten = vswprintf(buffer.data(), len, tpl, ap_copy);
                va_end(ap_copy);
                if (nWritten < 0) {
                    len = len * 2;
                    if (len > (1u << 20)) {
                        return cpl::Err(cpl::Error(Errors::StringFormat, "vswprintf failed"));
                    }
                    continue;
                }
                if (static_cast<size_t>(nWritten) >= len) {
                    len = static_cast<size_t>(nWritten) + delta;
                    continue;
                }
                return std::wstring{buffer.data(), static_cast<size_t>(nWritten)};
            }
        }

        inline Result<std::string> VFormat(_In_ const char *tpl, ...) {
            va_list args;
            va_start(args, tpl);
            const auto ret = VFormat(tpl, args);
            va_end(args);
            return ret;
        }

        inline Result<std::wstring> VFormat(_In_ const wchar_t *tpl, ...) {
            va_list args;
            va_start(args, tpl);
            const auto ret = VFormat(tpl, args);
            va_end(args);
            return ret;
        }

        /**
         * Simplified helper
         * @param tpl
         * @param ...
         * @return
         */
        inline Result<std::string> Format(const char *tpl, ...) {
            va_list args;
            va_start(args, tpl);
            const auto ret = VFormat(tpl, args);
            va_end(args);

            return ret;
        }

        inline Result<std::wstring> Format(const wchar_t *tpl, ...) {
            va_list args;
            va_start(args, tpl);
            const auto ret = VFormat(tpl, args);
            va_end(args);

            return ret;
        }

        inline Stream WStringToUTF16LEBytes(const std::wstring &ws) {
            // Get pointer to wchar_t data.
            const auto *pData = reinterpret_cast<const uint8_t *>(ws.c_str());

            // Total byte count: wchar count * sizeof(wchar_t).
            const size_t byteCount = ws.length() * sizeof(wchar_t);

            // Build byte vector.
            return Stream{pData, pData + byteCount};
        }

        inline Result<std::wstring> UTF16LEBytesToWString(const Stream &stream) {
            if (stream.empty()) return L"";

            // Byte length must be aligned to wchar_t size.
            if (stream.size() % sizeof(wchar_t) != 0) {
                return Err(cpl::Error(strings::Errors::UTF16LEBytesToWStringLengthOdd, CPL_FILE_AND_LINE));
            }

            // Number of wide characters.
            const size_t charCount = stream.size() / sizeof(wchar_t);

            // Construct wstring from raw bytes.
            return std::wstring{
                reinterpret_cast<const wchar_t *>(stream.data()), // byte buffer as wchar_t
                charCount // number of characters
            };
        }


        inline std::string Trim(const std::string &str) {
            const size_t first = str.find_first_not_of(" \t\n\r\f\v");
            if (first == std::string::npos) {
                return "";
            }
            const size_t last = str.find_last_not_of(" \t\n\r\f\v");
            return str.substr(first, last - first + 1);
        }

        inline std::vector<std::string> Split(const std::string &str, const std::string &delim) {
            if (delim.empty()) {
                return std::vector<std::string>{str}; // Empty delimiter: return source string.
            }
            std::vector<std::string> tokens;
            size_t prev = 0, pos = 0;
            do {
                pos = str.find(delim, prev);
                if (pos == std::string::npos) { pos = str.length(); }
                std::string token = str.substr(prev, pos - prev);
                // if (!token.empty()) { tokens.push_back(token); }
                tokens.push_back(token);
                prev = pos + delim.length();
            } while (pos < str.length() && prev < str.length());
            return tokens;
        }

        inline std::string Join(const std::vector<std::string> &array, const std::string &delim) {
            if (array.empty()) {
                return "";
            }
            if (array.size() == 1) {
                return array[0];
            }
            //
            {
                std::string buffer{};
                for (auto &s: array) {
                    buffer += s;
                    buffer += delim;
                }
                const auto n = buffer.length();
                return buffer.substr(0, n - delim.length());
            }
        }

        inline bool IsDigital(const std::string &s) {
            // return all_of(s.begin(), s.end(), isdigit);
            for (const unsigned char ch: s) {
                if (ch < '0' || ch > '9') {
                    return false;
                }
            }
            return true;
        }

        inline char Upper(const char c) {
            if (c >= 'a' && c <= 'z') {
                return static_cast<char>(c - 'a' + 'A');
            }
            return c;
        }

        inline void Upper(std::string &str) {
            for (size_t i = 0; i < str.length(); i++) {
                const auto ch = str[i];
                if (ch >= 'a' && ch <= 'z') {
                    str[i] = static_cast<char>(ch - ('a' - 'A'));
                }
            }
        }

        inline std::string ToUpper(const std::string &str) {
            auto s = str;
            Upper(s);
            return s;
        }

        inline void Lower(std::string &str) {
            for (size_t i = 0; i < str.length(); i++) {
                const auto ch = str[i];
                if (ch >= 'A' && ch <= 'Z') {
                    str[i] = static_cast<char>(ch + ('a' - 'A'));
                }
            }
        }

        inline std::string ToLower(const std::string &str) {
            auto s = str;
            Lower(s);
            return s;
        }

        inline bool EndsWith(const std::string &str, const std::string &suffix) {
            if (suffix.length() > str.length()) {
                return false;
            }
            for (size_t i = 0; i < suffix.length(); i++) {
                auto n = suffix.length() - 1 - i;
                auto m = str.length() - 1 - i;
                if (str[m] != suffix[n]) {
                    return false;
                }
            }
            return true;
        }

        inline bool StartsWith(const std::string &str, const std::string &prefix) {
            if (prefix.length() > str.length()) {
                return false;
            }
            for (size_t i = 0; i < prefix.length(); i++) {
                if (str[i] != prefix[i]) {
                    return false;
                }
            }
            return true;
        }

        inline Result<const char *> StrInStr(const char *mainStr, const char *subStr) {
            if (!mainStr || !subStr) {
                return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
            }
            auto *cp = mainStr;
            const char *s1{}, *s2{};
            if (!*subStr) {
                return cp;
            }
            while (*cp) {
                s1 = cp;
                s2 = subStr;
                while (*s1 && *s2 && Upper(*s1) == Upper(*s2)) {
                    s1++, s2++;
                }
                if (!*s2) {
                    return cp;
                }
                cp++;
            }
            return Err(cpl::Error(cpl::Error::NoData, "[X] StrInStr substring not found" CPL_FILE_AND_LINE));
        }

        inline std::string ReplaceAll(const std::string &str, const std::string &from, const std::string &to) {
            if (from.empty()) {
                return str; // Avoid empty-delimiter edge case.
            }
            std::vector<std::string> t = Split(str, from);
            return Join(t, to);
        }
    }
}

#endif //CPL_STRINGS_HPP_JUSTICE_TENSION_STRONGER_MOISTURE_BRIGHTLY_CULTURE_ENCHANTED_GALLERY
