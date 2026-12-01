/*
 * base64.hpp
 * Strict base64, RFC 4648: the standard alphabet with '=' padding and the URL alphabet
 * ('-' and '_') without padding. Header-only, platform independent, C++11.
 *
 * Decoding accepts only the canonical text of a byte string:
 *   - only the characters of the alphabet, and '=' only as the padding of the last group;
 *   - a length that is a multiple of four (standard) or not one modulo four (url);
 *   - no redundant bits after the octets of the last group.
 * Every byte string has exactly one canonical text, so encoding a decoded value again
 * reproduces the input byte for byte. This is what a verifier of a signed text needs:
 * the signature covers the text, and two texts must never decode to the same bytes.
 *
 * The module never opens a file and calls no platform API. A failure is reported with
 * Error::OutOfRange; the reason names the alphabet it rejected.
 */

#ifndef CPL_BASE64_HPP_LANTERN_ORCHARD_MEADOW_PICNIC_VERTEX_CANYON
#define CPL_BASE64_HPP_LANTERN_ORCHARD_MEADOW_PICNIC_VERTEX_CANYON

#include <cstddef>
#include <cstdint>
#include <string>

#include "../../base.hpp"

namespace cpl {
    namespace base64 {
        namespace impl {
            // The value of a character in one of the two alphabets, or -1 when the character
            // belongs to neither.
            inline int SymbolValue(const char c, const bool url) {
                if (c >= 'A' && c <= 'Z') {
                    return c - 'A';
                }
                if (c >= 'a' && c <= 'z') {
                    return c - 'a' + 26;
                }
                if (c >= '0' && c <= '9') {
                    return c - '0' + 52;
                }
                if (c == '-') {
                    return url ? 62 : -1;
                }
                if (c == '_') {
                    return url ? 63 : -1;
                }
                if (c == '+') {
                    return url ? -1 : 62;
                }
                if (c == '/') {
                    return url ? -1 : 63;
                }
                return -1;
            }

            // Decodes text symbol by symbol and checks that the bits after the last octet are
            // zero. symbolCount is the number of real symbols; the caller has dealt with the
            // '=' padding and with the length of the text.
            inline bool DecodeSymbols(const std::string &text, const size_t symbolCount, const bool url,
                                       Stream &out) {
                uint32_t accumulator = 0;
                unsigned int pendingBits = 0;
                for (size_t i = 0; i < symbolCount; i++) {
                    const int value = SymbolValue(text[i], url);
                    if (value < 0) {
                        out.clear();
                        return false;
                    }
                    accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
                    pendingBits += 6;
                    if (pendingBits >= 8) {
                        pendingBits -= 8;
                        out.push_back(static_cast<uint8_t>((accumulator >> pendingBits) & 0xFF));
                    }
                }
                // The bits of the last symbol that do not belong to an octet must be zero.
                if (pendingBits > 0 && (accumulator & ((1u << pendingBits) - 1u)) != 0) {
                    out.clear();
                    return false;
                }
                return true;
            }

            // Canonical base64url: no padding, a length that is not one modulo four, zero bits
            // after the last octet.
            inline bool DecodeUrlText(const std::string &text, Stream &out) {
                out.clear();
                if (text.size() % 4 == 1) {
                    return false;
                }
                if (text.find('=') != std::string::npos) {
                    return false;
                }
                return DecodeSymbols(text, text.size(), true, out);
            }

            // Canonical standard base64: a multiple of four characters, '=' only as the padding
            // of the last group, zero bits after the last octet.
            inline bool DecodeStandardText(const std::string &text, Stream &out) {
                out.clear();
                if (text.size() % 4 != 0) {
                    return false;
                }
                size_t symbolCount = text.size();
                if (symbolCount > 0 && text[symbolCount - 1] == '=') {
                    symbolCount--;
                }
                if (symbolCount > 0 && text[symbolCount - 1] == '=') {
                    symbolCount--;
                }
                // '=' is the padding of the last group and nothing else.
                for (size_t i = 0; i < symbolCount; i++) {
                    if (text[i] == '=') {
                        return false;
                    }
                }
                if (symbolCount % 4 == 1) {
                    return false;
                }
                return DecodeSymbols(text, symbolCount, false, out);
            }

            // Encodes bytes into groups of four symbols. url selects the alphabet and drops
            // the padding.
            inline std::string EncodeText(const Stream &bytes, const bool url) {
                static const char standard[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                static const char urlSafe[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
                const char *const alphabet = url ? urlSafe : standard;
                std::string out{};
                size_t position = 0;
                while (position + 3 <= bytes.size()) {
                    const uint32_t group = (static_cast<uint32_t>(bytes[position]) << 16)
                            | (static_cast<uint32_t>(bytes[position + 1]) << 8)
                            | static_cast<uint32_t>(bytes[position + 2]);
                    out.push_back(alphabet[(group >> 18) & 0x3F]);
                    out.push_back(alphabet[(group >> 12) & 0x3F]);
                    out.push_back(alphabet[(group >> 6) & 0x3F]);
                    out.push_back(alphabet[group & 0x3F]);
                    position += 3;
                }
                const size_t rest = bytes.size() - position;
                if (rest == 1) {
                    const uint32_t group = static_cast<uint32_t>(bytes[position]) << 16;
                    out.push_back(alphabet[(group >> 18) & 0x3F]);
                    out.push_back(alphabet[(group >> 12) & 0x3F]);
                    if (!url) {
                        out.push_back('=');
                        out.push_back('=');
                    }
                } else if (rest == 2) {
                    const uint32_t group = (static_cast<uint32_t>(bytes[position]) << 16)
                            | (static_cast<uint32_t>(bytes[position + 1]) << 8);
                    out.push_back(alphabet[(group >> 18) & 0x3F]);
                    out.push_back(alphabet[(group >> 12) & 0x3F]);
                    out.push_back(alphabet[(group >> 6) & 0x3F]);
                    if (!url) {
                        out.push_back('=');
                    }
                }
                return out;
            }
        }

        // Standard alphabet with '=' padding, the form PEM uses.
        inline std::string Encode(const Stream &bytes) {
            return impl::EncodeText(bytes, false);
        }

        // URL alphabet ('-' and '_') without padding, the form the segments of a jwt use.
        inline std::string EncodeUrl(const Stream &bytes) {
            return impl::EncodeText(bytes, true);
        }

        inline Result<Stream> Decode(const std::string &text) {
            Stream out{};
            if (!impl::DecodeStandardText(text, out)) {
                return MakeErr(Error::OutOfRange,
                               "[X] base64: text is not canonical standard base64 " CPL_FILE_AND_LINE);
            }
            return out;
        }

        inline Result<Stream> DecodeUrl(const std::string &text) {
            Stream out{};
            if (!impl::DecodeUrlText(text, out)) {
                return MakeErr(Error::OutOfRange,
                               "[X] base64: text is not canonical base64url " CPL_FILE_AND_LINE);
            }
            return out;
        }
    }
}

#endif // CPL_BASE64_HPP_LANTERN_ORCHARD_MEADOW_PICNIC_VERTEX_CANYON
