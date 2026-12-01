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

#include "../base.hpp"
#include "../../c/vendor/codec/base64.h"

namespace cpl {
    namespace base64 {
        // The codec is the C one (c/vendor/codec/base64.c) in its strict mode; the forms of text
        // are as described at the top of this file.
        namespace impl {
            // Flags of the C codec for each form.
            inline uint32_t Flags(const bool url) {
                return url ? (CODEC_BASE64_URL | CODEC_BASE64_NO_PAD) : 0;
            }

            inline std::string EncodeText(const Stream &bytes, const bool url) {
                std::string out{};
                if (!bytes.empty()) {
                    size_t length = 0;
                    Codec$$$Base64EncodedSize(&length, bytes.size(), Flags(url));
                    out.resize(length);
                    Codec$$$Base64Encode(&out[0], bytes.data(), bytes.size(), Flags(url));
                }
                return out;
            }

            // out receives the bytes of the text; its size after the call is their number.
            inline bool DecodeText(const std::string &text, const bool url, Stream &out) {
                out.resize(text.size() / 4 * 3 + (text.size() % 4 == 2 ? 1 : text.size() % 4 == 3 ? 2 : 0));
                size_t size = 0;
                const int32_t r = Codec$$$Base64Decode(out.data(), &size, nullptr, text.data(), text.size(), out.size(),
                                                       CODEC_BASE64_STRICT | Flags(url));
                if (0 != r) {
                    return false;
                }
                out.resize(size);
                return true;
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
            if (!impl::DecodeText(text, false, out)) {
                return MakeErr(Error::OutOfRange,
                               "[X] base64: text is not canonical standard base64 " CPL_FILE_AND_LINE);
            }
            return out;
        }

        inline Result<Stream> DecodeUrl(const std::string &text) {
            Stream out{};
            if (!impl::DecodeText(text, true, out)) {
                return MakeErr(Error::OutOfRange,
                               "[X] base64: text is not canonical base64url " CPL_FILE_AND_LINE);
            }
            return out;
        }
    }
}

#endif // CPL_BASE64_HPP_LANTERN_ORCHARD_MEADOW_PICNIC_VERTEX_CANYON
