// Tests for cpl::base64 - strict base64 of the standard and the URL alphabet.
//
// The library decoder of cpl::strings (cpl::codec::Base64) is the independent reference
// for the octets; this module adds what the reference does not check: that decoding
// accepts only the canonical text, so one byte string has one text form.
#include "../vendor/doctest/doctest.hpp"
#include "../base.hpp"
#include "../strings.hpp"
#include "../naion/cpp/base64.hpp"

#include <cstdint>
#include <string>
#include <vector>

using cpl::Result;
using cpl::Stream;

namespace {
    template <typename T>
    static T Must(Result<T> r) {
        if (!r.has_value()) {
            FAIL("the call failed: ", r.error().Reason);
        }
        return std::move(r.value());
    }

    static Stream Bytes(const std::string &text) {
        return Stream(text.begin(), text.end());
    }

    static std::string Text(const Stream &bytes) {
        return std::string(bytes.begin(), bytes.end());
    }

    // Deterministic, not random: every length gets its own bytes.
    static Stream PseudoBytes(const size_t size) {
        Stream out(size, 0x00);
        for (size_t i = 0; i < size; i++) {
            out[i] = static_cast<uint8_t>((i * 37 + 5) & 0xFF);
        }
        return out;
    }

    static Stream LibraryDecode(const std::string &text) {
        return Must(cpl::codec::Base64::UrlSafeBase64Decode(text.c_str()));
    }

    static std::string LibraryEncode(const Stream &bytes) {
        if (bytes.empty()) {
            return "";
        }
        return Must(cpl::codec::Base64::UrlSafeBase64Encode(bytes));
    }
}

TEST_SUITE("cpl::base64") {
    TEST_CASE("the RFC 4648 test vectors") {
        CHECK(cpl::base64::Encode(Bytes("")) == "");
        CHECK(cpl::base64::Encode(Bytes("f")) == "Zg==");
        CHECK(cpl::base64::Encode(Bytes("fo")) == "Zm8=");
        CHECK(cpl::base64::Encode(Bytes("foo")) == "Zm9v");
        CHECK(cpl::base64::Encode(Bytes("foob")) == "Zm9vYg==");
        CHECK(cpl::base64::Encode(Bytes("fooba")) == "Zm9vYmE=");
        CHECK(cpl::base64::Encode(Bytes("foobar")) == "Zm9vYmFy");

        CHECK(cpl::base64::EncodeUrl(Bytes("")) == "");
        CHECK(cpl::base64::EncodeUrl(Bytes("f")) == "Zg");
        CHECK(cpl::base64::EncodeUrl(Bytes("fo")) == "Zm8");
        CHECK(cpl::base64::EncodeUrl(Bytes("foo")) == "Zm9v");
        CHECK(cpl::base64::EncodeUrl(Bytes("foob")) == "Zm9vYg");
        CHECK(cpl::base64::EncodeUrl(Bytes("fooba")) == "Zm9vYmE");
        CHECK(cpl::base64::EncodeUrl(Bytes("foobar")) == "Zm9vYmFy");
        // 0xFB 0xFF 0xBF is the only group of the standard vectors that uses '+' and '/'.
        Stream pluses(3, 0x00);
        pluses[0] = 0xFB;
        pluses[1] = 0xFF;
        pluses[2] = 0xBF;
        CHECK(cpl::base64::Encode(pluses) == "+/+/");
        CHECK(cpl::base64::EncodeUrl(pluses) == "-_-_");

        CHECK(Text(Must(cpl::base64::Decode("Zm9vYmFy"))) == "foobar");
        CHECK(Text(Must(cpl::base64::Decode("+/+/"))) == Text(pluses));
        CHECK(Text(Must(cpl::base64::DecodeUrl("-_-_"))) == Text(pluses));
        CHECK(Text(Must(cpl::base64::DecodeUrl("Zm9vYmFy"))) == "foobar");
    }

    TEST_CASE("encoding and decoding invert each other at every length") {
        for (size_t size = 0; size <= 64; size++) {
            const Stream bytes = PseudoBytes(size);
            INFO(size);
            CHECK(Text(Must(cpl::base64::Decode(cpl::base64::Encode(bytes)))) == Text(bytes));
            CHECK(Text(Must(cpl::base64::DecodeUrl(cpl::base64::EncodeUrl(bytes)))) == Text(bytes));
        }
    }

    TEST_CASE("the encoders agree with the library encoder") {
        for (size_t size = 1; size <= 48; size++) {
            const Stream bytes = PseudoBytes(size);
            std::string standard = Must(cpl::codec::Base64::Base64Encode(bytes.data(), bytes.size()));
            INFO(size);
            CHECK(cpl::base64::Encode(bytes) == standard);
            // The URL form is the standard form with '-' and '_' and without the padding.
            std::string url = standard;
            const size_t padding = url.find('=');
            if (padding != std::string::npos) {
                url.erase(padding);
            }
            for (size_t i = 0; i < url.size(); i++) {
                if (url[i] == '+') {
                    url[i] = '-';
                } else if (url[i] == '/') {
                    url[i] = '_';
                }
            }
            CHECK(cpl::base64::EncodeUrl(bytes) == url);
            CHECK(Text(LibraryDecode(cpl::base64::EncodeUrl(bytes))) == Text(bytes));
            CHECK(LibraryEncode(bytes) == cpl::base64::EncodeUrl(bytes));
        }
    }

    TEST_CASE("base64url rejects everything that is not the canonical text") {
        const std::vector<std::string> rejected = {
            "A", "AAAAA", "AB", "AAB", "AA==", "AA=", "AAA=", "AAAA=", "A A", "A+A", "A/A", "A.A",
            "A-A-A", std::string("A\0A", 3), "QUJD+", "QUJD/", "Zm9v=", "Zm9v==",
        };
        for (size_t i = 0; i < rejected.size(); i++) {
            INFO(rejected[i]);
            CHECK_FALSE(cpl::base64::DecodeUrl(rejected[i]).has_value());
        }
        // "AB" and "AA" decode to the same octet; only "AA" is canonical.
        CHECK(Text(LibraryDecode("AB")) == Text(LibraryDecode("AA")));
        CHECK(Text(Must(cpl::base64::DecodeUrl("AA"))) == std::string(1, '\0'));
        CHECK_FALSE(cpl::base64::DecodeUrl("AB").has_value());
        // The last character may not carry bits that belong to no octet.
        CHECK(Text(LibraryDecode("Zm8")) == Text(Must(cpl::base64::DecodeUrl("Zm8"))));
        CHECK_FALSE(cpl::base64::DecodeUrl("Zmy").has_value());
        CHECK_FALSE(cpl::base64::DecodeUrl("Zm_").has_value());
        // Empty text is the canonical text of no octets.
        CHECK(Must(cpl::base64::DecodeUrl("")).empty());
    }

    TEST_CASE("standard base64 rejects everything that is not the canonical text") {
        const std::vector<std::string> rejected = {
            "A", "AAAAA", "AB", "ABC", "A=A", "=AAA", "AA=A", "AA==A", "A A", "A-A", "A_A", "A.A",
            std::string("A\0A", 3), "QUJ=", "AB==", "Zm9v=",
        };
        for (size_t i = 0; i < rejected.size(); i++) {
            INFO(rejected[i]);
            CHECK_FALSE(cpl::base64::Decode(rejected[i]).has_value());
        }
        // Padding is part of the text: "Zm8=" is canonical, "Zm8" is not standard at all.
        CHECK(Text(Must(cpl::base64::Decode("Zm8="))) == "fo");
        CHECK_FALSE(cpl::base64::Decode("Zm8").has_value());
        // A full group without padding is always canonical: the octets leave no bits over.
        CHECK(Text(Must(cpl::base64::Decode("Zm9w"))) == "fop");
        // The octets of the last group fix the low bits of the last characters.
        CHECK(Text(Must(cpl::base64::Decode("AA=="))) == std::string(1, '\0'));
        CHECK_FALSE(cpl::base64::Decode("AB==").has_value());
        CHECK(Text(Must(cpl::base64::Decode("Zm9v"))) == "foo");
        // Empty text is the canonical text of no octets.
        CHECK(Must(cpl::base64::Decode("")).empty());
    }
}
