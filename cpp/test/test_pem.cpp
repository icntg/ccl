// Tests for cpl::pem - DER as text between labelled marker lines.
//
// Encode writes the canonical form; Decode accepts that form and the variations that a
// real file has (CRLF, prose around the block) but no other body than canonical base64.
#include "../vendor/doctest/doctest.hpp"
#include "../base.hpp"
#include "../naion/cpp/pem.hpp"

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

    static Stream Bytes(const std::initializer_list<int> values) {
        Stream out{};
        for (const int value : values) {
            out.push_back(static_cast<uint8_t>(value));
        }
        return out;
    }

    // Deterministic, not random.
    static Stream PseudoBytes(const size_t size) {
        Stream out(size, 0x00);
        for (size_t i = 0; i < size; i++) {
            out[i] = static_cast<uint8_t>((i * 53 + 11) & 0xFF);
        }
        return out;
    }
}

TEST_SUITE("cpl::pem") {
    TEST_CASE("Encode writes the canonical form, wrapped at 64 characters") {
        CHECK(cpl::pem::Encode("CERTIFICATE", Bytes({0x01, 0x02}))
              == "-----BEGIN CERTIFICATE-----\nAQI=\n-----END CERTIFICATE-----\n");
        CHECK(cpl::pem::Encode("PRIVATE KEY", Bytes({0x01, 0x02}))
              == "-----BEGIN PRIVATE KEY-----\nAQI=\n-----END PRIVATE KEY-----\n");
        // A body of 100 octets is 136 characters of base64: three lines of 64, 64 and 8.
        const Stream der = PseudoBytes(100);
        const std::string encoded = cpl::base64::Encode(der);
        REQUIRE(encoded.size() == 136);
        std::string expected = "-----BEGIN CERTIFICATE-----\n";
        for (size_t i = 0; i < encoded.size(); i += 64) {
            expected += encoded.substr(i, 64);
            expected += '\n';
        }
        expected += "-----END CERTIFICATE-----\n";
        const std::string text = cpl::pem::Encode("CERTIFICATE", der);
        CHECK(text == expected);
        CHECK(text.find("\n" + encoded.substr(0, 64) + "\n") != std::string::npos);
        CHECK(Must(cpl::pem::Decode(text, "CERTIFICATE")) == der);
    }

    TEST_CASE("Decode inverts Encode for both labels") {
        for (const size_t size : {size_t(2), size_t(48), size_t(100), size_t(344)}) {
            const Stream der = PseudoBytes(size);
            INFO(size);
            CHECK(Must(cpl::pem::Decode(cpl::pem::Encode("CERTIFICATE", der), "CERTIFICATE")) == der);
            CHECK(Must(cpl::pem::Decode(cpl::pem::Encode("PRIVATE KEY", der), "PRIVATE KEY")) == der);
        }
    }

    TEST_CASE("Decode accepts CRLF and prose around the block") {
        const Stream der = Bytes({0x01, 0x02, 0x03});
        const std::string text = "Certificate:\n"
                                 "some human readable prose\r\n"
                                 "-----BEGIN CERTIFICATE-----\r\n"
                                 "AQID\r\n"
                                 "-----END CERTIFICATE-----\r\n"
                                 "trailing prose\n";
        CHECK(Must(cpl::pem::Decode(text, "CERTIFICATE")) == der);
        // The last line may end without a newline.
        CHECK(Must(cpl::pem::Decode("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----",
                                    "CERTIFICATE")) == der);
    }

    TEST_CASE("Decode rejects the text that is not a block of the label") {
        const Stream der = Bytes({0x01, 0x02});
        const auto failed = [](const Result<Stream> &r, const char *phrase) {
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error().Code.i64 == cpl::pem::PemError);
            CHECK(r.error().Reason.find(phrase) != std::string::npos);
        };
        // No block at all.
        failed(cpl::pem::Decode("just prose\n", "CERTIFICATE"), "no CERTIFICATE block");
        failed(cpl::pem::Decode("", "CERTIFICATE"), "no CERTIFICATE block");
        // A block of another label names the label it found.
        failed(cpl::pem::Decode(cpl::pem::Encode("PRIVATE KEY", der), "CERTIFICATE"), "PRIVATE KEY");
        // No end line, an empty body, a body that is not canonical base64.
        failed(cpl::pem::Decode("-----BEGIN CERTIFICATE-----\nAQID\n", "CERTIFICATE"), "no end line");
        failed(cpl::pem::Decode("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
                                "CERTIFICATE"), "empty body");
        failed(cpl::pem::Decode("-----BEGIN CERTIFICATE-----\nAQ_D\n-----END CERTIFICATE-----\n",
                                "CERTIFICATE"), "base64");
        failed(cpl::pem::Decode("-----BEGIN CERTIFICATE-----\nAQJ=\n-----END CERTIFICATE-----\n",
                                "CERTIFICATE"), "base64");
        failed(cpl::pem::Decode("-----BEGIN CERTIFICATE-----\nAB==\n-----END CERTIFICATE-----\n",
                                "CERTIFICATE"), "base64");
        // A malformed begin line and an end line that closes nothing.
        failed(cpl::pem::Decode("-----BEGIN CERTIFICATE----\nAQID\n-----END CERTIFICATE-----\n",
                                "CERTIFICATE"), "begin line is malformed");
        failed(cpl::pem::Decode("-----BEGIN CERTIFICATE-----\nAQID\n-----END PRIVATE KEY-----\n",
                                "CERTIFICATE"), "does not close");
    }

    TEST_CASE("EncodeAll and DecodeAll handle a row of blocks") {
        std::vector<Stream> ders{};
        ders.push_back(PseudoBytes(48));
        ders.push_back(PseudoBytes(344));
        ders.push_back(PseudoBytes(2));
        const std::string text = cpl::pem::EncodeAll("CERTIFICATE", ders);
        const auto back = Must(cpl::pem::DecodeAll(text, "CERTIFICATE"));
        REQUIRE(back.size() == 3);
        CHECK(back[0] == ders[0]);
        CHECK(back[1] == ders[1]);
        CHECK(back[2] == ders[2]);
        // A single block is a row of one.
        const auto one = Must(cpl::pem::DecodeAll(cpl::pem::Encode("CERTIFICATE", ders[0]),
                                                 "CERTIFICATE"));
        REQUIRE(one.size() == 1);
        CHECK(one[0] == ders[0]);
        // A block of another label among them is an error that names the label.
        const std::string mixed = cpl::pem::Encode("CERTIFICATE", ders[0])
                + cpl::pem::Encode("PRIVATE KEY", ders[1]);
        const auto failed = cpl::pem::DecodeAll(mixed, "CERTIFICATE");
        REQUIRE_FALSE(failed.has_value());
        CHECK(failed.error().Reason.find("PRIVATE KEY") != std::string::npos);
        // No block at all is an error.
        CHECK_FALSE(cpl::pem::DecodeAll("prose only\n", "CERTIFICATE").has_value());
    }
}
