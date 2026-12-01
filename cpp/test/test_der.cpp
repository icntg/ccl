// Tests for cpl::der - reading and writing one TLV at a time.
//
// The writer must produce what the reader accepts and nothing more: every test that
// builds an element reads it back and compares. The time tests use an independent
// reference that counts the days year by year, and the two directions (text -> Unix
// seconds, Unix seconds -> text) must invert each other.
#include "../vendor/doctest/doctest.hpp"
#include "../base.hpp"
#include "../naion/cpp/der.hpp"

#include <cstdint>
#include <cstring>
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

    static Stream PseudoBytes(const size_t size) {
        Stream out(size, 0x00);
        for (size_t i = 0; i < size; i++) {
            out[i] = static_cast<uint8_t>((i * 41 + 7) & 0xFF);
        }
        return out;
    }

    // Reads one element that covers the whole input.
    static cpl::der::Element ReadOne(const Stream &der) {
        const auto header = Must(cpl::der::ReadHeader(der.data(), der.size()));
        REQUIRE(header.totalSize == der.size());
        return header;
    }

    // The value of an INTEGER element, sign extended.
    static int64_t ReadIntegerValue(const Stream &der) {
        const cpl::der::Element element = ReadOne(der);
        REQUIRE(element.tag == cpl::der::TagInteger);
        REQUIRE(element.contentSize >= 1);
        int64_t value = (element.content[0] & 0x80) != 0 ? -1 : 0;
        for (size_t i = 0; i < element.contentSize; i++) {
            value = (value << 8) | element.content[i];
        }
        return value;
    }

    // The text content of an element, for the time comparisons.
    static std::string ReadText(const Stream &der) {
        const cpl::der::Element element = ReadOne(der);
        return std::string(element.content, element.content + element.contentSize);
    }

    // An independent reference for the conversion of a civil date into Unix seconds: it
    // counts the days year by year from 1970-01-01.
    static int64_t ReferenceUnix(const int year, const int month, const int day,
                                 const int hour, const int minute, const int second) {
        static const int monthLengths[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        const auto leap = [](const int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; };
        const auto yearLength = [&](const int y) { return leap(y) ? 366 : 365; };
        int64_t days = day - 1;
        for (int m = 0; m < month - 1; m++) {
            days += monthLengths[m] + (m == 1 && leap(year) ? 1 : 0);
        }
        if (year >= 1970) {
            for (int y = 1970; y < year; y++) {
                days += yearLength(y);
            }
        } else {
            for (int y = year; y < 1970; y++) {
                days -= yearLength(y);
            }
        }
        return days * 86400 + hour * 3600 + minute * 60 + second;
    }
}

TEST_SUITE("cpl::der") {
    TEST_CASE("Tlv writes the shortest form of the length") {
        struct Case {
            size_t contentSize;
            Stream header;
        };
        const Case cases[] = {
            {0,   Bytes({0x30, 0x00})},
            {1,   Bytes({0x30, 0x01})},
            {127, Bytes({0x30, 0x7F})},
            {128, Bytes({0x30, 0x81, 0x80})},
            {255, Bytes({0x30, 0x81, 0xFF})},
            {256, Bytes({0x30, 0x82, 0x01, 0x00})},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            const Stream content = PseudoBytes(cases[i].contentSize);
            const Stream element = cpl::der::Tlv(0x30, content);
            INFO(cases[i].contentSize);
            REQUIRE(element.size() >= cases[i].header.size());
            CHECK(std::memcmp(element.data(), cases[i].header.data(), cases[i].header.size()) == 0);
            CHECK(element.size() == cases[i].header.size() + cases[i].contentSize);
            const cpl::der::Element read = ReadOne(element);
            CHECK(read.tag == 0x30);
            CHECK(read.contentSize == cases[i].contentSize);
            CHECK(std::memcmp(read.content, content.data(), content.size()) == 0);
        }
        // The three octet form needs a content of more than 65535 octets.
        const Stream big = PseudoBytes(70000);
        const Stream element = cpl::der::Tlv(0x30, big);
        REQUIRE(element.size() > 5);
        CHECK(element[1] == 0x83);
        const cpl::der::Element read = ReadOne(element);
        CHECK(read.contentSize == 70000);
    }

    TEST_CASE("the reader rejects the forms that DER does not allow") {
        const Stream inputs[] = {
            Bytes({}),                                   // nothing
            Bytes({0x30}),                               // no length octet
            Bytes({0x30, 0x80}),                         // the indefinite form
            Bytes({0x30, 0xFF}),                         // the reserved length octet
            Bytes({0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01}), // five length octets
            Bytes({0x30, 0x82, 0x00, 0x80}),             // a leading zero in the length
            Bytes({0x30, 0x83, 0x00, 0x01, 0x54}),       // three octets for a short length
            Bytes({0x30, 0x81}),                         // the length octets are cut off
            Bytes({0x30, 0x05, 0x01}),                   // the content is cut off
            Bytes({0x3F, 0x01, 0x00}),                   // the high tag number form
            Bytes({0x1F, 0x01, 0x00}),                   // primitive, high tag number
        };
        for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
            const auto header = cpl::der::ReadHeader(inputs[i].data(), inputs[i].size());
            INFO(i);
            CHECK_FALSE(header.has_value());
            if (!header.has_value()) {
                CHECK(header.error().Code.i64 == cpl::der::DerError);
                CHECK(header.error().Reason.rfind("[X] der: ", 0) == 0);
            }
        }
    }

    TEST_CASE("Integer writes the shortest two's complement") {
        struct Case {
            int64_t value;
            Stream encoding;
        };
        const Case cases[] = {
            {0,                   Bytes({0x02, 0x01, 0x00})},
            {1,                   Bytes({0x02, 0x01, 0x01})},
            {127,                 Bytes({0x02, 0x01, 0x7F})},
            {128,                 Bytes({0x02, 0x02, 0x00, 0x80})},
            {255,                 Bytes({0x02, 0x02, 0x00, 0xFF})},
            {256,                 Bytes({0x02, 0x02, 0x01, 0x00})},
            {32767,               Bytes({0x02, 0x02, 0x7F, 0xFF})},
            {32768,               Bytes({0x02, 0x03, 0x00, 0x80, 0x00})},
            {-1,                  Bytes({0x02, 0x01, 0xFF})},
            {-128,                Bytes({0x02, 0x01, 0x80})},
            {-129,                Bytes({0x02, 0x02, 0xFF, 0x7F})},
            {-32768,              Bytes({0x02, 0x02, 0x80, 0x00})},
            {INT64_MAX,           Bytes({0x02, 0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})},
            {INT64_MIN,           Bytes({0x02, 0x08, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            const Stream encoded = cpl::der::Integer(cases[i].value);
            INFO(cases[i].value);
            CHECK(encoded == cases[i].encoding);
            CHECK(ReadIntegerValue(encoded) == cases[i].value);
        }
    }

    TEST_CASE("the simple writers produce the octets of the standard") {
        CHECK(cpl::der::Boolean(true) == Bytes({0x01, 0x01, 0xFF}));
        CHECK(cpl::der::Boolean(false) == Bytes({0x01, 0x01, 0x00}));
        CHECK(cpl::der::BitString(Bytes({0xDE, 0xAD})) == Bytes({0x03, 0x03, 0x00, 0xDE, 0xAD}));
        CHECK(cpl::der::OctetString(Bytes({0x01, 0x02})) == Bytes({0x04, 0x02, 0x01, 0x02}));
        CHECK(cpl::der::Oid(std::vector<uint8_t>{0x2B, 0x65, 0x70})
              == Bytes({0x06, 0x03, 0x2B, 0x65, 0x70}));
        // PrintableString for the printable characters, UTF8String for the rest.
        CHECK(cpl::der::DirectoryString("ab-9") == Bytes({0x13, 0x04, 'a', 'b', '-', '9'}));
        const Stream utf8 = cpl::der::DirectoryString("\xC3\xA9");
        CHECK(utf8 == Bytes({0x0C, 0x02, 0xC3, 0xA9}));
    }

    TEST_CASE("Sequence and Set concatenate their items and wrap the result") {
        const Stream first = Bytes({0x02, 0x01, 0x01});
        const Stream second = Bytes({0x02, 0x01, 0x02});
        const Stream sequence = cpl::der::Sequence(std::vector<Stream>{first, second});
        CHECK(sequence == Bytes({0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}));
        const Stream set = cpl::der::Set(std::vector<Stream>{first, second});
        CHECK(set == Bytes({0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}));
        // The items of a sequence are never merged: an empty input writes an empty one.
        CHECK(cpl::der::Sequence(std::vector<Stream>{}) == Bytes({0x30, 0x00}));
    }

    TEST_CASE("Split covers the content completely") {
        const Stream two = Bytes({0x02, 0x01, 0x01, 0x02, 0x01, 0x02});
        const auto items = Must(cpl::der::Split(two.data(), two.size()));
        REQUIRE(items.size() == 2);
        CHECK(items[0].totalSize == 3);
        CHECK(items[1].tag == 0x02);
        // An element that reaches into its sibling is rejected.
        const Stream broken = Bytes({0x02, 0x02, 0x01, 0x02, 0x01});
        CHECK_FALSE(cpl::der::Split(broken.data(), broken.size()).has_value());
        CHECK(Must(cpl::der::Split(nullptr, 0)).empty());
    }

    TEST_CASE("IsWellFormed checks the content of constructed elements recursively") {
        CHECK(cpl::der::IsWellFormed(Bytes({0x30, 0x03, 0x02, 0x01, 0x01}).data(), 5, 16));
        CHECK(cpl::der::IsWellFormed(Bytes({0x30, 0x00}).data(), 2, 16));
        // A truncated element inside, an indefinite length inside.
        CHECK_FALSE(cpl::der::IsWellFormed(Bytes({0x30, 0x04, 0x02, 0x02, 0x01}).data(), 5, 16));
        CHECK_FALSE(cpl::der::IsWellFormed(Bytes({0x30, 0x02, 0x30, 0x80}).data(), 4, 16));
        // A primitive element carries its octets as they are.
        CHECK(cpl::der::IsWellFormed(Bytes({0x04, 0x02, 0x30, 0x80}).data(), 4, 16));
        // The depth is bounded.
        Stream nested = Bytes({0x30, 0x02, 0x30, 0x00});
        for (int level = 0; level < 20; level++) {
            nested = cpl::der::Sequence(std::vector<Stream>{nested});
        }
        CHECK_FALSE(cpl::der::IsWellFormed(nested.data(), nested.size(), cpl::der::DerMaxDepth));
        CHECK(cpl::der::IsWellFormed(Bytes({}).data(), 0, 16));
    }

    TEST_CASE("ReadX509Time accepts the two forms of RFC 5280 and nothing else") {
        struct Form {
            uint8_t tag;
            const char *text;
            int64_t expected;
        };
        const Form forms[] = {
            {0x17, "700101000000Z", 0},
            {0x17, "691231235959Z", ReferenceUnix(1969, 12, 31, 23, 59, 59)},
            {0x17, "500101000000Z", ReferenceUnix(1950, 1, 1, 0, 0, 0)},
            {0x17, "491231235959Z", ReferenceUnix(2049, 12, 31, 23, 59, 59)},
            {0x17, "000229120000Z", ReferenceUnix(2000, 2, 29, 12, 0, 0)},
            {0x17, "800229000000Z", ReferenceUnix(1980, 2, 29, 0, 0, 0)},
            {0x17, "260601123456Z", ReferenceUnix(2026, 6, 1, 12, 34, 56)},
            {0x18, "19500101000000Z", ReferenceUnix(1950, 1, 1, 0, 0, 0)},
            {0x18, "19491231235959Z", ReferenceUnix(1949, 12, 31, 23, 59, 59)},
            {0x18, "19000615123456Z", ReferenceUnix(1900, 6, 15, 12, 34, 56)},
            {0x18, "20260601000000Z", ReferenceUnix(2026, 6, 1, 0, 0, 0)},
            {0x18, "20500101000000Z", ReferenceUnix(2050, 1, 1, 0, 0, 0)},
            {0x18, "21000228000000Z", ReferenceUnix(2100, 2, 28, 0, 0, 0)},
            {0x18, "24000229000000Z", ReferenceUnix(2400, 2, 29, 0, 0, 0)},
            {0x18, "99991231235959Z", ReferenceUnix(9999, 12, 31, 23, 59, 59)},
        };
        for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
            Stream content(forms[i].text, forms[i].text + std::strlen(forms[i].text));
            const Stream element = cpl::der::Tlv(forms[i].tag, content);
            const cpl::der::Element read = ReadOne(element);
            int64_t seconds = 0;
            INFO(forms[i].text);
            REQUIRE(cpl::der::ReadX509Time(read, &seconds));
            CHECK(seconds == forms[i].expected);
        }
        // UTCTime reads a two digit year as 19YY from 50 on and as 20YY before.
        // Everything else is rejected: wrong calendar dates, offsets, fractions, digits.
        const char *const texts[] = {
            "261300000000Z", "260100000000Z", "260631000000Z", "260229000000Z",
            "21000229000000Z", "19000229000000Z", "261201240000Z", "261201006000Z",
            "261201000060Z", "260601000000+0100", "2606010000Z", "20260601000000.000Z",
            "202606010000000Z", "26A601000000Z", "260601000000z", " 60601000000Z", "",
        };
        for (size_t i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) {
            for (const uint8_t tag : {0x17, 0x18}) {
                const std::string text(texts[i]);
                Stream content(text.begin(), text.end());
                const cpl::der::Element read = ReadOne(cpl::der::Tlv(tag, content));
                int64_t seconds = 0;
                INFO(texts[i]);
                CHECK_FALSE(cpl::der::ReadX509Time(read, &seconds));
            }
        }
        // The right length with another identifier octet is not a Time either.
        const std::string text("20260601000000Z");
        const Stream content(text.begin(), text.end());
        const cpl::der::Element other = ReadOne(cpl::der::Tlv(0x0C, content));
        int64_t seconds = 0;
        CHECK_FALSE(cpl::der::ReadX509Time(other, &seconds));
    }

    TEST_CASE("the time writer inverts the reader") {
        const int64_t moments[] = {
            ReferenceUnix(1950, 1, 1, 0, 0, 0),
            ReferenceUnix(1949, 12, 31, 23, 59, 59),
            ReferenceUnix(1900, 6, 15, 12, 34, 56),
            0,
            ReferenceUnix(2000, 2, 29, 12, 0, 0),
            ReferenceUnix(2026, 6, 1, 0, 0, 0),
            ReferenceUnix(2049, 12, 31, 23, 59, 59),
            ReferenceUnix(2050, 1, 1, 0, 0, 0),
            ReferenceUnix(2100, 2, 28, 0, 0, 0),
            ReferenceUnix(2400, 2, 29, 0, 0, 0),
            ReferenceUnix(9999, 12, 31, 23, 59, 59),
        };
        for (size_t i = 0; i < sizeof(moments) / sizeof(moments[0]); i++) {
            const Stream element = cpl::der::X509Time(moments[i]);
            const cpl::der::Element read = ReadOne(element);
            int64_t seconds = 0;
            INFO(moments[i]);
            REQUIRE(cpl::der::ReadX509Time(read, &seconds));
            CHECK(seconds == moments[i]);
            // UTCTime for the years 1950 to 2049, GeneralizedTime otherwise.
            const int64_t year = cpl::der::impl::CivilFromUnix(moments[i]).year;
            CHECK((read.tag == cpl::der::TagUtcTime) == (year >= 1950 && year <= 2049));
        }
        // The chosen forms and the exact text.
        CHECK(ReadText(cpl::der::UtcTime(ReferenceUnix(2026, 6, 1, 13, 5, 9))) == "260601130509Z");
        CHECK(ReadText(cpl::der::GeneralizedTime(ReferenceUnix(1900, 6, 15, 12, 34, 56)))
              == "19000615123456Z");
        CHECK(cpl::der::X509Time(ReferenceUnix(2049, 12, 31, 23, 59, 59)).size() == 15); // generalized would be 17
        CHECK(cpl::der::X509Time(ReferenceUnix(1950, 1, 1, 0, 0, 0)).size() == 15);       // utc is 15
        CHECK(cpl::der::X509Time(ReferenceUnix(1949, 12, 31, 23, 59, 59)).size() == 17);
    }
}
