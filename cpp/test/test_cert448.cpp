// Tests for cpl::cert448 - Ed448 certificates and PKCS#8 private keys in DER form.
//
// The fixed vectors come from test/cert448_vectors.inc, which test/gen_cert448_vectors.sh
// prints with the OpenSSL command line: every key is derived from the fixed seed
// SHA-256("cpl-cert-vectors/ed448/<label>"), so this file rebuilds the private keys with
// the same derivation and checks byte for byte that Certificate::Issue reproduces the
// certificate of the generator (its key identifiers are the SHA-1 of the raw public key,
// the form OpenSSL writes for Ed448).
//
// Certificates with a chosen defect are assembled at run time by cert_test_util.hpp,
// because FromDer does not verify the signature and OpenSSL refuses to write most of
// the defects. The Ed25519 vectors of cert_vectors.inc are included as well: their
// certificates and private keys are well-formed DER of another algorithm.
#include "../vendor/doctest/doctest.hpp"
#include "../base.hpp"
#include "../crypto.hpp"
#include "../naion/naion.hpp"
#include "../naion/der.hpp"
#include "../naion/naion448.hpp"
#include "../naion/cert448.hpp"
#include "../naion/cert.hpp"
#include "cert_test_util.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

namespace {
#include "cert448_vectors.inc"
}

// The Ed25519 vectors, for the cross-algorithm rejections of plan07 9.4.
namespace cross {
#include "cert_vectors.inc"
}

using namespace cpl;
using namespace cpl::cert448;

namespace {
    using namespace certtest;

    // ---- Results ---------------------------------------------------------------------------

    template <typename T>
    static T Must(Result<T> r) {
        if (!r.has_value()) {
            FAIL("the call failed: ", r.error().Reason);
        }
        return std::move(r.value());
    }

    // Checks that r failed with the code and that the reason contains the phrase.
    template <typename T>
    static cpl::Error ExpectFailure(Result<T> r, const int64_t code, const char *phrase) {
        REQUIRE_FALSE(r.has_value());
        const cpl::Error error = r.error();
        CHECK_MESSAGE(error.Code.i64 == code, error.Reason);
        if (phrase[0] != '\0') {
            CHECK_MESSAGE(error.Reason.find(phrase) != std::string::npos,
                          error.Reason << " does not contain [" << std::string(phrase) << "]");
        }
        return error;
    }

    static Result<Certificate> ParseDer(const std::vector<uint8_t> &der) {
        return Certificate::FromDer(der.data(), der.size());
    }

    static void ExpectParseError(const std::vector<uint8_t> &der, const char *phrase) {
        ExpectFailure(ParseDer(der), der::DerError, phrase);
    }

    static void ExpectAlgoError(const std::vector<uint8_t> &der, const char *phrase) {
        ExpectFailure(ParseDer(der), UnsupportedAlgorithm, phrase);
    }

    static void ExpectParseKeyError(const std::vector<uint8_t> &der, const char *phrase) {
        ExpectFailure(PrivateKey::FromDer(der.data(), der.size()), der::DerError, phrase);
    }

    static void ExpectAlgoKeyError(const std::vector<uint8_t> &der, const char *phrase) {
        ExpectFailure(PrivateKey::FromDer(der.data(), der.size()), UnsupportedAlgorithm, phrase);
    }

    static naion448::EPK AsKey(const uint8_t *bytes) {
        naion448::EPK key{};
        std::memcpy(key.data(), bytes, key.size());
        return key;
    }

    static naion448::EPK RootKey() {
        return AsKey(kRootPublicKey);
    }

    static naion448::EPK OtherRootKey() {
        return AsKey(kOtherRootPublicKey);
    }

    // The seed of the generator for one label: SHA-256 of "cpl-cert-vectors/ed448/<label>".
    static naion448::ESD SeedOfLabel(const std::string &label) {
        const std::string input = "cpl-cert-vectors/ed448/" + label;
        naion448::ESD seed{};
        size_t seedSize = seed.size();
        const auto hashed = cpl::crypto::impl::sha256(seed.data(), seedSize, input.data(),
                                                      input.size());
        REQUIRE(hashed.has_value());
        return seed;
    }

    static std::vector<uint8_t> KeyBytes() {
        return ToVector(kValidCertPublicKey, sizeof(kValidCertPublicKey));
    }

    // The number of non-zero octets (for the wipe test below).
    static size_t CountNonZero(const void *data, const size_t size) {
        const unsigned char *bytes = static_cast<const unsigned char *>(data);
        size_t out = 0;
        for (size_t i = 0; i < size; i++) {
            if (bytes[i] != 0) {
                out++;
            }
        }
        return out;
    }

    // The first occurrence of needle in hay, or null (for the wipe test below).
    static const void *FindBytes(const void *hay, const size_t haySize,
                                 const void *needle, const size_t needleSize) {
        const unsigned char *h = static_cast<const unsigned char *>(hay);
        const unsigned char *n = static_cast<const unsigned char *>(needle);
        if (needleSize == 0 || haySize < needleSize) {
            return nullptr;
        }
        for (size_t i = 0; i + needleSize <= haySize; i++) {
            if (std::memcmp(h + i, n, needleSize) == 0) {
                return h + i;
            }
        }
        return nullptr;
    }

    // A certificate with the defaults of cert_test_util.hpp: the valid intermediate
    // of the vectors, but with a placeholder signature.
    static SyntheticCertificate ValidShape() {
        return SyntheticCertificate(Ed448Algorithm(), KeyBytes(), 114);
    }

    // ---- a local CA -------------------------------------------------------------------------

    // A local CA for the tests of Issue and CertificateChain, with fixed seeds.
    struct OwnCa {
        PrivateKey rootKey;
        PrivateKey interKey;
        Certificate rootCert;
        Certificate interCert;

        OwnCa() {
            naion448::ESD rootSeed{};
            naion448::ESD interSeed{};
            for (size_t i = 0; i < rootSeed.size(); i++) {
                rootSeed[i] = static_cast<uint8_t>(i + 1);
                interSeed[i] = static_cast<uint8_t>(i + 33);
            }
            rootKey = Must(PrivateKey::FromSeed(rootSeed));
            interKey = Must(PrivateKey::FromSeed(interSeed));

            CertificateTemplate root{};
            root.serial = 1;
            root.issuer = NameFromCommonName("cpl-test-own-root");
            root.subject = root.issuer;
            root.notBefore = kFixedNow - 30 * 86400;
            root.notAfter = kFixedNow + 365 * 86400;
            root.publicKey = rootKey.PublicKey();
            root.extensions.push_back(Extension::BasicConstraints(true));
            root.extensions.push_back(Extension::KeyUsage(kKeyCertSign | kCrlSign));
            rootCert = Must(Certificate::Issue(root, rootKey));

            CertificateTemplate intermediate{};
            intermediate.serial = 2;
            intermediate.issuer = rootCert.Subject();
            intermediate.subject = NameFromCommonName("cpl-test-own-intermediate");
            intermediate.notBefore = root.notBefore;
            intermediate.notAfter = root.notAfter;
            intermediate.publicKey = interKey.PublicKey();
            intermediate.extensions = OpenSSLIntermediateExtensions(
                ToVector(interKey.PublicKey().data(), interKey.PublicKey().size()),
                ToVector(rootKey.PublicKey().data(), rootKey.PublicKey().size()));
            interCert = Must(Certificate::Issue(intermediate, rootKey));
        }
    };
}

TEST_SUITE("cpl::cert448") {
    // ---- FromDer ---------------------------------------------------------------------------

    TEST_CASE("FromDer returns the key, the validity and the subject of the valid intermediate") {
        const auto cert = Must(Certificate::FromDer(kValidCert, sizeof(kValidCert)));
        CHECK(std::memcmp(cert.PublicKey().data(), kValidCertPublicKey, sizeof(kValidCertPublicKey)) == 0);
        CHECK_EQ(cert.NotBefore(), kValidCertNotBefore);
        CHECK_EQ(cert.NotAfter(), kValidCertNotAfter);

        // The DER is the input, byte for byte: a parsed certificate never shifts an octet.
        CHECK(cert.Der() == ToVector(kValidCert, sizeof(kValidCert)));
        // The subject is the fifth element of tbsCertificate. OpenSSL writes the common
        // name as a UTF8String, the form of the second name builder.
        CHECK(cert.Subject() == TbsField(kValidCert, 5));
        CHECK(cert.Subject() == Utf8Name("cpl-test-valid-intermediate"));
        CHECK(cert.Subject() != Name("cpl-test-valid-intermediate"));
        // NameFromCommonName writes the printable form when every character is printable.
        CHECK(NameFromCommonName("cpl-test-valid-intermediate") == Name("cpl-test-valid-intermediate"));
        CHECK(TbsField(kValidCert, 3) == Utf8Name("cpl-test-root"));
    }

    TEST_CASE("FromDer returns the windows that the generator printed") {
        const auto expired = Must(ParseDer(ToVector(kExpiredCert, sizeof(kExpiredCert))));
        CHECK_EQ(expired.NotBefore(), kExpiredCertNotBefore);
        CHECK_EQ(expired.NotAfter(), kExpiredCertNotAfter);
        CHECK(expired.NotAfter() < kFixedNow);

        const auto notYetValid = Must(ParseDer(ToVector(kNotYetValidCert, sizeof(kNotYetValidCert))));
        CHECK_EQ(notYetValid.NotBefore(), kNotYetValidCertNotBefore);
        CHECK_EQ(notYetValid.NotAfter(), kNotYetValidCertNotAfter);
        CHECK(notYetValid.NotBefore() > kFixedNow + 86400);

        // OpenSSL writes GeneralizedTime from 2050 on and UTCTime before, so this
        // certificate has both.
        const auto generalized = Must(ParseDer(ToVector(kGeneralizedTimeCert, sizeof(kGeneralizedTimeCert))));
        CHECK_EQ(generalized.NotBefore(), kGeneralizedTimeCertNotBefore);
        CHECK_EQ(generalized.NotAfter(), kGeneralizedTimeCertNotAfter);
        CHECK_EQ(generalized.NotAfter(), ReferenceUnix(2055, 6, 1, 0, 0, 0));

        CHECK(expired.Der() == ToVector(kExpiredCert, sizeof(kExpiredCert)));
        CHECK(generalized.Der() == ToVector(kGeneralizedTimeCert, sizeof(kGeneralizedTimeCert)));
    }

    TEST_CASE("FromDer converts UTCTime and GeneralizedTime like an independent reference") {
        struct Form {
            uint8_t tag;
            const char *text;
            int year;
            int month;
            int day;
            int hour;
            int minute;
            int second;
        };
        const Form forms[] = {
            {0x17, "700101000000Z", 1970, 1, 1, 0, 0, 0},
            {0x17, "691231235959Z", 1969, 12, 31, 23, 59, 59},
            {0x17, "500101000000Z", 1950, 1, 1, 0, 0, 0},
            {0x17, "491231235959Z", 2049, 12, 31, 23, 59, 59},
            {0x17, "000229120000Z", 2000, 2, 29, 12, 0, 0},
            {0x17, "800229000000Z", 1980, 2, 29, 0, 0, 0},
            {0x17, "990701000000Z", 1999, 7, 1, 0, 0, 0},
            {0x18, "20260601000000Z", 2026, 6, 1, 0, 0, 0},
            {0x18, "20500101000000Z", 2050, 1, 1, 0, 0, 0},
            {0x18, "21000228000000Z", 2100, 2, 28, 0, 0, 0},
            {0x18, "24000229000000Z", 2400, 2, 29, 0, 0, 0},
            {0x18, "00000101000000Z", 0, 1, 1, 0, 0, 0},
            {0x18, "99991231235959Z", 9999, 12, 31, 23, 59, 59},
        };
        for (const Form &form : forms) {
            SyntheticCertificate certificate = ValidShape();
            certificate.validity = Seq({Time(form.tag, form.text), GeneralizedTime("99991231235959Z")});
            const auto parsed = Must(ParseDer(certificate.Build()));
            const int64_t expected = ReferenceUnix(form.year, form.month, form.day, form.hour, form.minute,
                                                   form.second);
            CHECK_MESSAGE(parsed.NotBefore() == expected,
                          form.text << ": " << parsed.NotBefore() << " instead of " << expected);
        }
    }

    TEST_CASE("FromDer rejects times that are not the two forms of RFC 5280") {
        const char *const texts[] = {
            "261300000000Z",        // month 13
            "260100000000Z",        // day 0
            "260631000000Z",        // June has 30 days
            "260229000000Z",        // 2026 is not a leap year
            "21000229000000Z",      // 2100 is not a leap year
            "19000229000000Z",      // 1900 is not a leap year
            "261201240000Z",        // hour 24
            "261201006000Z",        // minute 60
            "261201000060Z",        // second 60, the leap second that RFC 5280 does not allow
            "260601000000+0100",    // an offset instead of Z
            "2606010000Z",          // no seconds
            "20260601000000.000Z",  // fractions of a second
            "202606010000000Z",     // one digit too many
            "26A601000000Z",        // not a digit
            "260601000000z",        // lowercase
            " 60601000000Z",        // a space
            "",                     // nothing
        };
        for (const char *text : texts) {
            INFO(text);
            SyntheticCertificate certificate = ValidShape();
            certificate.validity = Seq({UtcTime(text), UtcTime("280601000000Z")});
            ExpectParseError(certificate.Build(), "tbs certificate notBefore");
            certificate.validity = Seq({UtcTime("260601000000Z"), GeneralizedTime(text)});
            ExpectParseError(certificate.Build(), "tbs certificate notAfter");
        }
        // The right length with another identifier octet is not a Time either.
        SyntheticCertificate certificate = ValidShape();
        certificate.validity = Seq({GeneralizedTime("260601000000Z"), Time(0x0C, "20260601000000Z")});
        ExpectParseError(certificate.Build(), "tbs certificate notBefore");
    }

    TEST_CASE("FromDer accepts the optional elements, also when they are absent") {
        // With every optional element: [1] and [2] hold five octets, [3] a SEQUENCE.
        SyntheticCertificate all = ValidShape();
        all.issuerUniqueId = Bytes({0x81, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04});
        all.subjectUniqueId = Bytes({0x82, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04});
        const auto withAll = Must(ParseDer(all.Build()));
        CHECK_EQ(withAll.NotBefore(), kValidCertNotBefore);

        // Without the version (a v1 certificate) and without the extensions.
        SyntheticCertificate none = ValidShape();
        none.version.clear();
        none.extensions.clear();
        const auto bare = Must(ParseDer(none.Build()));
        CHECK(std::memcmp(bare.PublicKey().data(), kValidCertPublicKey, sizeof(kValidCertPublicKey)) == 0);
        CHECK_EQ(bare.NotAfter(), kValidCertNotAfter);
    }

    TEST_CASE("FromDer accepts the long form of the length up to three octets") {
        // An extension of more than 65536 octets: the OCTET STRING, the extensions, the
        // tbsCertificate and the certificate all need three length octets.
        SyntheticCertificate certificate = ValidShape();
        const std::vector<uint8_t> big(70000, 0x42);
        certificate.extensions = Tlv(0xA3, Seq({
            Seq({Bytes({0x06, 0x03, 0x55, 0x1D, 0x13}), Tlv(0x04, big)}),
        }));
        const std::vector<uint8_t> der = certificate.Build();
        REQUIRE(der.size() > 0x10000);
        const auto parsed = Must(ParseDer(der));
        CHECK_EQ(parsed.NotBefore(), kValidCertNotBefore);
        CHECK(parsed.Der() == der);
        // The same certificate with one octet too many in the length is over-long.
        const std::vector<uint8_t> padded = Bytes({
            0x30, 0x84, 0x00, static_cast<int>(der[2]), static_cast<int>(der[3]), static_cast<int>(der[4]),
        });
        ExpectParseError(WithHeader(der, padded), "length is over-long");

        // The long form with three octets: an OCTET STRING of 65536 octets. Four octets name at
        // least 16 MiB, more than a test needs to build; the reader rejects longer forms.
        std::vector<uint8_t> huge(5 + 0x10000, 0x00);
        huge[0] = 0x04;
        huge[1] = 0x83;
        huge[2] = 0x01;
        const auto header = der::ReadHeader(huge.data(), huge.size());
        REQUIRE(header.has_value());
        CHECK(header->tag == 0x04);
        CHECK(header->contentSize == 0x10000);
        CHECK_FALSE(der::ReadHeader(huge.data(), huge.size() - 1).has_value());

        // The same value in the four octet form is over-long, and five octets are too many.
        const std::vector<uint8_t> overLong = {0x04, 0x84, 0x00, 0x01, 0x00, 0x00};
        CHECK_FALSE(der::ReadHeader(overLong.data(), overLong.size()).has_value());
        const std::vector<uint8_t> tooLong = {0x04, 0x85, 0x00, 0x00, 0x01, 0x00, 0x00};
        CHECK_FALSE(der::ReadHeader(tooLong.data(), tooLong.size()).has_value());
    }

    TEST_CASE("FromDer rejects malformed DER") {
        const std::vector<uint8_t> valid = ToVector(kValidCert, sizeof(kValidCert));
        REQUIRE(valid.size() > 300);

        // Every prefix is rejected; the empty input and a null pointer are rejected as well.
        ExpectParseError(std::vector<uint8_t>(), "certificate der is empty");
        const auto nullPointer = Certificate::FromDer(nullptr, 0);
        REQUIRE_FALSE(nullPointer.has_value());
        CHECK_EQ(nullPointer.error().Code.i64, der::DerError);
        for (size_t size = 1; size < valid.size(); size++) {
            const std::vector<uint8_t> prefix(valid.begin(), valid.begin() + static_cast<std::ptrdiff_t>(size));
            ExpectParseError(prefix, "element is truncated");
        }

        // Trailing garbage: one octet, the end-of-contents octets, a second certificate.
        std::vector<uint8_t> garbage = valid;
        garbage.push_back(0x00);
        ExpectParseError(garbage, "trailing garbage after the certificate");
        garbage.push_back(0x00);
        ExpectParseError(garbage, "trailing garbage");
        garbage.insert(garbage.end(), valid.begin(), valid.end());
        ExpectParseError(garbage, "trailing garbage");

        // The identifier and the length octets of the certificate are replaced. The
        // lengths of the rewrites name the certificate (0x018C octets of content).
        struct HeaderCase {
            const char *name;
            std::vector<uint8_t> octets;
            const char *phrase;
        };
        const HeaderCase headers[] = {
            {"the indefinite form of the length", Bytes({0x30, 0x80}),
             "length uses the indefinite form"},
            {"the reserved length octet", Bytes({0x30, 0xFF}), "length octet is reserved"},
            {"five length octets", Bytes({0x30, 0x85, 0x00, 0x00, 0x00, 0x01, 0x8C}),
             "length is longer than four octets"},
            {"a leading zero in the length", Bytes({0x30, 0x83, 0x00, 0x01, 0x8C}),
             "length is over-long"},
            {"four length octets for a short length", Bytes({0x30, 0x84, 0x00, 0x00, 0x01, 0x8C}),
             "length is over-long"},
            {"a length beyond the input", Bytes({0x30, 0x82, 0x7F, 0xFF}),
             "element is truncated"},
            {"a length shorter than the input", Bytes({0x30, 0x82, 0x01, 0x8B}),
             "trailing garbage after the certificate"},
            {"the high tag number form", Bytes({0x3F, 0x82, 0x01, 0x8C}),
             "tag uses the high tag number form"},
            {"a primitive element with a high tag number", Bytes({0x1F, 0x82, 0x01, 0x8C}),
             "tag uses the high tag number form"},
            {"a SET instead of a SEQUENCE", Bytes({0x31, 0x82, 0x01, 0x8C}),
             "certificate is not a sequence"},
            {"an INTEGER instead of a SEQUENCE", Bytes({0x02, 0x82, 0x01, 0x8C}),
             "certificate is not a sequence"},
        };
        for (const HeaderCase &header : headers) {
            const std::string caseName = header.name;
            INFO(caseName);
            std::vector<uint8_t> der = WithHeader(valid, header.octets);
            if (header.octets[1] == 0x80) {
                // The indefinite form ends with the end-of-contents octets.
                der.push_back(0x00);
                der.push_back(0x00);
            }
            ExpectParseError(der, header.phrase);
        }
        // An input that ends inside the length octets.
        ExpectParseError(Bytes({0x30, 0x82, 0x01}), "element is truncated");
        // Well-formed DER, but no certificate.
        ExpectParseError(Bytes({0x30, 0x00}), "certificate does not have exactly three elements");

        // Defects inside the elements.
        struct BodyCase {
            const char *name;
            std::vector<uint8_t> der;
            const char *phrase;
        };
        const BodyCase bodies[] = {
            {"an indefinite length inside the certificate", Bytes({0x30, 0x04, 0x30, 0x80, 0x00, 0x00}),
             "length uses the indefinite form"},
            {"a long form for a short length inside", Bytes({0x30, 0x05, 0x30, 0x81, 0x02, 0x00, 0x00}),
             "length is over-long"},
            {"a leading zero inside", Bytes({0x30, 0x04, 0x30, 0x82, 0x00, 0x80}),
             "length is over-long"},
            {"five length octets inside", Bytes({0x30, 0x07, 0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00}),
             "length is longer than four octets"},
            // The truncated element lies inside the first element, so the certificate lacks its
            // other two elements: that is the first defect.
            {"a truncated element inside", Bytes({0x30, 0x06, 0x30, 0x04, 0x02, 0x03, 0x01, 0x02}),
             "certificate does not have exactly three elements"},
            {"an element that reaches into its sibling", Bytes({0x30, 0x03, 0x02, 0x05, 0x01}),
             "element is truncated"},
            {"a dangling octet inside", Bytes({0x30, 0x04, 0x02, 0x01, 0x00, 0x00}),
             "element is truncated"},
            {"a high tag number inside", Bytes({0x30, 0x04, 0x3F, 0x81, 0x02, 0x00}),
             "tag uses the high tag number form"},
        };
        for (const BodyCase &body : bodies) {
            const std::string caseName = body.name;
            INFO(caseName);
            ExpectParseError(body.der, body.phrase);
        }
    }

    TEST_CASE("FromDer rejects a certificate that does not match the template") {
        typedef void (*Mutation)(SyntheticCertificate &);
        struct Case {
            const char *name;
            Mutation mutate;
        };
        const Case cases[] = {
            {"version holds two integers",
             [](SyntheticCertificate &c) { c.version = Tlv(0xA0, Bytes({0x02, 0x01, 0x02, 0x02, 0x01, 0x02})); }},
            {"version holds an OID",
             [](SyntheticCertificate &c) { c.version = Tlv(0xA0, Bytes({0x06, 0x01, 0x2A})); }},
            {"version is empty",
             [](SyntheticCertificate &c) { c.version = Tlv(0xA0, Bytes({})); }},
            {"version is primitive",
             [](SyntheticCertificate &c) { c.version = Bytes({0x80, 0x03, 0x02, 0x01, 0x02}); }},
            {"no serial number",
             [](SyntheticCertificate &c) { c.serialNumber.clear(); }},
            {"serial number is an OCTET STRING",
             [](SyntheticCertificate &c) { c.serialNumber = Bytes({0x04, 0x01, 0x00}); }},
            {"serial number is an empty INTEGER",
             [](SyntheticCertificate &c) { c.serialNumber = Bytes({0x02, 0x00}); }},
            {"no signature algorithm in tbsCertificate",
             [](SyntheticCertificate &c) { c.tbsSignature.clear(); }},
            {"signature algorithm in tbsCertificate is an OCTET STRING",
             [](SyntheticCertificate &c) { c.tbsSignature = Bytes({0x04, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71}); }},
            {"signature algorithm in tbsCertificate is not well-formed",
             [](SyntheticCertificate &c) { c.tbsSignature = Seq({Bytes({0x06, 0x03, 0x2B, 0x65})}); }},
            {"no issuer",
             [](SyntheticCertificate &c) { c.issuer.clear(); }},
            {"issuer is an OCTET STRING",
             [](SyntheticCertificate &c) { c.issuer = Bytes({0x04, 0x00}); }},
            {"issuer is not well-formed",
             [](SyntheticCertificate &c) { c.issuer = Seq({Bytes({0x31, 0x80, 0x00, 0x00})}); }},
            {"no validity",
             [](SyntheticCertificate &c) { c.validity.clear(); }},
            {"validity has one time",
             [](SyntheticCertificate &c) { c.validity = Seq({UtcTime("260601000000Z")}); }},
            {"validity has three times",
             [](SyntheticCertificate &c) {
                 c.validity = Seq({UtcTime("260601000000Z"), UtcTime("280601000000Z"), UtcTime("280601000000Z")});
             }},
            {"validity is a Time",
             [](SyntheticCertificate &c) { c.validity = UtcTime("260601000000Z"); }},
            {"no subject",
             [](SyntheticCertificate &c) { c.subject.clear(); }},
            {"subject is an OCTET STRING",
             [](SyntheticCertificate &c) { c.subject = Bytes({0x04, 0x00}); }},
            {"no subject public key info",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo.clear(); }},
            {"subject public key info has one element",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed448Algorithm()}); }},
            {"subject public key info has three elements",
             [](SyntheticCertificate &c) {
                 c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), BitString(KeyBytes()), Bytes({0x05, 0x00})});
             }},
            {"subject public key algorithm is an OCTET STRING",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Bytes({0x04, 0x00}), BitString(KeyBytes())}); }},
            {"subject public key is an OCTET STRING",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), Tlv(0x04, KeyBytes())}); }},
            {"subject public key is an empty BIT STRING",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), Bytes({0x03, 0x00})}); }},
            {"subject public key BIT STRING has one unused bit",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), Tlv(0x03, Cat({Bytes({0x01}), KeyBytes()}))}); }},
            {"subject public key BIT STRING has seven unused bits",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), Tlv(0x03, Cat({Bytes({0x07}), KeyBytes()}))}); }},
            {"subject public key has no octets",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), Bytes({0x03, 0x01, 0x00})}); }},
            {"subject public key has 56 octets",
             [](SyntheticCertificate &c) {
                 const std::vector<uint8_t> key = KeyBytes();
                 c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), BitString(std::vector<uint8_t>(key.begin(), key.end() - 1))});
             }},
            {"subject public key has 58 octets",
             [](SyntheticCertificate &c) {
                 std::vector<uint8_t> longer = KeyBytes();
                 longer.push_back(0x00);
                 c.subjectPublicKeyInfo = Seq({Ed448Algorithm(), BitString(longer)});
             }},
            {"issuerUniqueID is not well-formed",
             [](SyntheticCertificate &c) { c.issuerUniqueId = Bytes({0x81, 0x80}); }},
            {"extensions hold an indefinite length",
             [](SyntheticCertificate &c) { c.extensions = Tlv(0xA3, Bytes({0x30, 0x80})); }},
            {"no signature algorithm",
             [](SyntheticCertificate &c) { c.signatureAlgorithm.clear(); }},
            {"signature algorithm is not well-formed",
             [](SyntheticCertificate &c) { c.signatureAlgorithm = Seq({Bytes({0x06, 0x03, 0x2B, 0x65})}); }},
            {"no signature value",
             [](SyntheticCertificate &c) { c.signatureValue.clear(); }},
            {"signature value is an OCTET STRING",
             [](SyntheticCertificate &c) { c.signatureValue = Tlv(0x04, std::vector<uint8_t>(114, 0x5A)); }},
            {"signature value is an empty BIT STRING",
             [](SyntheticCertificate &c) { c.signatureValue = Bytes({0x03, 0x00}); }},
            {"signature value BIT STRING has one unused bit",
             [](SyntheticCertificate &c) { c.signatureValue = Tlv(0x03, Cat({Bytes({0x01}), std::vector<uint8_t>(114, 0x5A)})); }},
            {"signature value BIT STRING has seven unused bits",
             [](SyntheticCertificate &c) { c.signatureValue = Tlv(0x03, Cat({Bytes({0x07}), std::vector<uint8_t>(114, 0x5A)})); }},
        };
        for (const Case &item : cases) {
            INFO(item.name);
            SyntheticCertificate certificate = ValidShape();
            item.mutate(certificate);
            ExpectParseError(certificate.Build(), "");
        }

        // The shape of the certificate itself.
        SyntheticCertificate certificate = ValidShape();
        ExpectParseError(Seq({Bytes({0x02, 0x01, 0x00}), certificate.signatureAlgorithm, certificate.signatureValue}),
                         "tbs certificate is not a sequence");
        ExpectParseError(Seq({certificate.Tbs(), certificate.signatureAlgorithm}),
                         "certificate does not have exactly three elements");
        ExpectParseError(Seq({certificate.Tbs(), certificate.signatureAlgorithm, certificate.signatureValue,
                              certificate.signatureValue}),
                         "certificate does not have exactly three elements");
        ExpectParseError(Tlv(0x30, Bytes({0x30, 0x80})),
                         "length uses the indefinite form");

        // The optional elements come in one order and appear once.
        certificate.extensions.clear();
        const std::vector<uint8_t> uniqueId = Bytes({0x81, 0x02, 0x00, 0x01});
        const std::vector<uint8_t> extensionElement = ValidShape().extensions;
        // The mandatory elements, up to the subject public key info.
        const std::vector<uint8_t> mandatory = certificate.Fields();
        const std::vector<uint8_t> unknown = Bytes({0xA4, 0x03, 0x02, 0x01, 0x02});
        // [3] with a well-formed header and an element of the indefinite form inside. The
        // identifiers [1] and [2] are primitive: any content of theirs is well-formed.
        const std::vector<uint8_t> malformed = Bytes({0xA3, 0x02, 0x30, 0x80});
        const char *const unexpected = "tbs certificate has an unexpected element";
        const auto certificateWith = [&](const std::vector<uint8_t> &fields) {
            return Seq({Tlv(0x30, Cat({fields})), certificate.signatureAlgorithm, certificate.signatureValue});
        };
        ExpectParseError(certificateWith(Cat({mandatory, extensionElement, uniqueId})),
                         unexpected); // [3] before [1]
        ExpectParseError(certificateWith(Cat({mandatory, uniqueId, uniqueId, extensionElement})),
                         unexpected); // [1] twice
        ExpectParseError(certificateWith(Cat({mandatory, extensionElement, extensionElement})),
                         unexpected); // [3] twice
        ExpectParseError(certificateWith(Cat({mandatory, unknown})),
                         unexpected); // [4] does not exist
        ExpectParseError(certificateWith(Cat({mandatory, malformed})),
                         "tbs certificate optional element is not well-formed der");
        // In their order they are accepted.
        const auto ordered = Must(ParseDer(certificateWith(Cat({mandatory, uniqueId, Bytes({0x82, 0x02, 0x00, 0x01}),
                                                               extensionElement}))));
        CHECK(ordered.NotBefore() == kValidCertNotBefore);
    }

    TEST_CASE("FromDer rejects every algorithm other than Ed448 without parameters") {
        struct OtherAlgorithm {
            const char *name;
            std::vector<uint8_t> identifier;
        };
        const OtherAlgorithm others[] = {
            {"ecdsa-with-SHA256", EcdsaWithSha256()},
            {"the algorithm of an EC P-256 key", EcP256Algorithm()},
            {"Ed448 with a NULL parameter", Ed448WithNull()},
            {"Ed448 with an empty SEQUENCE as parameter",
             Seq({Bytes({0x06, 0x03, 0x2B, 0x65, 0x71}), Bytes({0x30, 0x00})})},
            {"Ed25519", Ed25519Algorithm()},
            {"Ed25519 with a NULL parameter", Ed25519WithNull()},
        };
        for (const OtherAlgorithm &other : others) {
            const std::string caseName = other.name;
            INFO(caseName);
            SyntheticCertificate inside = ValidShape();
            inside.tbsSignature = other.identifier;
            ExpectAlgoError(inside.Build(), "tbs certificate signature algorithm is not ed448");
            SyntheticCertificate outside = ValidShape();
            outside.signatureAlgorithm = other.identifier;
            ExpectAlgoError(outside.Build(), "certificate signature algorithm is not ed448");
            SyntheticCertificate key = ValidShape();
            key.subjectPublicKeyInfo = Seq({other.identifier, BitString(KeyBytes())});
            ExpectAlgoError(key.Build(), "subject public key algorithm is not ed448");
        }

        // A bare OID is not an AlgorithmIdentifier. That is a defect of the structure.
        SyntheticCertificate bareInside = ValidShape();
        bareInside.tbsSignature = Bytes({0x06, 0x03, 0x2B, 0x65, 0x71});
        ExpectParseError(bareInside.Build(),
                         "tbs certificate signature algorithm is missing or has the wrong tag");
        SyntheticCertificate bareOutside = ValidShape();
        bareOutside.signatureAlgorithm = Bytes({0x06, 0x03, 0x2B, 0x65, 0x71});
        ExpectParseError(bareOutside.Build(), "signature algorithm is not a well-formed sequence");
        SyntheticCertificate bareKey = ValidShape();
        bareKey.subjectPublicKeyInfo = Seq({Bytes({0x06, 0x03, 0x2B, 0x65, 0x71}), BitString(KeyBytes())});
        ExpectParseError(bareKey.Build(), "subject public key algorithm is not a well-formed sequence");
    }

    TEST_CASE("FromDer rejects the certificates with a defect that the tests built") {
        // The certificate with an Ed25519 key: the key algorithm is the first defect.
        ExpectAlgoError(ToVector(kEcdsaCert, sizeof(kEcdsaCert)), "subject public key algorithm");
        // A real Ed25519 certificate (plan07 9.4): another algorithm everywhere. The
        // subject public key is what the reader notices first - a 32 octet key is a
        // consequence of the other key algorithm, so that is where it stops.
        ExpectAlgoError(ToVector(cross::kValidCert, sizeof(cross::kValidCert)),
                        "subject public key algorithm is not ed448");

        // The same defect on a real certificate: the algorithm identifiers of kValidCert
        // are replaced, byte surgery that OpenSSL refuses to do itself.
        const std::vector<uint8_t> outerMismatch = WithOuterField(kValidCert, 1, Ed25519Algorithm());
        ExpectAlgoError(outerMismatch, "certificate signature algorithm is not ed448");
        const std::vector<uint8_t> tbsMismatch = WithTbsField(kValidCert, 2, Ed25519Algorithm());
        ExpectAlgoError(tbsMismatch, "tbs certificate signature algorithm is not ed448");
        const std::vector<uint8_t> nullParams = WithTbsField(kValidCert, 2, Ed448WithNull());
        ExpectAlgoError(nullParams, "tbs certificate signature algorithm is not ed448");

        // A BIT STRING that claims unused bits.
        std::vector<uint8_t> signatureOctets = ElementContentOf(OuterField(kValidCert, 2));
        REQUIRE(signatureOctets.size() == 115);
        signatureOctets.erase(signatureOctets.begin()); // the zero of "no unused bits"
        const std::vector<uint8_t> unusedBitsSig = WithOuterField(
            kValidCert, 2, BitStringWithUnusedBits(0x01, signatureOctets));
        ExpectParseError(unusedBitsSig, "signature value bit string");
        const std::vector<uint8_t> unusedBitsKey = WithTbsField(
            kValidCert, 6, Seq({Ed448Algorithm(), BitStringWithUnusedBits(0x01, KeyBytes())}));
        ExpectParseError(unusedBitsKey, "subject public key bit string");

        // A key of the wrong length in an otherwise real certificate.
        std::vector<uint8_t> longer = KeyBytes();
        longer.push_back(0x00);
        const std::vector<uint8_t> longKey = WithTbsField(
            kValidCert, 6, Seq({Ed448Algorithm(), BitString(longer)}));
        ExpectParseError(longKey, "subject public key is not 57 bytes");

        // The forged certificate is well-formed: who signed it is not a question of parsing.
        const auto forged = Must(ParseDer(ToVector(kForgedCert, sizeof(kForgedCert))));
        CHECK(forged.NotBefore() == kValidCertNotBefore);
    }

    TEST_CASE("VerifySignature accepts the certificate of the root") {
        const auto cert = Must(ParseDer(ToVector(kValidCert, sizeof(kValidCert))));
        CHECK_EQ(Must(cert.VerifySignature(RootKey())), 0);
    }

    TEST_CASE("CheckValidity applies the grace before notBefore") {
        const auto cert = Must(ParseDer(ToVector(kValidCert, sizeof(kValidCert))));
        CHECK_EQ(Must(cert.CheckValidity(kFixedNow, 86400)), 0);
        CHECK_EQ(Must(cert.CheckValidity(kValidCertNotBefore, 86400)), 0);
        CHECK_EQ(Must(cert.CheckValidity(kValidCertNotBefore - 86400, 86400)), 0);
        CHECK_EQ(Must(cert.CheckValidity(kValidCertNotAfter, 86400)), 0);
        // Without a grace the window starts at notBefore.
        ExpectFailure(cert.CheckValidity(kValidCertNotBefore - 1, 0), NotYetValid, "not yet valid");
        // One second before the grace and one second after notAfter.
        const auto early = ExpectFailure(cert.CheckValidity(kValidCertNotBefore - 86401, 86400),
                                         NotYetValid, "not yet valid");
        CHECK(early.Reason.find("[X] cert448: ") == 0);
        ExpectFailure(cert.CheckValidity(kValidCertNotAfter + 1, 86400), Expired, "expired");
        // The extremes of the time argument do not overflow.
        ExpectFailure(cert.CheckValidity(INT64_MIN, 86400), NotYetValid, "");
        ExpectFailure(cert.CheckValidity(INT64_MAX, 86400), Expired, "");
        // A negative grace is a parameter error.
        ExpectFailure(cert.CheckValidity(kFixedNow, -1), static_cast<int64_t>(cpl::Error::InvalidArgument), "");

        const auto expired = Must(ParseDer(ToVector(kExpiredCert, sizeof(kExpiredCert))));
        ExpectFailure(expired.CheckValidity(kFixedNow, 86400), Expired, "expired");
        CHECK_EQ(Must(expired.CheckValidity(kExpiredCertNotAfter, 86400)), 0);
        ExpectFailure(expired.CheckValidity(kExpiredCertNotAfter + 1, 86400), Expired, "expired");
        CHECK_EQ(Must(expired.CheckValidity(kExpiredCertNotBefore - 86400, 86400)), 0);
        ExpectFailure(expired.CheckValidity(kExpiredCertNotBefore - 86401, 86400), NotYetValid, "");

        const auto notYetValid = Must(ParseDer(ToVector(kNotYetValidCert, sizeof(kNotYetValidCert))));
        ExpectFailure(notYetValid.CheckValidity(kFixedNow, 86400), NotYetValid, "not yet valid");
        CHECK_EQ(Must(notYetValid.CheckValidity(kNotYetValidCertNotBefore - 86400, 86400)), 0);
    }

    TEST_CASE("VerifySignature rejects a certificate that the root did not sign") {
        const auto cert = Must(ParseDer(ToVector(kValidCert, sizeof(kValidCert))));
        ExpectFailure(cert.VerifySignature(OtherRootKey()), BadSignature, "verify failed");
        naion448::EPK zero{};
        ExpectFailure(cert.VerifySignature(zero), BadSignature, "");

        // The forged certificate is well-formed and inside its window: only its signer is wrong.
        const auto forged = Must(ParseDer(ToVector(kForgedCert, sizeof(kForgedCert))));
        ExpectFailure(forged.VerifySignature(RootKey()), BadSignature, "verify failed");
        CHECK_EQ(Must(forged.VerifySignature(OtherRootKey())), 0);

        // A changed octet in tbsCertificate breaks the signature: the certificate still
        // parses, because the last octet of tbsCertificate lies inside the value of the
        // last extension, where every byte is DER-neutral.
        std::vector<uint8_t> tampered = ToVector(kValidCert, sizeof(kValidCert));
        const size_t tbsOffset = HeaderSize(tampered.data());
        const size_t tbsSize = ElementSize(tampered.data() + tbsOffset);
        REQUIRE(tbsSize > 8);
        tampered[tbsOffset + tbsSize - 1] ^= 0x01;
        const auto changed = Must(ParseDer(tampered));
        CHECK(changed.Der() == tampered);
        ExpectFailure(changed.VerifySignature(RootKey()), BadSignature, "verify failed");

        // A changed octet inside the signature value itself (plan07 9.4).
        std::vector<uint8_t> brokenSignature = ToVector(kValidCert, sizeof(kValidCert));
        brokenSignature.back() ^= 0x01;
        const auto broken = Must(ParseDer(brokenSignature));
        ExpectFailure(broken.VerifySignature(RootKey()), BadSignature, "verify failed");

        // A certificate whose signature is not 114 octets is not the object of an Ed448
        // signature, and neither is an empty one.
        SyntheticCertificate broken2 = ValidShape();
        broken2.signatureValue = BitString(std::vector<uint8_t>(113, 0x5A));
        const auto shortSig = Must(ParseDer(broken2.Build()));
        ExpectFailure(shortSig.VerifySignature(RootKey()), BadSignature, "not 114 bytes");
        broken2.signatureValue = BitString(std::vector<uint8_t>(115, 0x5A));
        const auto longSig = Must(ParseDer(broken2.Build()));
        ExpectFailure(longSig.VerifySignature(RootKey()), BadSignature, "not 114 bytes");
        broken2.signatureValue = Bytes({0x03, 0x01, 0x00});
        const auto emptySig = Must(ParseDer(broken2.Build()));
        ExpectFailure(emptySig.VerifySignature(RootKey()), BadSignature, "not 114 bytes");
    }

    TEST_CASE("the day grace does not overflow at the smallest int64_t") {
        CHECK(cpl::cert448::impl::IsAtOrAfter(INT64_MIN, INT64_MIN, 86400));
        CHECK(cpl::cert448::impl::IsAtOrAfter(INT64_MIN, INT64_MIN + 86400, 86400));
        CHECK(cpl::cert448::impl::IsAtOrAfter(INT64_MIN + 1, INT64_MIN + 86401, 86400));
        CHECK_FALSE(cpl::cert448::impl::IsAtOrAfter(INT64_MIN, INT64_MIN + 86401, 86400));
        CHECK(cpl::cert448::impl::IsAtOrAfter(kFixedNow, kFixedNow + 86400, 86400));
        CHECK_FALSE(cpl::cert448::impl::IsAtOrAfter(kFixedNow, kFixedNow + 86401, 86400));
        CHECK(cpl::cert448::impl::IsAtOrAfter(INT64_MAX, INT64_MAX, 86400));
    }

    TEST_CASE("ToPem and FromPem go through the text form") {
        const auto cert = Must(Certificate::FromDer(kValidCert, sizeof(kValidCert)));
        const std::string text = cert.ToPem();
        CHECK(text.rfind("-----BEGIN CERTIFICATE-----\n", 0) == 0);
        const auto back = Must(Certificate::FromPem(text));
        CHECK(back.Der() == cert.Der());
        // Prose around the block, as a real file has it.
        const auto surrounded = Must(Certificate::FromPem("about:\n" + text + "the end\n"));
        CHECK(surrounded.Der() == cert.Der());
        // A PRIVATE KEY block is not a certificate.
        const auto wrong = Certificate::FromPem(pem::Encode("PRIVATE KEY", cert.Der()));
        REQUIRE_FALSE(wrong.has_value());
        CHECK(wrong.error().Code.i64 == cpl::pem::PemError);
    }

    // ---- PrivateKey ------------------------------------------------------------------------

    TEST_CASE("FromSeed derives the keys of the generator") {
        const auto rootKey = Must(PrivateKey::FromSeed(SeedOfLabel("root")));
        CHECK(std::memcmp(rootKey.PublicKey().data(), kRootPublicKey, 57) == 0);
        const auto interKey = Must(PrivateKey::FromSeed(SeedOfLabel("intermediate")));
        CHECK(std::memcmp(interKey.PublicKey().data(), kValidCertPublicKey, 57) == 0);

        // The certificate names the key that its holder owns.
        const auto cert = Must(Certificate::FromDer(kValidCert, sizeof(kValidCert)));
        CHECK(cert.Matches(interKey));
        CHECK_FALSE(cert.Matches(rootKey));
    }

    TEST_CASE("the DER of a private key is the PKCS#8 form of 73 octets") {
        const auto key = Must(PrivateKey::FromSeed(SeedOfLabel("intermediate")));
        const Stream der = key.Der();
        REQUIRE(der.size() == 73);
        const uint8_t prefix[] = {0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03,
                                  0x2B, 0x65, 0x71, 0x04, 0x3B, 0x04, 0x39};
        CHECK(std::memcmp(der.data(), prefix, sizeof(prefix)) == 0);

        // The octets are exactly what the generator printed (plan07 9.4): the PKCS#8
        // form stores the 57 byte secret key, and that is what SecretKey() returns.
        CHECK(ToVector(der.data(), der.size())
              == ToVector(kValidCertPrivateKey, sizeof(kValidCertPrivateKey)));
        CHECK(key.SecretKey().size() == 57);
        const naion448::ESK secret = key.SecretKey();
        CHECK(std::memcmp(secret.data(), kValidCertSecretKey, sizeof(kValidCertSecretKey)) == 0);

        // The way back, from DER and from PEM.
        const auto fromDer = Must(PrivateKey::FromDer(der.data(), der.size()));
        CHECK(std::memcmp(fromDer.PublicKey().data(), key.PublicKey().data(), 57) == 0);
        CHECK(fromDer.SecretKey() == key.SecretKey());
        const auto fromPem = Must(PrivateKey::FromPem(key.ToPem()));
        CHECK(std::memcmp(fromPem.PublicKey().data(), key.PublicKey().data(), 57) == 0);
        CHECK(fromPem.ToPem() == key.ToPem());
    }

    TEST_CASE("FromDer rejects the private keys that are not PKCS#8 Ed448") {
        // A builder of the PKCS#8 structure with chosen defects.
        const auto pkcs8 = [](const std::vector<uint8_t> &version,
                              const std::vector<uint8_t> &algorithm,
                              const std::vector<uint8_t> &secret) -> std::vector<uint8_t> {
            return Seq({version, algorithm, Tlv(0x04, Tlv(0x04, secret))});
        };
        const naion448::ESK secretOf = Must(PrivateKey::FromSeed(SeedOfLabel("intermediate"))).SecretKey();
        const std::vector<uint8_t> secretBytes(secretOf.begin(), secretOf.end());
        const std::vector<uint8_t> valid = pkcs8(Bytes({0x02, 0x01, 0x00}), Ed448Algorithm(), secretBytes);
        CHECK(Must(PrivateKey::FromDer(valid.data(), valid.size())).SecretKey() == secretOf);

        ExpectFailure(PrivateKey::FromDer(nullptr, 0), der::DerError, "is empty");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x02, 0x00, 0x00}), Ed448Algorithm(), secretBytes),
                            "version is not zero");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x01, 0x01}), Ed448Algorithm(), secretBytes),
                            "version is not zero");
        ExpectAlgoKeyError(pkcs8(Bytes({0x02, 0x01, 0x00}), Ed448WithNull(), secretBytes),
                           "algorithm is not ed448");
        // An Ed25519 key file (plan07 9.4): the seed of the Ed25519 vectors in their own
        // PKCS#8 form.
        const std::vector<uint8_t> ed25519Seed(32, 0x11);
        ExpectAlgoKeyError(pkcs8(Bytes({0x02, 0x01, 0x00}), Ed25519Algorithm(), ed25519Seed),
                           "algorithm is not ed448");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x01, 0x00}), Ed448Algorithm(),
                                  std::vector<uint8_t>(secretBytes.begin(), secretBytes.begin() + 56)),
                            "57 byte secret key");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x01, 0x00}), Ed448Algorithm(),
                                  std::vector<uint8_t>(secretBytes.begin(), secretBytes.end() - 1)),
                            "57 byte secret key");
        // Trailing octets, an empty input, a truncated element.
        std::vector<uint8_t> trailing = valid;
        trailing.push_back(0x00);
        ExpectParseKeyError(trailing, "trailing octets");
        ExpectParseKeyError(std::vector<uint8_t>(), "is empty");
        ExpectParseKeyError(std::vector<uint8_t>(valid.begin(), valid.begin() + 20), "truncated");
    }

    TEST_CASE("Sign produces the signature that the public key verifies") {
        const auto key = Must(PrivateKey::FromSeed(SeedOfLabel("intermediate")));
        const Stream message = Text("hello world");
        const auto signature = Must(key.Sign(message));
        REQUIRE(signature.size() == 114);
        CHECK_EQ(naion448_sign_verify(signature.data(), kValidCertPublicKey, message.data(),
                                      message.size()), 0);
        // A changed message does not verify.
        Stream changed = message;
        changed[0] ^= 0x01;
        CHECK_NE(naion448_sign_verify(signature.data(), kValidCertPublicKey, changed.data(),
                                      changed.size()), 0);
        // Signing is deterministic: the same key and message, the same signature.
        CHECK(Must(key.Sign(message)) == signature);
    }

    TEST_CASE("Generate derives a key from system randomness") {
        const auto first = Must(PrivateKey::Generate());
        const auto second = Must(PrivateKey::Generate());
        CHECK(std::memcmp(first.PublicKey().data(), second.PublicKey().data(), 57) != 0);
        // The generated key is a working key.
        const Stream message = Text("ping");
        const auto signature = Must(first.Sign(message));
        CHECK_EQ(naion448_sign_verify(signature.data(), first.PublicKey().data(), message.data(),
                                      message.size()), 0);
        const auto back = Must(PrivateKey::FromDer(first.Der().data(), first.Der().size()));
        CHECK(back.SecretKey() == first.SecretKey());
    }

    // ---- Issue and the certificate chain ---------------------------------------------------

    TEST_CASE("the extension factories write the octets of the standard") {
        CHECK(Extension::BasicConstraints(true).value == Bytes({0x30, 0x03, 0x01, 0x01, 0xFF}));
        CHECK(Extension::BasicConstraints(false).value == Bytes({0x30, 0x00}));
        CHECK(Extension::BasicConstraints(true, 0).value
              == Bytes({0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00}));
        // A path length without the CA flag turns the CA flag on.
        CHECK(Extension::BasicConstraints(false, 0).value == Extension::BasicConstraints(true, 0).value);
        // keyUsage: bit 0 is the high bit of the first octet, trailing zero bits are removed.
        CHECK(Extension::KeyUsage(kKeyCertSign | kCrlSign).value
              == Bytes({0x03, 0x02, 0x01, 0x06}));
        CHECK(Extension::KeyUsage(kDigitalSignature | kKeyCertSign).value
              == Bytes({0x03, 0x02, 0x02, 0x84}));
        CHECK(Extension::KeyUsage(kDecipherOnly).value
              == Bytes({0x03, 0x03, 0x07, 0x00, 0x80}));
        CHECK(Extension::KeyUsage(0).value == Bytes({0x03, 0x01, 0x00}));
    }

    TEST_CASE("Issue reproduces the certificate of the generator byte for byte") {
        const auto rootKey = Must(PrivateKey::FromSeed(SeedOfLabel("root")));
        const auto interKey = Must(PrivateKey::FromSeed(SeedOfLabel("intermediate")));

        CertificateTemplate t{};
        t.serial = 0x1000;
        t.issuer = TbsField(kValidCert, 3);
        t.subject = TbsField(kValidCert, 5);
        t.notBefore = kValidCertNotBefore;
        t.notAfter = kValidCertNotAfter;
        t.publicKey = interKey.PublicKey();
        // The extensions of OpenSSL, with the SHA-1 key identifiers it writes for Ed448.
        t.extensions = OpenSSLIntermediateExtensions(
            ToVector(interKey.PublicKey().data(), interKey.PublicKey().size()),
            ToVector(rootKey.PublicKey().data(), rootKey.PublicKey().size()));

        const auto issued = Must(Certificate::Issue(t, rootKey));
        const std::vector<uint8_t> expected = ToVector(kValidCert, sizeof(kValidCert));
        CHECK_MESSAGE(issued.Der() == expected, DescribeDifference(issued.Der(), expected));
        // And it verifies under the root of the generator.
        CHECK_EQ(Must(issued.VerifySignature(RootKey())), 0);
        CHECK(issued.Matches(interKey));
    }

    TEST_CASE("Issue builds a CA of its own and an intermediate under it") {
        const OwnCa ca;

        // The root is self-signed, carries its subject and is inside its window.
        CHECK_EQ(Must(ca.rootCert.VerifySignature(ca.rootKey.PublicKey())), 0);
        CHECK_EQ(Must(ca.rootCert.CheckValidity(kFixedNow, 0)), 0);
        CHECK(ca.rootCert.Subject() == Name("cpl-test-own-root"));

        // The intermediate is signed by the root, carries its own subject and the key of
        // its holder.
        CHECK_EQ(Must(ca.interCert.VerifySignature(ca.rootKey.PublicKey())), 0);
        CHECK_EQ(Must(ca.interCert.CheckValidity(kFixedNow, 0)), 0);
        CHECK(ca.interCert.Subject() == Name("cpl-test-own-intermediate"));
        CHECK(ca.interCert.Matches(ca.interKey));
        CHECK(ca.interCert.Subject() != ca.rootCert.Subject());

        // The issued certificates parse again and keep their octets.
        const auto rootAgain = Must(Certificate::FromDer(ca.rootCert.Der().data(),
                                                        ca.rootCert.Der().size()));
        CHECK(rootAgain.Der() == ca.rootCert.Der());
        CHECK_EQ(Must(rootAgain.VerifySignature(ca.rootKey.PublicKey())), 0);
        const auto interAgain = Must(Certificate::FromPem(ca.interCert.ToPem()));
        CHECK(interAgain.Der() == ca.interCert.Der());
    }

    TEST_CASE("Issue rejects the templates that cannot become a certificate") {
        const OwnCa ca;
        CertificateTemplate t{};
        t.serial = 5;
        t.issuer = ca.rootCert.Subject();
        t.subject = NameFromCommonName("cpl-test-broken");
        t.notBefore = kFixedNow - 86400;
        t.notAfter = kFixedNow + 86400;
        t.publicKey = ca.interKey.PublicKey();
        const auto working = Must(Certificate::Issue(t, ca.rootKey));
        CHECK_EQ(Must(working.VerifySignature(ca.rootKey.PublicKey())), 0);

        const auto rejected = [&](const char *phrase, CertificateTemplate broken) {
            ExpectFailure(Certificate::Issue(broken, ca.rootKey),
                          static_cast<int64_t>(cpl::Error::InvalidArgument), phrase);
        };
        t.serial = 0;
        rejected("serial number", t);
        t.serial = -1;
        rejected("serial number", t);
        t.serial = 5;
        t.notAfter = t.notBefore;
        rejected("validity window", t);
        t.notAfter = t.notBefore - 1;
        rejected("validity window", t);
        t.notAfter = kFixedNow + 86400;
        t.issuer = Bytes({0x04, 0x00});
        rejected("issuer", t);
        t.issuer = Seq({Bytes({0x31, 0x80, 0x00, 0x00})});
        rejected("issuer", t);
        t.issuer = ca.rootCert.Subject();
        t.subject = Bytes({0x04, 0x00});
        rejected("subject", t);
        t.subject = NameFromCommonName("cpl-test-broken");
        naion448::EPK zero{};
        t.publicKey = zero;
        rejected("public key", t);
        t.publicKey = ca.interKey.PublicKey();
        // Extensions: an empty oid, an oid whose last arc continues, an empty value.
        t.extensions.push_back(RawExtension({}, Bytes({0x30, 0x00})));
        rejected("oid", t);
        t.extensions.back().oid = {0x2B, 0x85};
        rejected("oid", t);
        t.extensions.back().oid = {0x55, 0x1D, 0x13};
        t.extensions.back().value = Stream();
        rejected("value", t);
        t.extensions.pop_back();
        // A time no encoding can express.
        t.notBefore = INT64_MIN;
        rejected("range of X.509", t);
        t.notBefore = kFixedNow - 86400;
        t.notAfter = static_cast<int64_t>(4000000000LL) * 86400LL * 400LL;  // far beyond year 9999
        rejected("range of X.509", t);
        // Too many extensions: one more than the limit.
        for (size_t i = 0; i < MaxExtensions + 1; i++) {
            t.extensions.push_back(Extension::BasicConstraints(false));
        }
        rejected("too many extensions", t);
    }

    TEST_CASE("a chain holds its certificates leaf first and verifies level by level") {
        const OwnCa ca;

        // The single certificate of the generator.
        const auto valid = Must(Certificate::FromDer(kValidCert, sizeof(kValidCert)));
        const auto single = Must(CertificateChain::FromCertificates(std::vector<Certificate>{valid}));
        CHECK_EQ(single.Size(), 1);
        CHECK(single.Leaf().Der() == valid.Der());
        CHECK_EQ(Must(single.VerifySignatures(RootKey())), 0);
        ExpectFailure(single.VerifySignatures(OtherRootKey()), BadSignature, "verify failed");
        CHECK_EQ(Must(single.CheckValidity(kFixedNow, 86400)), 0);
        ExpectFailure(single.CheckValidity(kValidCertNotBefore - 86401, 86400), NotYetValid, "");

        // The own CA: [intermediate, root] verifies under the root, [root, intermediate]
        // does not, because the root is not signed by the intermediate.
        const auto chain = Must(CertificateChain::FromCertificates(
            std::vector<Certificate>{ca.interCert, ca.rootCert}));
        CHECK_EQ(chain.Size(), 2);
        CHECK_EQ(chain.At(1).Der(), ca.rootCert.Der());
        CHECK_EQ(Must(chain.VerifySignatures(ca.rootKey.PublicKey())), 0);
        CHECK_EQ(Must(chain.CheckValidity(kFixedNow, 0)), 0);
        ExpectFailure(chain.VerifySignatures(ca.interKey.PublicKey()), BadSignature, "verify failed");
        const auto reversed = Must(CertificateChain::FromCertificates(
            std::vector<Certificate>{ca.rootCert, ca.interCert}));
        ExpectFailure(reversed.VerifySignatures(ca.rootKey.PublicKey()), BadSignature, "verify failed");

        // A certificate of another signer in the middle breaks the chain.
        const auto forged = Must(ParseDer(ToVector(kForgedCert, sizeof(kForgedCert))));
        const auto withForged = Must(CertificateChain::FromCertificates(
            std::vector<Certificate>{ca.interCert, forged, ca.rootCert}));
        ExpectFailure(withForged.VerifySignatures(ca.rootKey.PublicKey()), BadSignature,
                      "verify failed");
    }

    TEST_CASE("a chain goes through DER and PEM and keeps its boundaries") {
        const OwnCa ca;
        const auto valid = Must(Certificate::FromDer(kValidCert, sizeof(kValidCert)));

        // DER: parse again, byte for byte.
        const auto chain = Must(CertificateChain::FromCertificates(
            std::vector<Certificate>{ca.interCert, ca.rootCert}));
        const auto fromDer = Must(CertificateChain::FromDer(chain.Der().data(), chain.Der().size()));
        CHECK(fromDer.Der() == chain.Der());
        CHECK_EQ(fromDer.Size(), 2);

        // PEM: several blocks in a row.
        const auto fromPem = Must(CertificateChain::FromPem(chain.ToPem()));
        CHECK(fromPem.Der() == chain.Der());

        // Empty and over-long chains are rejected, and so is trailing garbage.
        ExpectFailure(CertificateChain::FromCertificates(std::vector<Certificate>{}), der::DerError,
                      "one to sixteen");
        std::vector<Certificate> many(17, valid);
        ExpectFailure(CertificateChain::FromCertificates(many), der::DerError, "one to sixteen");
        std::vector<uint8_t> trailing = chain.Der();
        trailing.push_back(0x00);
        ExpectFailure(CertificateChain::FromDer(trailing.data(), trailing.size()), der::DerError,
                      "trailing octets");
        ExpectFailure(CertificateChain::FromDer(nullptr, 0),
                      static_cast<int64_t>(cpl::Error::NullPointer), "");
        ExpectFailure(CertificateChain::FromDer(chain.Der().data(), chain.Der().size() - 1), der::DerError,
                      "truncated");

        // A chain of two certificates of the generator does not verify under the root: the
        // first one is not signed by the second one.
        const auto expired = Must(ParseDer(ToVector(kExpiredCert, sizeof(kExpiredCert))));
        const auto pair = Must(CertificateChain::FromCertificates(
            std::vector<Certificate>{valid, expired}));
        ExpectFailure(pair.VerifySignatures(RootKey()), BadSignature, "verify failed");
        // The signature check and the validity check are separate: the pair is signed wrong,
        // and the expired certificate also fails the validity check on its own.
        const auto expiredSingle = Must(CertificateChain::FromCertificates(
            std::vector<Certificate>{expired}));
        ExpectFailure(expiredSingle.CheckValidity(kFixedNow, 86400), Expired, "expired");
        CHECK_EQ(Must(expiredSingle.VerifySignatures(RootKey())), 0);
    }

    // ---- CertificateRequest ----------------------------------------------------------------

    static void ExpectCsrError(const std::vector<uint8_t> &der, const char *phrase) {
        ExpectFailure(CertificateRequest::FromDer(der.data(), der.size()), der::DerError, phrase);
    }

    static void ExpectCsrAlgoError(const std::vector<uint8_t> &der, const char *phrase) {
        ExpectFailure(CertificateRequest::FromDer(der.data(), der.size()), UnsupportedAlgorithm,
                      phrase);
    }

    TEST_CASE("a certificate request round trips and carries its requested extensions") {
        // The request of the generator (OpenSSL, plan07 9.6): it verifies, and the
        // library reads its subject and its key.
        const auto foreign = Must(CertificateRequest::FromDer(kValidCsr, sizeof(kValidCsr)));
        const std::vector<uint8_t> foreignSubject = Utf8Name("cpl-test-device");
        CHECK(foreign.Subject() == Stream(foreignSubject.begin(), foreignSubject.end()));
        CHECK(std::memcmp(foreign.PublicKey().data(), kValidCertPublicKey,
                          sizeof(kValidCertPublicKey)) == 0);
        CHECK_EQ(Must(foreign.Verify()), 0);
        CHECK(foreign.RequestedExtensions().empty());

        // A request of the library itself.
        naion448::ESD deviceSeed{};
        for (size_t i = 0; i < deviceSeed.size(); i++) {
            deviceSeed[i] = static_cast<uint8_t>(i + 65);
        }
        const auto device = Must(PrivateKey::FromSeed(deviceSeed));
        const std::vector<uint8_t> subject = Name("cpl-test-device");

        std::vector<Extension> requested{};
        Extension keyUsage = Extension::KeyUsage(kDigitalSignature);
        keyUsage.critical = true;
        requested.push_back(keyUsage);
        requested.push_back(Extension::BasicConstraints(false));

        const auto request = Must(CertificateRequest::Create(subject, device, requested));
        const auto back = Must(CertificateRequest::FromDer(request.Der().data(),
                                                           request.Der().size()));
        CHECK(back.Der() == request.Der());
        CHECK(back.Subject() == Stream(subject.begin(), subject.end()));
        CHECK(back.PublicKey() == device.PublicKey());
        CHECK_EQ(Must(back.Verify()), 0);
        REQUIRE(back.RequestedExtensions().size() == 2);
        CHECK(back.RequestedExtensions()[0].critical);
        CHECK(back.RequestedExtensions()[0].oid == requested[0].oid);
        CHECK(back.RequestedExtensions()[0].value == requested[0].value);
        CHECK(back.RequestedExtensions()[1].value == requested[1].value);
        // The PEM form.
        const auto fromPem = Must(CertificateRequest::FromPem(request.ToPem()));
        CHECK(fromPem.Der() == request.Der());

        // Without requested extensions the attributes are the empty SET OF.
        const auto bare = Must(CertificateRequest::Create(subject, device));
        CHECK(bare.RequestedExtensions().empty());
        CHECK_EQ(Must(bare.Verify()), 0);
        const auto bareBack = Must(CertificateRequest::FromDer(bare.Der().data(),
                                                               bare.Der().size()));
        CHECK(bareBack.Der() == bare.Der());

        // A broken signature is a question for Verify, not for FromDer: the request still
        // parses and keeps the changed octets.
        std::vector<uint8_t> tampered = request.Der();
        tampered.back() ^= 0x01;
        const auto changed = Must(CertificateRequest::FromDer(tampered.data(), tampered.size()));
        CHECK(changed.Der() == Stream(tampered.begin(), tampered.end()));
        ExpectFailure(changed.Verify(), BadSignature, "verify failed");

        // A subject that is not a Name is a parameter error.
        ExpectFailure(CertificateRequest::Create(Bytes({0x04, 0x00}), device),
                      static_cast<int64_t>(cpl::Error::InvalidArgument), "well-formed name");
        // So is a broken extension of the wish.
        Extension broken{};
        broken.oid = {0x55, 0x1D, 0x13};
        broken.value = Stream();
        ExpectFailure(CertificateRequest::Create(subject, device, std::vector<Extension>{broken}),
                      static_cast<int64_t>(cpl::Error::InvalidArgument), "value");
    }

    TEST_CASE("a certificate request is parsed strictly") {
        const auto device = Must(PrivateKey::FromSeed(SeedOfLabel("stranger")));
        const std::vector<uint8_t> subject = Name("cpl-test-device");
        const std::vector<uint8_t> spki = Seq({Ed448Algorithm(),
                                               BitString(ToVector(device.PublicKey().data(), 57))});
        const std::vector<uint8_t> version = Bytes({0x02, 0x01, 0x00});
        const std::vector<uint8_t> noAttributes = Tlv(0xA0, Bytes({}));
        // Signs the info and wraps it into a request.
        const auto wrap = [&](const std::vector<uint8_t> &info) {
            const Stream infoStream(info.begin(), info.end());
            const auto signature = Must(device.Sign(infoStream));
            return Seq({info, Ed448Algorithm(),
                        BitString(ToVector(signature.data(), signature.size()))});
        };

        const std::vector<uint8_t> valid = wrap(Seq({version, subject, spki, noAttributes}));
        const auto parsed = Must(CertificateRequest::FromDer(valid.data(), valid.size()));
        CHECK(parsed.Der() == Stream(valid.begin(), valid.end()));
        CHECK(parsed.RequestedExtensions().empty());

        // The version is not zero, the attributes element is missing.
        ExpectCsrError(wrap(Seq({Bytes({0x02, 0x01, 0x01}), subject, spki, noAttributes})),
                       "version is not zero");
        ExpectCsrError(wrap(Seq({version, subject, spki})),
                       "does not have exactly four elements");
        // Another key algorithm and another signature algorithm: also the Ed25519 form
        // of both (plan07 9.4).
        ExpectCsrAlgoError(wrap(Seq({version, subject,
                                     Seq({EcdsaWithSha256(), BitString(KeyBytes())}),
                                     noAttributes})),
                           "subject public key algorithm");
        ExpectCsrAlgoError(wrap(Seq({version, subject,
                                     Seq({Ed25519Algorithm(), BitString(std::vector<uint8_t>(32, 0x5A))}),
                                     noAttributes})),
                           "subject public key algorithm is not ed448");
        ExpectCsrAlgoError(Seq({Seq({version, subject, spki, noAttributes}), EcdsaWithSha256(),
                                BitString(std::vector<uint8_t>(114, 0x5A))}),
                           "signature algorithm");
        ExpectCsrAlgoError(Seq({Seq({version, subject, spki, noAttributes}), Ed25519Algorithm(),
                                BitString(std::vector<uint8_t>(64, 0x5A))}),
                           "signature algorithm is not ed448");
        // Trailing octets and an empty input.
        std::vector<uint8_t> trailing = valid;
        trailing.push_back(0x00);
        ExpectCsrError(trailing, "trailing octets");
        ExpectCsrError(std::vector<uint8_t>(), "is empty");
        // An attribute whose values are not a SET.
        const std::vector<uint8_t> badAttribute = Tlv(0xA0, Seq({
            Bytes({0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E}),
            Bytes({0x05, 0x00}),
        }));
        ExpectCsrError(wrap(Seq({version, subject, spki, badAttribute})), "values are not a set");
        // The extension request attribute holds one Extensions sequence.
        const std::vector<uint8_t> keyUsageItem = Seq({
            Bytes({0x06, 0x03, 0x55, 0x1D, 0x0F}),
            Tlv(0x04, Bytes({0x03, 0x02, 0x07, 0x80})),
        });
        const auto withExtensions = [&](const std::vector<uint8_t> &extensionsSequence) {
            const std::vector<uint8_t> attribute = Seq({
                Bytes({0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E}),
                Tlv(0x31, extensionsSequence),
            });
            return wrap(Seq({version, subject, spki, Tlv(0xA0, attribute)}));
        };
        ExpectCsrError(withExtensions(Cat({keyUsageItem, keyUsageItem})),
                       "do not hold one extensions sequence");
        // Two extension request attributes.
        const std::vector<uint8_t> attribute = Seq({
            Bytes({0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E}),
            Tlv(0x31, Seq({keyUsageItem})),
        });
        ExpectCsrError(wrap(Seq({version, subject, spki, Tlv(0xA0, Cat({attribute, attribute}))})),
                       "more than one extension request");
        // An extension whose value is not an OCTET STRING.
        const std::vector<uint8_t> brokenItem = Seq({
            Bytes({0x06, 0x03, 0x55, 0x1D, 0x0F}),
            Bytes({0x05, 0x00}),
        });
        ExpectCsrError(withExtensions(Seq({brokenItem})), "value is not an octet string");
        // The good form carries the wish back.
        const std::vector<uint8_t> wished = withExtensions(Seq({keyUsageItem}));
        const auto carried = Must(CertificateRequest::FromDer(wished.data(), wished.size()));
        REQUIRE(carried.RequestedExtensions().size() == 1);
        CHECK(carried.RequestedExtensions()[0].oid == std::vector<uint8_t>({0x55, 0x1D, 0x0F}));
        const std::vector<uint8_t> expectedValue = Bytes({0x03, 0x02, 0x07, 0x80});
        CHECK(carried.RequestedExtensions()[0].value
              == Stream(expectedValue.begin(), expectedValue.end()));
    }

    TEST_CASE("a certificate request with a small-order public key does not verify") {
        // The identity encoding of Ed448 is 57 zero octets, a point of order one. No
        // private key belongs to it, so the request is DER surgery (plan07 9.4): the
        // structure is complete and the signature is a real Ed448 signature, but of
        // another key.
        const auto device = Must(PrivateKey::FromSeed(SeedOfLabel("stranger")));
        const std::vector<uint8_t> subject = Name("cpl-test-device");
        const std::vector<uint8_t> spki = Seq({Ed448Algorithm(),
                                               BitString(std::vector<uint8_t>(57, 0x00))});
        const std::vector<uint8_t> info = Seq({Bytes({0x02, 0x01, 0x00}), subject, spki,
                                               Tlv(0xA0, Bytes({}))});
        const Stream infoStream(info.begin(), info.end());
        const auto signature = Must(device.Sign(infoStream));
        const std::vector<uint8_t> request = Seq({info, Ed448Algorithm(),
                                                  BitString(ToVector(signature.data(),
                                                                    signature.size()))});

        // It parses: the structure and the sizes are those of the algorithm.
        const auto parsed = Must(CertificateRequest::FromDer(request.data(), request.size()));
        const naion448::EPK zero{};
        CHECK(parsed.PublicKey() == zero);
        CHECK(parsed.Subject() == Stream(subject.begin(), subject.end()));
        // But no signature can belong to the degenerate key.
        ExpectFailure(parsed.Verify(), BadSignature, "verify failed");
    }

    TEST_CASE("a destroyed or moved private key leaves only its public key behind") {
        // plan07 appendix D, problem 1: Wipe() has to clear the signing key as
        // well as the stored secret, or the key material stays in the dead
        // object until the memory is reused.  The check copies a key into a
        // filled buffer with placement new, then destroys it or moves from it,
        // and counts what is left (the method of D.7).  It covers both
        // variants, so test_cert.cpp keeps its case count.
        const auto storedSecretOf = [](const cpl::cert::PrivateKey &key) {
            const naion::ESD stored = key.Seed();  // a copy: bind it before iterating
            return std::vector<uint8_t>(stored.begin(), stored.end());
        };
        const auto storedSecretOf448 = [](const cpl::cert448::PrivateKey &key) {
            const naion448::ESK stored = key.SecretKey();
            return std::vector<uint8_t>(stored.begin(), stored.end());
        };
        naion::ESD seed25519{};
        for (size_t i = 0; i < seed25519.size(); i++) {
            seed25519[i] = static_cast<uint8_t>(i + 0x41);
        }
        naion448::ESD seed448{};
        for (size_t i = 0; i < seed448.size(); i++) {
            seed448[i] = static_cast<uint8_t>(i + 0x71);
        }

        for (int mode = 0; mode < 2; mode++) {
            INFO((mode == 0 ? "the destroyed object" : "the moved-from object"));
            {
                const auto live = Must(cpl::cert::PrivateKey::FromSeed(seed25519));
                const std::vector<uint8_t> secret = storedSecretOf(live);
                const size_t publicNonZero = CountNonZero(live.PublicKey().data(),
                                                          live.PublicKey().size());
                alignas(cpl::cert::PrivateKey) unsigned char
                    buffer[sizeof(cpl::cert::PrivateKey)];
                std::memset(buffer, 0xA5, sizeof(buffer));
                new (buffer) cpl::cert::PrivateKey(live);
                if (mode == 0) {
                    reinterpret_cast<cpl::cert::PrivateKey *>(buffer)->~PrivateKey();
                } else {
                    cpl::cert::PrivateKey moved(
                        std::move(*reinterpret_cast<cpl::cert::PrivateKey *>(buffer)));
                    CHECK(moved.PublicKey() == live.PublicKey());
                }
                CHECK(CountNonZero(buffer, sizeof(buffer)) == publicNonZero);
                CHECK(FindBytes(buffer, sizeof(buffer), secret.data(), secret.size())
                      == nullptr);
            }
            {
                const auto live = Must(cpl::cert448::PrivateKey::FromSeed(seed448));
                const std::vector<uint8_t> secret = storedSecretOf448(live);
                const size_t publicNonZero = CountNonZero(live.PublicKey().data(),
                                                          live.PublicKey().size());
                alignas(cpl::cert448::PrivateKey) unsigned char
                    buffer[sizeof(cpl::cert448::PrivateKey)];
                std::memset(buffer, 0xA5, sizeof(buffer));
                new (buffer) cpl::cert448::PrivateKey(live);
                if (mode == 0) {
                    reinterpret_cast<cpl::cert448::PrivateKey *>(buffer)->~PrivateKey();
                } else {
                    cpl::cert448::PrivateKey moved(
                        std::move(*reinterpret_cast<cpl::cert448::PrivateKey *>(buffer)));
                    CHECK(moved.PublicKey() == live.PublicKey());
                }
                CHECK(CountNonZero(buffer, sizeof(buffer)) == publicNonZero);
                CHECK(FindBytes(buffer, sizeof(buffer), secret.data(), secret.size())
                      == nullptr);
            }
        }
    }

    TEST_CASE("the CA issues a certificate from a request") {
        const OwnCa ca;
        naion448::ESD deviceSeed{};
        for (size_t i = 0; i < deviceSeed.size(); i++) {
            deviceSeed[i] = static_cast<uint8_t>(i + 65);
        }
        const auto device = Must(PrivateKey::FromSeed(deviceSeed));
        std::vector<Extension> requested{};
        requested.push_back(Extension::KeyUsage(kDigitalSignature));
        const auto request = Must(CertificateRequest::Create(Name("cpl-test-device"), device,
                                                             requested));
        CHECK_EQ(Must(request.Verify()), 0);

        // The template of the request carries the wish; the issuer fills the rest.
        CertificateTemplate t = request.Template();
        CHECK(t.subject == request.Subject());
        CHECK(t.publicKey == device.PublicKey());
        REQUIRE(t.extensions.size() == 1);
        t.serial = 3;
        t.issuer = ca.interCert.Subject();
        t.notBefore = kFixedNow - 86400;
        t.notAfter = kFixedNow + 90 * 86400;
        t.extensions.push_back(Extension::BasicConstraints(false));
        const auto issued = Must(Certificate::Issue(t, ca.interKey));
        CHECK_EQ(Must(issued.VerifySignature(ca.interKey.PublicKey())), 0);
        CHECK(issued.Matches(device));
        CHECK(issued.Subject() == request.Subject());

        // The certificate chains to the root of the CA.
        const auto chain = Must(CertificateChain::FromCertificates(
            std::vector<Certificate>{issued, ca.interCert, ca.rootCert}));
        CHECK_EQ(chain.Size(), 3);
        CHECK_EQ(Must(chain.VerifySignatures(ca.rootKey.PublicKey())), 0);
        CHECK_EQ(Must(chain.CheckValidity(kFixedNow, 0)), 0);
    }
}
