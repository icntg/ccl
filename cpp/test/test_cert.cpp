// Tests for cpl::cert - Ed25519 certificates and PKCS#8 private keys in DER form.
//
// The fixed vectors come from test/cert_vectors.inc, which test/gen_cert_vectors.go prints:
// every key is derived from the fixed seed SHA-256("cpl-cert-vectors/<label>"), so this
// file rebuilds the private keys with the same derivation and checks byte for byte that
// Certificate::Issue reproduces the certificate of the generator.
//
// Certificates with a chosen defect are assembled here at runtime from their elements,
// because FromDer does not verify the signature.
#include "../vendor/doctest/doctest.hpp"
#include "../base.hpp"
#include "../crypto.hpp"
#include "../naion/naion.hpp"
#include "../naion/der.hpp"
#include "../naion/cert.hpp"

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
#include "cert_vectors.inc"
}

using namespace cpl;
using namespace cpl::cert;

namespace {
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
                          error.Reason << " does not contain " << phrase);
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

    static naion::EPK AsKey(const uint8_t *bytes) {
        naion::EPK key{};
        std::memcpy(key.data(), bytes, key.size());
        return key;
    }

    static naion::EPK RootKey() {
        return AsKey(kRootPublicKey);
    }

    static naion::EPK OtherRootKey() {
        return AsKey(kOtherRootPublicKey);
    }

    // The seed of the generator for one label: SHA-256 of "cpl-cert-vectors/<label>".
    static naion::ESD SeedOfLabel(const std::string &label) {
        const std::string input = "cpl-cert-vectors/" + label;
        naion::ESD seed{};
        size_t seedSize = seed.size();
        const auto hashed = cpl::crypto::impl::sha256(seed.data(), seedSize, input.data(),
                                                      input.size());
        REQUIRE(hashed.has_value());
        return seed;
    }

    // ---- DER building ----------------------------------------------------------------------

    static std::vector<uint8_t> Bytes(const std::initializer_list<int> values) {
        std::vector<uint8_t> out{};
        for (const int value : values) {
            out.push_back(static_cast<uint8_t>(value));
        }
        return out;
    }

    static std::vector<uint8_t> Text(const std::string &text) {
        return std::vector<uint8_t>(text.begin(), text.end());
    }

    static std::vector<uint8_t> ToVector(const uint8_t *data, const size_t size) {
        return std::vector<uint8_t>(data, data + size);
    }

    static std::vector<uint8_t> Cat(const std::initializer_list<std::vector<uint8_t> > parts) {
        std::vector<uint8_t> out{};
        for (const auto &part : parts) {
            out.insert(out.end(), part.begin(), part.end());
        }
        return out;
    }

    static std::vector<uint8_t> Tlv(const uint8_t tag, const std::vector<uint8_t> &content) {
        return der::Tlv(tag, content);
    }

    static std::vector<uint8_t> Seq(const std::initializer_list<std::vector<uint8_t> > parts) {
        return Tlv(0x30, Cat(parts));
    }

    static std::vector<uint8_t> Time(const uint8_t tag, const std::string &text) {
        return Tlv(tag, Text(text));
    }

    static std::vector<uint8_t> UtcTime(const std::string &text) {
        return Time(0x17, text);
    }

    static std::vector<uint8_t> GeneralizedTime(const std::string &text) {
        return Time(0x18, text);
    }

    static std::vector<uint8_t> BitString(const std::vector<uint8_t> &octets) {
        return Tlv(0x03, Cat({Bytes({0x00}), octets}));
    }

    // A Name with one common name: SEQUENCE OF SET OF SEQUENCE { OID 2.5.4.3, PrintableString }.
    static std::vector<uint8_t> Name(const std::string &commonName) {
        const std::vector<uint8_t> attribute = Seq({
            Bytes({0x06, 0x03, 0x55, 0x04, 0x03}),
            Tlv(0x13, Text(commonName)),
        });
        return Seq({Tlv(0x31, attribute)});
    }

    static std::vector<uint8_t> Ed25519Algorithm() {
        return Bytes({0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70});
    }

    static std::vector<uint8_t> Ed25519WithNull() {
        return Bytes({0x30, 0x07, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x05, 0x00});
    }

    static std::vector<uint8_t> EcdsaWithSha256() {
        return Seq({
            Bytes({0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}),
            Bytes({0x05, 0x00}),
        });
    }

    static std::vector<uint8_t> EcP256Algorithm() {
        return Seq({
            Bytes({0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}),
            Bytes({0x05, 0x00}),
        });
    }

    static std::vector<uint8_t> KeyBytes() {
        return ToVector(kValidCertPublicKey, sizeof(kValidCertPublicKey));
    }

    // A certificate assembled from its elements; the defaults have the shape of kValidCert.
    // An empty element is left out, so clearing a field removes it from the certificate.
    struct SyntheticCertificate {
        std::vector<uint8_t> version = Tlv(0xA0, Bytes({0x02, 0x01, 0x02}));
        std::vector<uint8_t> serialNumber = Bytes({0x02, 0x02, 0x01, 0x00});
        std::vector<uint8_t> tbsSignature = Ed25519Algorithm();
        std::vector<uint8_t> issuer = Name("cpl-test-root");
        std::vector<uint8_t> validity = Seq({UtcTime("260601000000Z"), UtcTime("280601000000Z")});
        std::vector<uint8_t> subject = Name("cpl-test-valid-intermediate");
        std::vector<uint8_t> subjectPublicKeyInfo = Seq({Ed25519Algorithm(), BitString(KeyBytes())});
        std::vector<uint8_t> issuerUniqueId;  // [1], absent
        std::vector<uint8_t> subjectUniqueId; // [2], absent
        std::vector<uint8_t> extensions = Tlv(0xA3, Seq({Bytes({0x30, 0x00})}));
        std::vector<uint8_t> signatureAlgorithm = Ed25519Algorithm();
        std::vector<uint8_t> signatureValue = BitString(std::vector<uint8_t>(64, 0x5A));

        std::vector<uint8_t> Fields() const {
            const std::vector<uint8_t> *const fields[] = {
                &this->version,           &this->serialNumber,        &this->tbsSignature,
                &this->issuer,            &this->validity,            &this->subject,
                &this->subjectPublicKeyInfo, &this->issuerUniqueId,   &this->subjectUniqueId,
                &this->extensions,
            };
            std::vector<uint8_t> content{};
            for (const auto *field : fields) {
                if (!field->empty()) {
                    content.insert(content.end(), field->begin(), field->end());
                }
            }
            return content;
        }

        std::vector<uint8_t> Tbs() const {
            return Tlv(0x30, this->Fields());
        }

        std::vector<uint8_t> Build() const {
            return Seq({this->Tbs(), this->signatureAlgorithm, this->signatureValue});
        }
    };

    // The number of identifier and length octets of the element at the start of der.
    static size_t HeaderSize(const uint8_t *der) {
        return (der[1] & 0x80) == 0 ? 2 : 2 + (der[1] & 0x7F);
    }

    // The complete size of the element at the start of der.
    static size_t ElementSize(const uint8_t *der) {
        const size_t header = HeaderSize(der);
        size_t length = der[1] & 0x7F;
        if (header > 2) {
            length = 0;
            for (size_t i = 2; i < header; i++) {
                length = (length << 8) | der[i];
            }
        }
        return header + length;
    }

    static std::vector<uint8_t> WithHeader(const std::vector<uint8_t> &der,
                                           const std::vector<uint8_t> &header) {
        std::vector<uint8_t> out = header;
        out.insert(out.end(), der.begin() + static_cast<std::ptrdiff_t>(HeaderSize(der.data())), der.end());
        return out;
    }

    // The element number index of tbsCertificate of a certificate: 0 version, 1 serial
    // number, 2 signature algorithm, 3 issuer, 4 validity, 5 subject, 6 key info.
    static std::vector<uint8_t> TbsField(const uint8_t *cert, const size_t index) {
        size_t position = HeaderSize(cert) + HeaderSize(cert + HeaderSize(cert));
        for (size_t i = 0; i < index; i++) {
            position += ElementSize(cert + position);
        }
        const size_t size = ElementSize(cert + position);
        return std::vector<uint8_t>(cert + position, cert + position + size);
    }

    // An independent reference for the conversion of a civil date into Unix seconds.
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

    // The key identifier the generator writes: the first 20 bytes of SHA-256 over the
    // subjectPublicKeyInfo of the key.
    static std::vector<uint8_t> KeyIdOf(const naion::EPK &key) {
        const Stream spki = Stream(Seq({Ed25519Algorithm(),
                                        BitString(ToVector(key.data(), key.size()))}));
        uint8_t hash[32];
        size_t hashSize = sizeof(hash);
        const auto hashed = cpl::crypto::impl::sha256(hash, hashSize, spki.data(), spki.size());
        REQUIRE(hashed.has_value());
        return std::vector<uint8_t>(hash, hash + 20);
    }

    // An extension with raw content octets and a raw value.
    static Extension RawExtension(const std::initializer_list<uint8_t> oid,
                                  const std::vector<uint8_t> &value, const bool critical = false) {
        Extension out{};
        out.oid = oid;
        out.critical = critical;
        out.value = value;
        return out;
    }

    // The extensions the generator puts into its intermediate: keyUsage (critical),
    // basicConstraints (critical), subjectKeyIdentifier and authorityKeyIdentifier.
    static std::vector<Extension> GoIntermediateExtensions(const naion::EPK &key,
                                                           const naion::EPK &parentKey) {
        std::vector<Extension> out{};
        Extension keyUsage = Extension::KeyUsage(kKeyCertSign | kDigitalSignature);
        keyUsage.critical = true;
        out.push_back(keyUsage);
        Extension basicConstraints = Extension::BasicConstraints(true, 0);
        basicConstraints.critical = true;
        out.push_back(basicConstraints);
        out.push_back(RawExtension({0x55, 0x1D, 0x0E}, Tlv(0x04, KeyIdOf(key))));
        out.push_back(RawExtension({0x55, 0x1D, 0x23}, Seq({Tlv(0x80, KeyIdOf(parentKey))})));
        return out;
    }

    // Where and how two runs of octets differ, for the byte for byte comparison.
    static std::string DescribeDifference(const std::vector<uint8_t> &mine,
                                          const std::vector<uint8_t> &theirs) {
        std::ostringstream out{};
        out << "mine " << mine.size() << " octets, theirs " << theirs.size() << " octets";
        size_t first = 0;
        while (first < mine.size() && first < theirs.size() && mine[first] == theirs[first]) {
            first++;
        }
        out << ", first difference at " << first;
        const size_t from = first > 8 ? first - 8 : 0;
        out << ", mine:";
        for (size_t i = from; i < mine.size() && i < from + 24; i++) {
            out << " " << std::hex << std::setw(2) << std::setfill('0') << unsigned(mine[i]);
        }
        out << ", theirs:";
        for (size_t i = from; i < theirs.size() && i < from + 24; i++) {
            out << " " << std::hex << std::setw(2) << std::setfill('0') << unsigned(theirs[i]);
        }
        return out.str();
    }

    // A local CA for the tests of Issue and CertificateChain, with fixed seeds.
    struct OwnCa {
        PrivateKey rootKey;
        PrivateKey interKey;
        Certificate rootCert;
        Certificate interCert;

        OwnCa() {
            naion::ESD rootSeed{};
            naion::ESD interSeed{};
            for (size_t i = 0; i < rootSeed.size(); i++) {
                rootSeed[i] = static_cast<uint8_t>(i + 1);
                interSeed[i] = static_cast<uint8_t>(i + 33);
            }
            rootKey = Must(PrivateKey::FromSeed(rootSeed));
            interKey = Must(PrivateKey::FromSeed(interSeed));

            CertificateTemplate root{};
            root.serial = 1;
            root.issuer = Name("cpl-test-own-root");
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
            intermediate.subject = Name("cpl-test-own-intermediate");
            intermediate.notBefore = root.notBefore;
            intermediate.notAfter = root.notAfter;
            intermediate.publicKey = interKey.PublicKey();
            intermediate.extensions = GoIntermediateExtensions(interKey.PublicKey(),
                                                              rootKey.PublicKey());
            interCert = Must(Certificate::Issue(intermediate, rootKey));
        }
    };
}

TEST_SUITE("cpl::cert") {
    TEST_CASE("FromDer returns the key, the validity and the subject of the valid intermediate") {
        const auto cert = Must(Certificate::FromDer(kValidCert, sizeof(kValidCert)));
        CHECK(std::memcmp(cert.PublicKey().data(), kValidCertPublicKey, sizeof(kValidCertPublicKey)) == 0);
        CHECK_EQ(cert.NotBefore(), kValidCertNotBefore);
        CHECK_EQ(cert.NotAfter(), kValidCertNotAfter);

        // The DER is the input, byte for byte: a parsed certificate never shifts an octet.
        CHECK(cert.Der() == ToVector(kValidCert, sizeof(kValidCert)));
        // The subject is the fifth element of tbsCertificate, and the name builder of the
        // library writes the name the same way Go wrote it.
        CHECK(cert.Subject() == TbsField(kValidCert, 5));
        CHECK(cert.Subject() == Name("cpl-test-valid-intermediate"));
        CHECK(NameFromCommonName("cpl-test-valid-intermediate") == Name("cpl-test-valid-intermediate"));
        CHECK(NameFromCommonName("cpl-test-root") == TbsField(kValidCert, 3));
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

        // Go writes GeneralizedTime from 2050 on and UTCTime before, so this certificate has both.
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
        for (const auto &form : forms) {
            SyntheticCertificate certificate{};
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
            SyntheticCertificate certificate{};
            certificate.validity = Seq({UtcTime(text), UtcTime("280601000000Z")});
            ExpectParseError(certificate.Build(), "tbs certificate notBefore");
            certificate.validity = Seq({UtcTime("260601000000Z"), GeneralizedTime(text)});
            ExpectParseError(certificate.Build(), "tbs certificate notAfter");
        }
        // The right length with another identifier octet is not a Time either.
        SyntheticCertificate certificate{};
        certificate.validity = Seq({GeneralizedTime("260601000000Z"), Time(0x0C, "20260601000000Z")});
        ExpectParseError(certificate.Build(), "tbs certificate notBefore");
    }

    TEST_CASE("FromDer accepts the optional elements, also when they are absent") {
        // With every optional element: [1] and [2] hold five octets, [3] a SEQUENCE.
        SyntheticCertificate all{};
        all.issuerUniqueId = Bytes({0x81, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04});
        all.subjectUniqueId = Bytes({0x82, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04});
        const auto withAll = Must(ParseDer(all.Build()));
        CHECK_EQ(withAll.NotBefore(), kValidCertNotBefore);

        // Without the version (a v1 certificate) and without the extensions.
        SyntheticCertificate none{};
        none.version.clear();
        none.extensions.clear();
        const auto bare = Must(ParseDer(none.Build()));
        CHECK(std::memcmp(bare.PublicKey().data(), kValidCertPublicKey, sizeof(kValidCertPublicKey)) == 0);
        CHECK_EQ(bare.NotAfter(), kValidCertNotAfter);
    }

    TEST_CASE("FromDer accepts the long form of the length up to three octets") {
        // An extension of more than 65536 octets: the OCTET STRING, the extensions, the
        // tbsCertificate and the certificate all need three length octets.
        SyntheticCertificate certificate{};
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

        // The identifier and the length octets of the certificate are replaced.
        struct HeaderCase {
            const char *name;
            std::vector<uint8_t> octets;
            const char *phrase;
        };
        const HeaderCase headers[] = {
            {"the indefinite form of the length", Bytes({0x30, 0x80}),
             "length uses the indefinite form"},
            {"the reserved length octet", Bytes({0x30, 0xFF}), "length octet is reserved"},
            {"five length octets", Bytes({0x30, 0x85, 0x00, 0x00, 0x00, 0x01, 0x54}),
             "length is longer than four octets"},
            {"a leading zero in the length", Bytes({0x30, 0x83, 0x00, 0x01, 0x54}),
             "length is over-long"},
            {"four length octets for a short length", Bytes({0x30, 0x84, 0x00, 0x00, 0x01, 0x54}),
             "length is over-long"},
            {"a length beyond the input", Bytes({0x30, 0x82, 0x7F, 0xFF}),
             "element is truncated"},
            {"a length shorter than the input", Bytes({0x30, 0x82, 0x01, 0x53}),
             "trailing garbage after the certificate"},
            {"the high tag number form", Bytes({0x3F, 0x82, 0x01, 0x54}),
             "tag uses the high tag number form"},
            {"a primitive element with a high tag number", Bytes({0x1F, 0x82, 0x01, 0x54}),
             "tag uses the high tag number form"},
            {"a SET instead of a SEQUENCE", Bytes({0x31, 0x82, 0x01, 0x54}),
             "certificate is not a sequence"},
            {"an INTEGER instead of a SEQUENCE", Bytes({0x02, 0x82, 0x01, 0x54}),
             "certificate is not a sequence"},
        };
        for (const auto &header : headers) {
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
        for (const auto &body : bodies) {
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
             [](SyntheticCertificate &c) { c.tbsSignature = Bytes({0x04, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70}); }},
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
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed25519Algorithm()}); }},
            {"subject public key info has three elements",
             [](SyntheticCertificate &c) {
                 c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), BitString(KeyBytes()), Bytes({0x05, 0x00})});
             }},
            {"subject public key algorithm is an OCTET STRING",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Bytes({0x04, 0x00}), BitString(KeyBytes())}); }},
            {"subject public key is an OCTET STRING",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), Tlv(0x04, KeyBytes())}); }},
            {"subject public key is an empty BIT STRING",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), Bytes({0x03, 0x00})}); }},
            {"subject public key BIT STRING has one unused bit",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), Tlv(0x03, Cat({Bytes({0x01}), KeyBytes()}))}); }},
            {"subject public key BIT STRING has seven unused bits",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), Tlv(0x03, Cat({Bytes({0x07}), KeyBytes()}))}); }},
            {"subject public key has no octets",
             [](SyntheticCertificate &c) { c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), Bytes({0x03, 0x01, 0x00})}); }},
            {"subject public key has 31 octets",
             [](SyntheticCertificate &c) {
                 const std::vector<uint8_t> key = KeyBytes();
                 c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), BitString(std::vector<uint8_t>(key.begin(), key.end() - 1))});
             }},
            {"subject public key has 33 octets",
             [](SyntheticCertificate &c) {
                 std::vector<uint8_t> longer = KeyBytes();
                 longer.push_back(0x00);
                 c.subjectPublicKeyInfo = Seq({Ed25519Algorithm(), BitString(longer)});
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
             [](SyntheticCertificate &c) { c.signatureValue = Tlv(0x04, std::vector<uint8_t>(64, 0x5A)); }},
            {"signature value is an empty BIT STRING",
             [](SyntheticCertificate &c) { c.signatureValue = Bytes({0x03, 0x00}); }},
            {"signature value BIT STRING has one unused bit",
             [](SyntheticCertificate &c) { c.signatureValue = Tlv(0x03, Cat({Bytes({0x01}), std::vector<uint8_t>(64, 0x5A)})); }},
            {"signature value BIT STRING has seven unused bits",
             [](SyntheticCertificate &c) { c.signatureValue = Tlv(0x03, Cat({Bytes({0x07}), std::vector<uint8_t>(64, 0x5A)})); }},
        };
        for (const auto &item : cases) {
            INFO(item.name);
            SyntheticCertificate certificate{};
            item.mutate(certificate);
            ExpectParseError(certificate.Build(), "");
        }

        // The shape of the certificate itself.
        SyntheticCertificate certificate{};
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
        const std::vector<uint8_t> extensionElement = SyntheticCertificate().extensions;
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

    TEST_CASE("FromDer rejects every algorithm other than Ed25519 without parameters") {
        struct OtherAlgorithm {
            const char *name;
            std::vector<uint8_t> identifier;
        };
        const OtherAlgorithm others[] = {
            {"ecdsa-with-SHA256", EcdsaWithSha256()},
            {"the algorithm of an EC P-256 key", EcP256Algorithm()},
            {"Ed25519 with a NULL parameter", Ed25519WithNull()},
            {"Ed25519 with an empty SEQUENCE as parameter",
             Seq({Bytes({0x06, 0x03, 0x2B, 0x65, 0x70}), Bytes({0x30, 0x00})})},
            {"Ed448", Seq({Bytes({0x06, 0x03, 0x2B, 0x65, 0x71})})},
        };
        for (const auto &other : others) {
            const std::string caseName = other.name;
            INFO(caseName);
            SyntheticCertificate inside{};
            inside.tbsSignature = other.identifier;
            ExpectAlgoError(inside.Build(), "tbs certificate signature algorithm is not ed25519");
            SyntheticCertificate outside{};
            outside.signatureAlgorithm = other.identifier;
            ExpectAlgoError(outside.Build(), "certificate signature algorithm is not ed25519");
            SyntheticCertificate key{};
            key.subjectPublicKeyInfo = Seq({other.identifier, BitString(KeyBytes())});
            ExpectAlgoError(key.Build(), "subject public key algorithm is not ed25519");
        }

        // A bare OID is not an AlgorithmIdentifier. That is a defect of the structure.
        SyntheticCertificate bareInside{};
        bareInside.tbsSignature = Bytes({0x06, 0x03, 0x2B, 0x65, 0x70});
        ExpectParseError(bareInside.Build(),
                         "tbs certificate signature algorithm is missing or has the wrong tag");
        SyntheticCertificate bareOutside{};
        bareOutside.signatureAlgorithm = Bytes({0x06, 0x03, 0x2B, 0x65, 0x70});
        ExpectParseError(bareOutside.Build(), "signature algorithm is not a well-formed sequence");
        SyntheticCertificate bareKey{};
        bareKey.subjectPublicKeyInfo = Seq({Bytes({0x06, 0x03, 0x2B, 0x65, 0x70}), BitString(KeyBytes())});
        ExpectParseError(bareKey.Build(), "subject public key algorithm is not a well-formed sequence");
    }

    TEST_CASE("FromDer rejects the certificates with a defect that the generator built") {
        ExpectAlgoError(ToVector(kEcdsaCert, sizeof(kEcdsaCert)), "subject public key algorithm");
        ExpectAlgoError(ToVector(kOuterAlgMismatchCert, sizeof(kOuterAlgMismatchCert)),
                        "certificate signature algorithm");
        ExpectAlgoError(ToVector(kTbsAlgMismatchCert, sizeof(kTbsAlgMismatchCert)),
                        "tbs certificate signature algorithm");
        ExpectAlgoError(ToVector(kNullParamsAlgCert, sizeof(kNullParamsAlgCert)),
                        "tbs certificate signature algorithm");
        ExpectParseError(ToVector(kUnusedBitsSigCert, sizeof(kUnusedBitsSigCert)),
                         "signature value bit string");
        ExpectParseError(ToVector(kUnusedBitsKeyCert, sizeof(kUnusedBitsKeyCert)),
                         "subject public key bit string");
        ExpectParseError(ToVector(kLongKeyCert, sizeof(kLongKeyCert)),
                         "subject public key is not 32 bytes");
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
        CHECK(early.Reason.find("[X] cert: ") == 0);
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
        naion::EPK zero{};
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

        // A certificate whose signature is not 64 octets is not the object of an Ed25519
        // signature, and neither is an empty one.
        SyntheticCertificate broken{};
        broken.signatureValue = BitString(std::vector<uint8_t>(63, 0x5A));
        const auto shortSig = Must(ParseDer(broken.Build()));
        ExpectFailure(shortSig.VerifySignature(RootKey()), BadSignature, "not 64 bytes");
        broken.signatureValue = BitString(std::vector<uint8_t>(65, 0x5A));
        const auto longSig = Must(ParseDer(broken.Build()));
        ExpectFailure(longSig.VerifySignature(RootKey()), BadSignature, "not 64 bytes");
        broken.signatureValue = Bytes({0x03, 0x01, 0x00});
        const auto emptySig = Must(ParseDer(broken.Build()));
        ExpectFailure(emptySig.VerifySignature(RootKey()), BadSignature, "not 64 bytes");
    }

    TEST_CASE("the day grace does not overflow at the smallest int64_t") {
        CHECK(cpl::cert::impl::IsAtOrAfter(INT64_MIN, INT64_MIN, 86400));
        CHECK(cpl::cert::impl::IsAtOrAfter(INT64_MIN, INT64_MIN + 86400, 86400));
        CHECK(cpl::cert::impl::IsAtOrAfter(INT64_MIN + 1, INT64_MIN + 86401, 86400));
        CHECK_FALSE(cpl::cert::impl::IsAtOrAfter(INT64_MIN, INT64_MIN + 86401, 86400));
        CHECK(cpl::cert::impl::IsAtOrAfter(kFixedNow, kFixedNow + 86400, 86400));
        CHECK_FALSE(cpl::cert::impl::IsAtOrAfter(kFixedNow, kFixedNow + 86401, 86400));
        CHECK(cpl::cert::impl::IsAtOrAfter(INT64_MAX, INT64_MAX, 86400));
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
        CHECK(std::memcmp(rootKey.PublicKey().data(), kRootPublicKey, 32) == 0);
        const auto interKey = Must(PrivateKey::FromSeed(SeedOfLabel("intermediate")));
        CHECK(std::memcmp(interKey.PublicKey().data(), kValidCertPublicKey, 32) == 0);

        // The certificate names the key that its holder owns.
        const auto cert = Must(Certificate::FromDer(kValidCert, sizeof(kValidCert)));
        CHECK(cert.Matches(interKey));
        CHECK_FALSE(cert.Matches(rootKey));
    }

    TEST_CASE("the DER of a private key is the PKCS#8 form of 48 octets") {
        const auto key = Must(PrivateKey::FromSeed(SeedOfLabel("intermediate")));
        const Stream der = key.Der();
        REQUIRE(der.size() == 48);
        const uint8_t prefix[] = {0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03,
                                  0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
        CHECK(std::memcmp(der.data(), prefix, sizeof(prefix)) == 0);
        CHECK(std::memcmp(der.data() + 16, key.Seed().data(), 32) == 0);

        // The way back, from DER and from PEM.
        const auto fromDer = Must(PrivateKey::FromDer(der.data(), der.size()));
        CHECK(std::memcmp(fromDer.PublicKey().data(), key.PublicKey().data(), 32) == 0);
        CHECK(fromDer.Seed() == key.Seed());
        const auto fromPem = Must(PrivateKey::FromPem(key.ToPem()));
        CHECK(std::memcmp(fromPem.PublicKey().data(), key.PublicKey().data(), 32) == 0);
        CHECK(fromPem.ToPem() == key.ToPem());
    }

    TEST_CASE("FromDer rejects the private keys that are not PKCS#8 Ed25519") {
        // A builder of the PKCS#8 structure with chosen defects.
        const auto pkcs8 = [](const std::vector<uint8_t> &version,
                              const std::vector<uint8_t> &algorithm,
                              const std::vector<uint8_t> &seed) -> std::vector<uint8_t> {
            return Seq({version, algorithm, Tlv(0x04, Tlv(0x04, seed))});
        };
        const naion::ESD seed = SeedOfLabel("intermediate");
        const std::vector<uint8_t> seedBytes(seed.begin(), seed.end());
        const std::vector<uint8_t> valid = pkcs8(Bytes({0x02, 0x01, 0x00}), Ed25519Algorithm(), seedBytes);
        CHECK(Must(PrivateKey::FromDer(valid.data(), valid.size())).Seed() == seed);

        ExpectFailure(PrivateKey::FromDer(nullptr, 0), der::DerError, "is empty");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x02, 0x00, 0x00}), Ed25519Algorithm(), seedBytes),
                            "version is not zero");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x01, 0x01}), Ed25519Algorithm(), seedBytes),
                            "version is not zero");
        ExpectAlgoKeyError(pkcs8(Bytes({0x02, 0x01, 0x00}), Ed25519WithNull(), seedBytes),
                           "algorithm is not ed25519");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x01, 0x00}), Ed25519Algorithm(),
                                  std::vector<uint8_t>(seedBytes.begin(), seedBytes.begin() + 31)),
                            "32 byte seed");
        ExpectParseKeyError(pkcs8(Bytes({0x02, 0x01, 0x00}), Ed25519Algorithm(),
                                  std::vector<uint8_t>(seedBytes.begin(), seedBytes.end() - 1)),
                            "32 byte seed");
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
        REQUIRE(signature.size() == 64);
        CHECK_EQ(naion_sign_ed25519_verify_detached(signature.data(), message.data(),
                                                    static_cast<unsigned long long>(message.size()),
                                                    kValidCertPublicKey), 0);
        // A changed message does not verify.
        Stream changed = message;
        changed[0] ^= 0x01;
        CHECK_NE(naion_sign_ed25519_verify_detached(signature.data(), changed.data(),
                                                    static_cast<unsigned long long>(changed.size()),
                                                    kValidCertPublicKey), 0);
        // Signing is deterministic: the same key and message, the same signature.
        CHECK(Must(key.Sign(message)) == signature);
    }

    TEST_CASE("Generate derives a key from system randomness") {
        const auto first = Must(PrivateKey::Generate());
        const auto second = Must(PrivateKey::Generate());
        CHECK(std::memcmp(first.PublicKey().data(), second.PublicKey().data(), 32) != 0);
        // The generated key is a working key.
        const Stream message = Text("ping");
        const auto signature = Must(first.Sign(message));
        CHECK_EQ(naion_sign_ed25519_verify_detached(signature.data(), message.data(),
                                                    static_cast<unsigned long long>(message.size()),
                                                    first.PublicKey().data()), 0);
        const auto back = Must(PrivateKey::FromDer(first.Der().data(), first.Der().size()));
        CHECK(back.Seed() == first.Seed());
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
        t.subject = Name("cpl-test-valid-intermediate");
        t.notBefore = kValidCertNotBefore;
        t.notAfter = kValidCertNotAfter;
        t.publicKey = interKey.PublicKey();
        t.extensions = GoIntermediateExtensions(interKey.PublicKey(), rootKey.PublicKey());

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
        t.subject = Name("cpl-test-broken");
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
        t.subject = Name("cpl-test-broken");
        naion::EPK zero{};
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
        const auto device = Must(PrivateKey::FromSeed(SeedOfLabel("device")));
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
        const std::vector<uint8_t> spki = Seq({Ed25519Algorithm(),
                                               BitString(ToVector(device.PublicKey().data(), 32))});
        const std::vector<uint8_t> version = Bytes({0x02, 0x01, 0x00});
        const std::vector<uint8_t> noAttributes = Tlv(0xA0, Bytes({}));
        // Signs the info and wraps it into a request.
        const auto wrap = [&](const std::vector<uint8_t> &info) {
            const Stream infoStream(info.begin(), info.end());
            const auto signature = Must(device.Sign(infoStream));
            return Seq({info, Ed25519Algorithm(), BitString(signature)});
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
        // Another key algorithm and another signature algorithm.
        ExpectCsrAlgoError(wrap(Seq({version, subject,
                                     Seq({EcdsaWithSha256(), BitString(KeyBytes())}),
                                     noAttributes})),
                           "subject public key algorithm");
        ExpectCsrAlgoError(Seq({Seq({version, subject, spki, noAttributes}), EcdsaWithSha256(),
                                BitString(std::vector<uint8_t>(64, 0x5A))}),
                           "signature algorithm");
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

    TEST_CASE("a certificate request with an 8-order public key does not verify") {
        // plan06 appendix C, problem 1: for a public key A of order 8 the choice
        // R = [S]B + [t]A with t = x mod 8 satisfies the verification equation
        // without any private key.  The self-signature below is such a forgery
        // over exactly this request's certificationRequestInfo (R is the base
        // point, S is 1), so the proof of possession has to reject the key
        // itself, not only the equation.
        const std::vector<uint8_t> eightOrderKey = Bytes({
            0x26, 0xE8, 0x95, 0x8F, 0xC2, 0xB2, 0x27, 0xB0, 0x45, 0xC3, 0xF4,
            0x89, 0xF2, 0xEF, 0x98, 0xF0, 0xD5, 0xDF, 0xAC, 0x05, 0xD3, 0xC6,
            0x33, 0x39, 0xB1, 0x38, 0x02, 0x88, 0x6D, 0x53, 0xFC, 0x05,
        });
        // R = [1]B + [3]A, S = 1: the challenge of exactly this message makes
        // x a multiple of 8 plus 3, so the equation holds without the key.
        const std::vector<uint8_t> forged = Cat({
            Bytes({0x98, 0x51, 0x9E, 0xAD, 0xF3, 0x5B, 0x99, 0x52, 0x33, 0xB5, 0x1B, 0x5C,
                   0xD2, 0x3E, 0x9C, 0xC5, 0xA2, 0x8B, 0x63, 0x9B, 0x5A, 0x4A, 0xF0, 0xEC,
                   0x90, 0x3C, 0xB9, 0x60, 0xD8, 0x1B, 0x78, 0x19}),
            Bytes({0x01}), std::vector<uint8_t>(31, 0x00),          // S = 1
        });
        const std::vector<uint8_t> spki = Seq({Ed25519Algorithm(), BitString(eightOrderKey)});
        const std::vector<uint8_t> info = Seq({Bytes({0x02, 0x01, 0x00}),
                                               Name("cpl-test-device"), spki,
                                               Tlv(0xA0, Bytes({}))});
        const std::vector<uint8_t> request = Seq({info, Ed25519Algorithm(), BitString(forged)});

        // The structure is complete and the sizes are right, so the request parses.
        const auto parsed = Must(CertificateRequest::FromDer(request.data(), request.size()));
        CHECK(parsed.Subject() == Name("cpl-test-device"));
        // But the forged proof of possession does not verify.
        ExpectFailure(parsed.Verify(), BadSignature, "verify failed");
    }

    TEST_CASE("the CA issues a certificate from a request") {
        const OwnCa ca;
        const auto device = Must(PrivateKey::FromSeed(SeedOfLabel("device")));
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
