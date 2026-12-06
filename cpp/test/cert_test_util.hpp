/*
 * cert_test_util.hpp
 * DER assembly for the certificate tests of plan07. The helpers build
 * certificates, extension lists and certificate requests out of their DER
 * elements at run time, with the algorithm identifier, the key octets and
 * the signature length as parameters, so the same code serves both key
 * sizes. Nothing here asserts: the callers check what they get.
 *
 * The generators could not produce every counter-example: a chosen defect
 * that OpenSSL refuses to write (a small-order public key, an algorithm
 * identifier that disagrees with the rest of the certificate) is spliced
 * into a real certificate here, where the splicing is plain C++.
 */

#ifndef CPL_CERT_TEST_UTIL_HPP_GENTLE_MEADOW_PATIENCE_WILLOW_HORIZON_LANTERN
#define CPL_CERT_TEST_UTIL_HPP_GENTLE_MEADOW_PATIENCE_WILLOW_HORIZON_LANTERN

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <initializer_list>
#include <sstream>
#include <string>
#include <vector>

#include "../base.hpp"
#include "../naion/der.hpp"
#include "../naion/cert_core.hpp"

namespace certtest {
    using cpl::Stream;

    // ---- octets ---------------------------------------------------------------------------

    inline std::vector<uint8_t> Bytes(const std::initializer_list<int> values) {
        std::vector<uint8_t> out{};
        for (const int value : values) {
            out.push_back(static_cast<uint8_t>(value));
        }
        return out;
    }

    inline std::vector<uint8_t> Text(const std::string &text) {
        return std::vector<uint8_t>(text.begin(), text.end());
    }

    inline std::vector<uint8_t> ToVector(const uint8_t *data, const size_t size) {
        return std::vector<uint8_t>(data, data + size);
    }

    inline std::vector<uint8_t> Cat(const std::initializer_list<std::vector<uint8_t> > parts) {
        std::vector<uint8_t> out{};
        for (const std::vector<uint8_t> &part : parts) {
            out.insert(out.end(), part.begin(), part.end());
        }
        return out;
    }

    inline std::vector<uint8_t> Tlv(const uint8_t tag, const std::vector<uint8_t> &content) {
        return cpl::der::Tlv(tag, content);
    }

    inline std::vector<uint8_t> Seq(const std::initializer_list<std::vector<uint8_t> > parts) {
        return Tlv(0x30, Cat(parts));
    }

    inline std::vector<uint8_t> Time(const uint8_t tag, const std::string &text) {
        return Tlv(tag, Text(text));
    }

    inline std::vector<uint8_t> UtcTime(const std::string &text) {
        return Time(0x17, text);
    }

    inline std::vector<uint8_t> GeneralizedTime(const std::string &text) {
        return Time(0x18, text);
    }

    inline std::vector<uint8_t> BitString(const std::vector<uint8_t> &octets) {
        return Tlv(0x03, Cat({Bytes({0x00}), octets}));
    }

    // A BIT STRING whose octets are whole but whose first content octet claims
    // unused bits - the defect of one of the counter-examples.
    inline std::vector<uint8_t> BitStringWithUnusedBits(const uint8_t unusedBits,
                                                        const std::vector<uint8_t> &octets) {
        return Tlv(0x03, Cat({Bytes({unusedBits}), octets}));
    }

    // A Name with one common name: SEQUENCE OF SET OF SEQUENCE { OID 2.5.4.3, PrintableString }.
    inline std::vector<uint8_t> Name(const std::string &commonName) {
        const std::vector<uint8_t> attribute = Seq({
            Bytes({0x06, 0x03, 0x55, 0x04, 0x03}),
            Tlv(0x13, Text(commonName)),
        });
        return Seq({Tlv(0x31, attribute)});
    }

    // The same Name with the value in UTF8String, the form OpenSSL writes.
    inline std::vector<uint8_t> Utf8Name(const std::string &commonName) {
        const std::vector<uint8_t> attribute = Seq({
            Bytes({0x06, 0x03, 0x55, 0x04, 0x03}),
            Tlv(0x0C, Text(commonName)),
        });
        return Seq({Tlv(0x31, attribute)});
    }

    // ---- algorithm identifiers ------------------------------------------------------------

    // "SEQUENCE { OID 1.3.101.112 }" (Ed25519) and "SEQUENCE { OID 1.3.101.113 }" (Ed448),
    // with absent parameters, and the same two with an unwanted NULL parameter.
    inline std::vector<uint8_t> Ed25519Algorithm() {
        return Bytes({0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70});
    }

    inline std::vector<uint8_t> Ed25519WithNull() {
        return Bytes({0x30, 0x07, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x05, 0x00});
    }

    inline std::vector<uint8_t> Ed448Algorithm() {
        return Bytes({0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71});
    }

    inline std::vector<uint8_t> Ed448WithNull() {
        return Bytes({0x30, 0x07, 0x06, 0x03, 0x2B, 0x65, 0x71, 0x05, 0x00});
    }

    inline std::vector<uint8_t> EcdsaWithSha256() {
        return Seq({
            Bytes({0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}),
            Bytes({0x05, 0x00}),
        });
    }

    inline std::vector<uint8_t> EcP256Algorithm() {
        return Seq({
            Bytes({0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}),
            Bytes({0x05, 0x00}),
        });
    }

    // ---- a certificate from its elements ---------------------------------------------------

    // A certificate assembled from its elements. The algorithm identifier, the
    // subject public key octets and the signature length are parameters; every
    // other default has the shape of the valid intermediate of the vectors. An
    // empty element is left out, so clearing a field removes it from the
    // certificate.
    struct SyntheticCertificate {
        std::vector<uint8_t> version = Tlv(0xA0, Bytes({0x02, 0x01, 0x02}));
        std::vector<uint8_t> serialNumber = Bytes({0x02, 0x02, 0x01, 0x00});
        std::vector<uint8_t> tbsSignature;
        std::vector<uint8_t> issuer = Name("cpl-test-root");
        std::vector<uint8_t> validity = Seq({UtcTime("260601000000Z"), UtcTime("280601000000Z")});
        std::vector<uint8_t> subject = Name("cpl-test-valid-intermediate");
        std::vector<uint8_t> subjectPublicKeyInfo;
        std::vector<uint8_t> issuerUniqueId;  // [1], absent
        std::vector<uint8_t> subjectUniqueId; // [2], absent
        std::vector<uint8_t> extensions = Tlv(0xA3, Seq({Bytes({0x30, 0x00})}));
        std::vector<uint8_t> signatureAlgorithm;
        std::vector<uint8_t> signatureValue;  // BIT STRING of 0x5A octets

        SyntheticCertificate(const std::vector<uint8_t> &algorithm,
                             const std::vector<uint8_t> &keyOctets, const size_t signatureOctets)
            : tbsSignature(algorithm),
              subjectPublicKeyInfo(Seq({algorithm, BitString(keyOctets)})),
              signatureAlgorithm(algorithm),
              signatureValue(BitString(std::vector<uint8_t>(signatureOctets, 0x5A))) {}

        std::vector<uint8_t> Fields() const {
            const std::vector<uint8_t> *const fields[] = {
                &this->version,           &this->serialNumber,        &this->tbsSignature,
                &this->issuer,            &this->validity,            &this->subject,
                &this->subjectPublicKeyInfo, &this->issuerUniqueId,   &this->subjectUniqueId,
                &this->extensions,
            };
            std::vector<uint8_t> content{};
            for (const std::vector<uint8_t> *field : fields) {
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

    // ---- element walking --------------------------------------------------------------------

    // The number of identifier and length octets of the element at the start of der.
    inline size_t HeaderSize(const uint8_t *der) {
        return (der[1] & 0x80) == 0 ? 2 : 2 + (der[1] & 0x7F);
    }

    // The complete size of the element at the start of der.
    inline size_t ElementSize(const uint8_t *der) {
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

    // The content octets of a complete element.
    inline std::vector<uint8_t> ElementContentOf(const std::vector<uint8_t> &element) {
        const size_t header = HeaderSize(element.data());
        return std::vector<uint8_t>(element.begin() + static_cast<std::ptrdiff_t>(header),
                                    element.end());
    }

    inline std::vector<uint8_t> WithHeader(const std::vector<uint8_t> &der,
                                           const std::vector<uint8_t> &header) {
        std::vector<uint8_t> out = header;
        out.insert(out.end(),
                   der.begin() + static_cast<std::ptrdiff_t>(HeaderSize(der.data())), der.end());
        return out;
    }

    // Element number index of the certificate: 0 tbsCertificate, 1 signature
    // algorithm, 2 signature value.
    inline std::vector<uint8_t> OuterField(const uint8_t *cert, const size_t index) {
        size_t position = HeaderSize(cert);
        for (size_t i = 0; i < index; i++) {
            position += ElementSize(cert + position);
        }
        const size_t size = ElementSize(cert + position);
        return std::vector<uint8_t>(cert + position, cert + position + size);
    }

    // The element number index of tbsCertificate of a certificate: 0 version,
    // 1 serial number, 2 signature algorithm, 3 issuer, 4 validity, 5 subject,
    // 6 key info, then the optional elements.
    inline std::vector<uint8_t> TbsField(const uint8_t *cert, const size_t index) {
        size_t position = HeaderSize(cert) + HeaderSize(cert + HeaderSize(cert));
        for (size_t i = 0; i < index; i++) {
            position += ElementSize(cert + position);
        }
        const size_t size = ElementSize(cert + position);
        return std::vector<uint8_t>(cert + position, cert + position + size);
    }

    // A certificate with one element of tbsCertificate replaced. An index
    // beyond the elements of tbsCertificate is out of the certificate and the
    // input is returned unchanged.
    inline std::vector<uint8_t> WithTbsField(const uint8_t *cert, const size_t index,
                                             const std::vector<uint8_t> &replacement) {
        const size_t tbsOffset = HeaderSize(cert);
        const size_t tbsEnd = tbsOffset + ElementSize(cert + tbsOffset);
        std::vector<uint8_t> out{};
        size_t position = tbsOffset + HeaderSize(cert + tbsOffset);
        for (size_t i = 0; i < index; i++) {
            if (position >= tbsEnd) {
                return std::vector<uint8_t>(cert, cert + ElementSize(cert));
            }
            const size_t size = ElementSize(cert + position);
            out.insert(out.end(), cert + position, cert + position + size);
            position += size;
        }
        if (position >= tbsEnd) {
            return std::vector<uint8_t>(cert, cert + ElementSize(cert));
        }
        const size_t replaced = ElementSize(cert + position);
        out.insert(out.end(), replacement.begin(), replacement.end());
        // The rest of tbsCertificate only: the elements after it belong to the
        // certificate, not to the tbs part.
        out.insert(out.end(), cert + position + replaced, cert + tbsEnd);
        return Seq({Tlv(0x30, out), OuterField(cert, 1), OuterField(cert, 2)});
    }

    // A certificate with one element after tbsCertificate replaced: 0 is
    // tbsCertificate itself, 1 the signature algorithm, 2 the signature value.
    inline std::vector<uint8_t> WithOuterField(const uint8_t *cert, const size_t index,
                                               const std::vector<uint8_t> &replacement) {
        std::vector<uint8_t> out = OuterField(cert, 0);
        if (index != 1) {
            const std::vector<uint8_t> algorithm = OuterField(cert, 1);
            out.insert(out.end(), algorithm.begin(), algorithm.end());
        }
        out.insert(out.end(), replacement.begin(), replacement.end());
        if (index != 2) {
            const std::vector<uint8_t> signature = OuterField(cert, 2);
            out.insert(out.end(), signature.begin(), signature.end());
        }
        return Seq({out});
    }

    // ---- an independent calendar -------------------------------------------------------------

    // An independent reference for the conversion of a civil date into Unix seconds.
    inline int64_t ReferenceUnix(const int year, const int month, const int day,
                                 const int hour, const int minute, const int second) {
        static const int monthLengths[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        const auto leap = [](const int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; };
        int64_t days = day - 1;
        for (int m = 0; m < month - 1; m++) {
            days += monthLengths[m] + (m == 1 && leap(year) ? 1 : 0);
        }
        if (year >= 1970) {
            for (int y = 1970; y < year; y++) {
                days += leap(y) ? 366 : 365;
            }
        } else {
            for (int y = year; y < 1970; y++) {
                days -= leap(y) ? 366 : 365;
            }
        }
        return days * 86400 + hour * 3600 + minute * 60 + second;
    }

    // ---- SHA-1, only for the key identifiers -------------------------------------------------

    // SHA-1 (FIPS 180-1). Nothing of the library uses it; OpenSSL computes the
    // subjectKeyIdentifier of an Ed448 certificate as the SHA-1 of the raw
    // public key octets, and the tests that reproduce such a certificate have
    // to do the same.
    inline std::vector<uint8_t> Sha1(const std::vector<uint8_t> &data) {
        uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
        std::vector<uint8_t> padded = data;
        const uint64_t bitLength = static_cast<uint64_t>(data.size()) * 8;
        padded.push_back(0x80);
        while (padded.size() % 64 != 56) {
            padded.push_back(0x00);
        }
        for (int i = 7; i >= 0; i--) {
            padded.push_back(static_cast<uint8_t>((bitLength >> (8 * i)) & 0xFF));
        }
        for (size_t block = 0; block < padded.size(); block += 64) {
            uint32_t w[80];
            for (size_t i = 0; i < 16; i++) {
                w[i] = (static_cast<uint32_t>(padded[block + 4 * i]) << 24)
                       | (static_cast<uint32_t>(padded[block + 4 * i + 1]) << 16)
                       | (static_cast<uint32_t>(padded[block + 4 * i + 2]) << 8)
                       | static_cast<uint32_t>(padded[block + 4 * i + 3]);
            }
            for (size_t i = 16; i < 80; i++) {
                const uint32_t x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
                w[i] = (x << 1) | (x >> 31);
            }
            uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
            for (size_t i = 0; i < 80; i++) {
                uint32_t f, k;
                if (i < 20) {
                    f = (b & c) | ((~b) & d);
                    k = 0x5A827999u;
                } else if (i < 40) {
                    f = b ^ c ^ d;
                    k = 0x6ED9EBA1u;
                } else if (i < 60) {
                    f = (b & c) | (b & d) | (c & d);
                    k = 0x8F1BBCDCu;
                } else {
                    f = b ^ c ^ d;
                    k = 0xCA62C1D6u;
                }
                const uint32_t temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
                e = d;
                d = c;
                c = (b << 30) | (b >> 2);
                b = a;
                a = temp;
            }
            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
        }
        std::vector<uint8_t> out(20);
        for (size_t i = 0; i < 5; i++) {
            for (size_t byte = 0; byte < 4; byte++) {
                out[4 * i + byte] = static_cast<uint8_t>((h[i] >> (8 * (3 - byte))) & 0xFF);
            }
        }
        return out;
    }

    // The key identifier OpenSSL writes: SHA-1 of the raw public key octets.
    inline std::vector<uint8_t> OpenSSLKeyId(const std::vector<uint8_t> &keyOctets) {
        return Sha1(keyOctets);
    }

    // An extension with raw content octets and a raw value.
    inline cpl::certcore::Extension RawExtension(const std::initializer_list<uint8_t> oid,
                                                 const std::vector<uint8_t> &value,
                                                 const bool critical = false) {
        cpl::certcore::Extension out{};
        out.oid = oid;
        out.critical = critical;
        out.value = Stream(value.begin(), value.end());
        return out;
    }

    // The extensions of the intermediate of the vectors, in the order OpenSSL
    // wrote them: basicConstraints (critical), subjectKeyIdentifier,
    // authorityKeyIdentifier.
    inline std::vector<cpl::certcore::Extension> OpenSSLIntermediateExtensions(
        const std::vector<uint8_t> &keyOctets, const std::vector<uint8_t> &parentKeyOctets) {
        std::vector<cpl::certcore::Extension> out{};
        cpl::certcore::Extension basicConstraints = cpl::certcore::Extension::BasicConstraints(true);
        basicConstraints.critical = true;
        out.push_back(basicConstraints);
        out.push_back(RawExtension({0x55, 0x1D, 0x0E}, Tlv(0x04, OpenSSLKeyId(keyOctets))));
        out.push_back(RawExtension({0x55, 0x1D, 0x23},
                                   Seq({Tlv(0x80, OpenSSLKeyId(parentKeyOctets))})));
        return out;
    }

    // ---- where two octet strings differ -------------------------------------------------------

    // Where and how two runs of octets differ, for the byte for byte comparison.
    inline std::string DescribeDifference(const std::vector<uint8_t> &mine,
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
}

#endif // CPL_CERT_TEST_UTIL_HPP_GENTLE_MEADOW_PATIENCE_WILLOW_HORIZON_LANTERN
