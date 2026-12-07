/*
 * cert_core.hpp
 * The algorithm-independent core of the certificate module (plan07): X.509
 * certificates, PKCS#8 private keys, certificate chains and PKCS#10 requests
 * in DER form in memory and PEM form at the edges, written as class templates
 * over a Variant table. Header-only, platform independent, C++11.
 *
 * A Variant table (see cert.hpp for Ed25519 and cert448.hpp for Ed448)
 * supplies everything algorithm-specific: the key types, the octet sizes,
 * the algorithm identifier, the key derivation and sign/verify calls, and
 * the name that the reason strings carry. Everything else - the DER reader,
 * the Name and time rules, the issuing encoder and the chain checks - lives
 * here exactly once.
 *
 * The DER octets are the single source of truth: every field of a parsed
 * object is a view that loading cut out of the octets, Der() returns the
 * octets as they were read (never a re-serialization), and the reader
 * rejects over-long forms and trailing octets, so parsing never shifts a
 * byte.
 *
 * What is checked:
 *   - Certificate::FromDer: well-formed DER that matches the certificate
 *     template of RFC 5280, and all three algorithm identifiers are the
 *     variant's algorithm without parameters. The signature itself is not
 *     verified here: use VerifySignature.
 *   - Certificate::VerifySignature: the certificate was signed by the owner
 *     of the key.
 *   - Certificate::CheckValidity: notBefore - grace <= now <= notAfter.
 *   - PrivateKey::FromDer: exactly the octets of DER that PKCS#8 writes for
 *     the variant's key: version 0, the variant's algorithm and the secret
 *     octets (a seed for Ed25519, the 57 byte secret key for Ed448).
 *     Nothing is guessed: a key in another format is an error.
 *   - CertificateChain: 1 to 16 certificates, leaf first, each one signed
 *     by its successor and the last one by the root that the caller names.
 *   - CertificateRequest::FromDer: a PKCS#10 request (RFC 2986) of the
 *     variant's key; Verify() checks the self-signature, which is the proof
 *     that the writer holds the private key.
 *
 * Certificate::Issue builds a certificate from a template and returns it
 * only when the result passes FromDer and VerifySignature again.
 * PrivateKey::Generate derives a key from system randomness.
 *
 * The module never opens a file, never reads the clock and calls no platform
 * API beside the crypto of the variant. The caller provides the time. All
 * functions are pure and may run on several threads. A private key wipes its
 * own copy of the secret when it dies; Seed()/SecretKey() and Der() hand out
 * copies and are the caller's responsibility.
 */

#ifndef CPL_CERT_CORE_HPP_BRIGHT_ANCHOR_MELODY_PEBBLE_THUNDER_VELVET_ORBIT
#define CPL_CERT_CORE_HPP_BRIGHT_ANCHOR_MELODY_PEBBLE_THUNDER_VELVET_ORBIT

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../base.hpp"
#include "der.hpp"
#include "pem.hpp"
/* RandomBytesBuf of Generate() is algorithm-independent. */
#include "naion.hpp"

namespace cpl {
    namespace certcore {
        // Errors. A parse failure is DerError (or UnsupportedAlgorithm when the input is
        // well-formed DER of another algorithm); the failures of the checks carry their
        // own codes. Parameter errors use the codes of cpl::Error.
        enum : int64_t {
            UnsupportedAlgorithm = 0x40000003,
            BadSignature         = 0x40000004,
            NotYetValid          = 0x40000005,
            Expired              = 0x40000006,
            KeyMismatch          = 0x40000007,
        };

        enum : size_t {
            MaxChainCertificates = 16,
            MaxExtensions        = 16,
        };

        // Bits of the keyUsage extension, bit 0 first.
        enum : uint32_t {
            kDigitalSignature = 1u << 0,
            kNonRepudiation   = 1u << 1,
            kKeyEncipherment  = 1u << 2,
            kDataEncipherment = 1u << 3,
            kKeyAgreement     = 1u << 4,
            kKeyCertSign      = 1u << 5,
            kCrlSign          = 1u << 6,
            kEncipherOnly     = 1u << 7,
            kDecipherOnly     = 1u << 8,
        };

        template <class Variant> class Certificate;
        template <class Variant> class CertificateRequest;

        namespace impl {
            // The reason strings carry the variant name: std::string("[X] ") + Variant::Name() + ": ..." for
            // Ed25519, "[X] cert448: ..." for Ed448.
            template <class Variant>
            inline cpl::Err CertError(const std::string &what) {
                return MakeErr(der::DerError,
                               std::string("[X] ") + Variant::Name() + ": " + what + " "
                                   CPL_FILE_AND_LINE);
            }

            template <class Variant>
            inline cpl::Err AlgoError(const std::string &what) {
                return MakeErr(UnsupportedAlgorithm,
                               std::string("[X] ") + Variant::Name() + ": " + what + " "
                                   CPL_FILE_AND_LINE);
            }

            inline bool IsAllZero(const uint8_t *data, const size_t size) {
                for (size_t i = 0; i < size; i++) {
                    if (data[i] != 0) {
                        return false;
                    }
                }
                return true;
            }

            // A Name of X.509: a SEQUENCE that covers the whole input and holds well-formed
            // elements.
            inline bool IsNameDer(const Stream &name) {
                const auto header = der::ReadHeader(name.data(), name.size());
                if (!header) {
                    return false;
                }
                if (header->tag != der::TagSequence || header->totalSize != name.size()) {
                    return false;
                }
                return der::IsWellFormed(header->content, header->contentSize, der::DerMaxDepth);
            }

            // Content octets of an OID: one to 32 octets, and no arc continues past the end.
            inline bool IsValidOidOctets(const std::vector<uint8_t> &oid) {
                if (oid.empty() || oid.size() > 32) {
                    return false;
                }
                return (oid[oid.size() - 1] & 0x80) == 0;
            }

            // now >= moment - grace, without an overflow when moment is close to INT64_MIN.
            inline bool IsAtOrAfter(const int64_t now, const int64_t moment, const int64_t grace) {
                if (moment < INT64_MIN + grace) {
                    return true;
                }
                return now >= moment - grace;
            }

            // The element must be the X.509 Time of the moment: reading it back returns the
            // moment. This is how Issue rejects a time that no encoding can express.
            inline bool TimeRoundTrips(const Stream &element, const int64_t moment) {
                const auto header = der::ReadHeader(element.data(), element.size());
                if (!header || header->totalSize != element.size()) {
                    return false;
                }
                int64_t seconds = 0;
                return der::ReadX509Time(*header, &seconds) && seconds == moment;
            }

            // Defined after the classes, which they fill and read.
            template <class Variant>
            Result<Certificate<Variant> > ParseCertificateDer(const uint8_t *der, const size_t size);
            template <class Variant>
            Int32Result VerifySignatureOf(const Certificate<Variant> &cert,
                                          const typename Variant::PublicKey &issuerPublicKey);
            template <class Variant>
            Result<CertificateRequest<Variant> > ParseCertificateRequestDer(const uint8_t *der,
                                                                            const size_t size);
        }

        // One entry of the extensions of a certificate. The value is the DER of extnValue
        // (the inner encoding), not the whole Extension sequence.
        struct Extension {
            std::vector<uint8_t> oid;  // content octets, e.g. {0x55, 0x1D, 0x13}
            bool critical;
            Stream value;              // DER of the extension value

            Extension() : critical(false) {}

            // basicConstraints, 2.5.29.19. A path length belongs to a CA only: a non-negative
            // pathLen turns the CA flag on.
            static Extension BasicConstraints(const bool ca, const int32_t pathLen = -1) {
                Extension out{};
                out.oid.push_back(0x55);
                out.oid.push_back(0x1D);
                out.oid.push_back(0x13);
                Stream content{};
                if (ca || pathLen >= 0) {
                    const Stream isCa = der::Boolean(true);
                    content.insert(content.end(), isCa.begin(), isCa.end());
                }
                if (pathLen >= 0) {
                    const Stream length = der::Integer(pathLen);
                    content.insert(content.end(), length.begin(), length.end());
                }
                out.value = der::Tlv(der::TagSequence, content);
                return out;
            }

            // keyUsage, 2.5.29.15: the named bits of the key usage, kDigitalSignature & co.
            // The trailing zero bits that DER forbids are removed.
            static Extension KeyUsage(const uint32_t bits) {
                Extension out{};
                out.oid.push_back(0x55);
                out.oid.push_back(0x1D);
                out.oid.push_back(0x0F);
                Stream content{};
                content.push_back(0x00);  // the count of unused bits, filled in below
                int highest = -1;
                for (int bit = 0; bit < 32; bit++) {
                    if ((bits & (1u << bit)) != 0) {
                        highest = bit;
                    }
                }
                if (highest < 0) {
                    out.value = der::Tlv(der::TagBitString, content);
                    return out;
                }
                const int octetCount = highest / 8 + 1;
                const int unusedBits = octetCount * 8 - (highest + 1);
                content[0] = static_cast<uint8_t>(unusedBits);
                for (int octet = 0; octet < octetCount; octet++) {
                    content.push_back(0x00);
                }
                for (int bit = 0; bit <= highest; bit++) {
                    if ((bits & (1u << bit)) != 0) {
                        content[1 + bit / 8] = static_cast<uint8_t>(
                            content[1 + bit / 8] | (0x80u >> (bit % 8)));
                    }
                }
                out.value = der::Tlv(der::TagBitString, content);
                return out;
            }
        };

        namespace impl {
            // The defect of a list of extensions, or nullptr when every entry is fine. The
            // callers embed the phrase in the message of their own context.
            inline const char *ExtensionListDefect(const std::vector<Extension> &extensions) {
                if (extensions.size() > MaxExtensions) {
                    return "has too many extensions";
                }
                for (size_t i = 0; i < extensions.size(); i++) {
                    if (!IsValidOidOctets(extensions[i].oid)) {
                        return "an extension oid is not valid";
                    }
                    if (extensions[i].value.empty()
                            || !der::IsWellFormed(extensions[i].value.data(),
                                                  extensions[i].value.size(), der::DerMaxDepth)) {
                        return "an extension value is not well-formed der";
                    }
                }
                return nullptr;
            }

            // One Extension as it travels in a certificate and in a certificate request:
            // SEQUENCE { OID, [BOOLEAN critical], OCTET STRING extnValue }.
            inline Stream ExtensionSequence(const Extension &extension) {
                std::vector<Stream> parts{};
                parts.push_back(der::Oid(extension.oid));
                if (extension.critical) {
                    parts.push_back(der::Boolean(true));
                }
                parts.push_back(der::OctetString(extension.value));
                return der::Sequence(parts);
            }
        }

        // What Certificate::Issue builds. Every field is DER or a number; the names are
        // complete Name values (NameFromCommonName builds the simplest one).
        template <class Variant>
        struct CertificateTemplate {
            int64_t serial;        // >= 1
            Stream issuer;         // DER Name of the issuer
            Stream subject;        // DER Name of the subject
            int64_t notBefore;     // Unix seconds
            int64_t notAfter;      // Unix seconds, > notBefore
            typename Variant::PublicKey publicKey{};
            std::vector<Extension> extensions;

            CertificateTemplate() : serial(1), notBefore(0), notAfter(0), publicKey{} {}
        };

        // A Name with one commonName: SEQUENCE OF SET OF SEQUENCE { OID 2.5.4.3, value }.
        // The value is a PrintableString when every character is printable, a UTF8String
        // otherwise, as Go writes it.
        inline Stream NameFromCommonName(const std::string &commonName) {
            const Stream attribute = der::Sequence({
                der::Oid(std::vector<uint8_t>{0x55, 0x04, 0x03}),
                der::DirectoryString(commonName),
            });
            return der::Sequence({der::Tlv(der::TagSet, attribute)});
        }

        // A private key of the variant: the secret octets that the PKCS#8 form
        // stores (a seed for Ed25519, the 57 byte secret key for Ed448), the
        // signing key derived from them and the public key derived from them.
        // Ed448 keeps no seed: it cannot be recovered from the secret key.
        template <class Variant>
        class PrivateKey final {
        public:
            // A key from 32 bytes of system randomness.
            static Result<PrivateKey> Generate() {
                typename Variant::Seed seed{};
                const auto random = naion::RandomBytesBuf(seed.data(), seed.size());
                if (!random) {
                    return cpl::Err(random.error());
                }
                return FromSeed(seed);
            }

            static Result<PrivateKey> FromSeed(const typename Variant::Seed &seed) {
                PrivateKey out{};
                if (!Variant::DeriveFromSeed(seed, out.signingKey_, out.pk_)) {
                    return MakeErr(Variant::DeriveErrorCode(),
                                   std::string("[X] ") + Variant::Name()
                                       + ": the derivation of the key from the seed failed "
                                       CPL_FILE_AND_LINE);
                }
                Variant::FillSecret(out.secret_, seed, out.signingKey_);
                return out;
            }

            // Exactly the octets of PKCS#8 for the variant's key; anything
            // else is an error.
            static Result<PrivateKey> FromDer(const uint8_t *der, const size_t size) {
                if (size == 0) {
                    return impl::CertError<Variant>("private key der is empty");
                }
                if (der == nullptr) {
                    return MakeErr(cpl::Error::NullPointer,
                                   std::string("[X] ") + Variant::Name()
                                       + ": the der pointer of the private key is null "
                                       CPL_FILE_AND_LINE);
                }
                const auto outerHeader = der::ReadHeader(der, size);
                if (!outerHeader) {
                    return cpl::Err(outerHeader.error());
                }
                if (outerHeader->tag != der::TagSequence) {
                    return impl::CertError<Variant>("private key is not a sequence");
                }
                if (outerHeader->totalSize != size) {
                    return impl::CertError<Variant>("trailing octets after the private key");
                }
                const auto outer = der::Split(outerHeader->content, outerHeader->contentSize);
                if (!outer) {
                    return cpl::Err(outer.error());
                }
                if (outer->size() != 3) {
                    return impl::CertError<Variant>("private key does not have exactly three elements");
                }
                const der::Element &version = (*outer)[0];
                const der::Element &algorithm = (*outer)[1];
                const der::Element &privateKey = (*outer)[2];
                if (version.tag != der::TagInteger || version.contentSize != 1
                        || version.content[0] != 0) {
                    return impl::CertError<Variant>("private key version is not zero");
                }
                if (!Variant::IsAlgorithm(algorithm)) {
                    return impl::AlgoError<Variant>(std::string("private key algorithm is not ") + Variant::AlgorithmName());
                }
                if (privateKey.tag != der::TagOctetString
                        || privateKey.contentSize != 2 + Variant::SecretBytes) {
                    return impl::CertError<Variant>(
                        (std::string("private key octet string does not hold a ")
                         + std::to_string(Variant::SecretBytes) + " byte "
                         + Variant::SecretKindName()).c_str());
                }
                const auto inner = der::Split(privateKey.content, privateKey.contentSize);
                if (!inner) {
                    return cpl::Err(inner.error());
                }
                if (inner->size() != 1 || (*inner)[0].tag != der::TagOctetString
                        || (*inner)[0].contentSize != Variant::SecretBytes) {
                    return impl::CertError<Variant>(
                        (std::string("private key ") + Variant::SecretKindName() + " is not "
                         + std::to_string(Variant::SecretBytes) + " bytes").c_str());
                }
                typename Variant::Secret secret{};
                std::memcpy(secret.data(), (*inner)[0].content, secret.size());
                return FromSecret(secret);
            }

            static Result<PrivateKey> FromPem(const std::string &text) {
                const auto der = pem::Decode(text, "PRIVATE KEY");
                if (!der) {
                    return cpl::Err(der.error());
                }
                return FromDer(der->data(), der->size());
            }

            // The octets of PKCS#8. A copy: the caller wipes it.
            Stream Der() const {
                const Stream secret(secret_.begin(), secret_.end());
                return der::Sequence({
                    der::Integer(0),
                    Variant::AlgorithmId(),
                    der::OctetString(der::OctetString(secret)),
                });
            }

            std::string ToPem() const {
                return pem::Encode("PRIVATE KEY", Der());
            }

            // The seed, when the PKCS#8 form stores one (Ed25519). A copy:
            // the caller wipes it.
            template <class V = Variant>
            typename std::enable_if<V::SecretIsSeed, typename V::Seed>::type Seed() const {
                return secret_;
            }

            // The secret key, when the PKCS#8 form stores one instead of a
            // seed (Ed448, 57 bytes). A copy: the caller wipes it.
            template <class V = Variant>
            typename std::enable_if<!V::SecretIsSeed, typename V::Secret>::type SecretKey() const {
                return secret_;
            }

            const typename Variant::PublicKey &PublicKey() const {
                return pk_;
            }

            // A detached signature of the variant's size.
            Result<Stream> Sign(const Stream &message) const {
                Stream signature{};
                signature.resize(Variant::SignatureBytes);
                if (!Variant::Sign(signature.data(), message.data(), message.size(),
                                   signingKey_)) {
                    return MakeErr(Variant::SignErrorCode(),
                                   std::string("[X] ") + Variant::Name() + ": signing failed "
                                       CPL_FILE_AND_LINE);
                }
                return signature;
            }

            PrivateKey() : secret_{}, signingKey_{}, pk_{} {}

            // A copy of a key is a copy of a secret; a move wipes the source.
            ~PrivateKey() {
                Wipe();
            }

            PrivateKey(const PrivateKey &other)
                : secret_(other.secret_), signingKey_(other.signingKey_), pk_(other.pk_) {}

            PrivateKey &operator=(const PrivateKey &other) {
                if (this != &other) {
                    secret_ = other.secret_;
                    signingKey_ = other.signingKey_;
                    pk_ = other.pk_;
                }
                return *this;
            }

            PrivateKey(PrivateKey &&other) noexcept
                : secret_(other.secret_), signingKey_(other.signingKey_), pk_(other.pk_) {
                other.Wipe();
            }

            PrivateKey &operator=(PrivateKey &&other) noexcept {
                if (this != &other) {
                    secret_ = other.secret_;
                    signingKey_ = other.signingKey_;
                    pk_ = other.pk_;
                    other.Wipe();
                }
                return *this;
            }

        private:
            // The variant stores what its PKCS#8 form stores; for Ed25519 a
            // seed is also the input of the signing key.
            static Result<PrivateKey> FromSecret(const typename Variant::Secret &secret) {
                PrivateKey out{};
                if (!Variant::DeriveFromSecret(secret, out.signingKey_, out.pk_)) {
                    return MakeErr(Variant::DeriveErrorCode(),
                                   std::string("[X] ") + Variant::Name()
                                       + ": the derivation of the key from the secret failed "
                                       CPL_FILE_AND_LINE);
                }
                Variant::FillSecret(out.secret_, secret, out.signingKey_);
                return out;
            }

            void Wipe() {
                naion_memzero(secret_.data(), secret_.size());
                // The signing key holds the secret material as well (the seed
                // is part of naion's 64 byte key, naion448_keypair holds the
                // 57 byte secret key), so it has to go too.
                naion_memzero(&signingKey_, sizeof(signingKey_));
            }

            typename Variant::Secret secret_{};      // what the PKCS#8 form stores
            typename Variant::SigningKey signingKey_{}; // what Sign() consumes
            typename Variant::PublicKey pk_{};       // the public key
        };

        // A PKCS#10 certificate request (RFC 2986) with the variant's key: the subject asks a
        // CA for a certificate. Create builds it and signs certificationRequestInfo with
        // the private key of the subject, which is the proof that the writer holds the
        // key; the CA reads it with FromDer and checks that proof with Verify. The
        // extensions the subject wishes for travel in the extensionRequest attribute
        // (PKCS#9); honouring them is the decision of the CA, and Template() copies them
        // into a CertificateTemplate that the CA completes. The PEM label is
        // "CERTIFICATE REQUEST".
        template <class Variant>
        class CertificateRequest final {
        public:
            CertificateRequest() = default;

            // Builds the request of the subject for the key and signs it. The subject is a
            // complete DER Name; NameFromCommonName builds the simplest one. The result is
            // returned only when it passes FromDer and Verify again.
            static Result<CertificateRequest> Create(const Stream &subject,
                                                 const PrivateKey<Variant> &key,
                                                     const std::vector<Extension> &requestedExtensions
                                                         = std::vector<Extension>()) {
                if (!impl::IsNameDer(subject)) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": the subject of the request is not a well-formed name "
                                   CPL_FILE_AND_LINE);
                }
                const char *defect = impl::ExtensionListDefect(requestedExtensions);
                if (defect != nullptr) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string(std::string("[X] ") + Variant::Name() + ": the certificate request ") + defect + " "
                                       CPL_FILE_AND_LINE);
                }
                // The [0] attributes hold the extensionRequest attribute when there is a
                // wish, and nothing otherwise: DER writes the empty SET OF as A0 00, the
                // form Go and OpenSSL write as well.
                Stream attributes{};
                if (!requestedExtensions.empty()) {
                    std::vector<Stream> items{};
                    for (size_t i = 0; i < requestedExtensions.size(); i++) {
                        items.push_back(impl::ExtensionSequence(requestedExtensions[i]));
                    }
                    // Attribute ::= SEQUENCE { type OID, values SET OF ... }; the value of
                    // extensionRequest is the Extensions sequence of the wish.
                    attributes = der::Sequence({
                        der::Oid(std::vector<uint8_t>{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
                                                      0x09, 0x0E}),
                        der::Tlv(der::TagSet, der::Sequence(items)),
                    });
                }
                const Stream keyOctets(key.PublicKey().begin(), key.PublicKey().end());
                const Stream info = der::Sequence({
                    der::Integer(0),
                    subject,
                    der::Sequence({Variant::AlgorithmId(), der::BitString(keyOctets)}),
                    der::Tlv(der::TagAttributes, attributes),
                });
                const auto signature = key.Sign(info);
                if (!signature) {
                    return cpl::Err(signature.error());
                }
                const Stream request = der::Sequence({
                    info,
                    Variant::AlgorithmId(),
                    der::BitString(signature.value()),
                });
                const auto parsed = FromDer(request.data(), request.size());
                if (!parsed) {
                    return MakeErr(der::DerError,
                                   std::string("[X] ") + Variant::Name() + ": create rejected its own certificate request: "
                                       + parsed.error().Reason + " " CPL_FILE_AND_LINE);
                }
                const auto verified = parsed.value().Verify();
                if (!verified) {
                    return MakeErr(BadSignature,
                                   std::string(std::string("[X] ") + Variant::Name() + ": create rejected its own signature: ")
                                       + verified.error().Reason + " " CPL_FILE_AND_LINE);
                }
                return parsed;
            }

            static Result<CertificateRequest> FromDer(const uint8_t *der, const size_t size) {
                try {
                    return impl::ParseCertificateRequestDer<Variant>(der, size);
                } catch (...) {
                    return MakeErr(cpl::Error::OutOfMemory,
                                   std::string("[X] ") + Variant::Name() + ": certificate request parsing ran out of memory "
                                   CPL_FILE_AND_LINE);
                }
            }

            static Result<CertificateRequest> FromPem(const std::string &text) {
                const auto der = pem::Decode(text, "CERTIFICATE REQUEST");
                if (!der) {
                    return cpl::Err(der.error());
                }
                return FromDer(der->data(), der->size());
            }

            const Stream &Der() const {
                return der_;
            }

            std::string ToPem() const {
                return pem::Encode("CERTIFICATE REQUEST", der_);
            }

            const typename Variant::PublicKey &PublicKey() const {
                return publicKey_;
            }

            const Stream &Subject() const {
                return subject_;
            }

            // The extensions the subject asked for, empty when the request carries no
            // extensionRequest attribute.
            const std::vector<Extension> &RequestedExtensions() const {
                return requestedExtensions_;
            }

            // The certificate the request asks for: subject, public key and the requested
            // extensions are copied, everything else is left for the issuer to fill
            // (serial, issuer, the validity window, and the extensions it adds itself).
            CertificateTemplate<Variant> Template() const {
                CertificateTemplate<Variant> out{};
                out.subject = subject_;
                out.publicKey = publicKey_;
                out.extensions = requestedExtensions_;
                return out;
            }

            // The signature over certificationRequestInfo verifies with the public key of
            // the request: the writer of the request holds the private key.
            Int32Result Verify() const {
                if (info_.empty() || signature_.size() != Variant::SignatureBytes) {
                    return MakeErr(BadSignature,
                                   std::string("[X] ") + Variant::Name()
                                   + ": certificate request signature is not "
                                   + std::to_string(Variant::SignatureBytes) + " bytes "
                                   CPL_FILE_AND_LINE);
                }
                if (!Variant::Verify(signature_.data(), info_.data(), info_.size(),
                                     publicKey_)) {
                    return MakeErr(BadSignature,
                                   std::string("[X] ") + Variant::Name() + ": certificate request signature verify failed "
                                   CPL_FILE_AND_LINE);
                }
                return 0;
            }

        private:
            friend Result<CertificateRequest<Variant> >
                impl::ParseCertificateRequestDer<Variant>(const uint8_t *der, const size_t size);

            Stream der_{};                // the whole request
            Stream info_{};               // certificationRequestInfo
            Stream signature_{};          // the octets of signatureValue
            Stream subject_{};            // the DER Name of the subject
            typename Variant::PublicKey publicKey_{};
            std::vector<Extension> requestedExtensions_{};
        };

        // One X.509 certificate. Built by FromDer, FromPem or Issue; every accessor returns
        // a view of what was parsed. A default constructed certificate is empty: it holds
        // no octets, fails every check and exists only so that a caller can declare one
        // before it is filled.
        template <class Variant>
        class Certificate final {
        public:
            Certificate() = default;

            static Result<Certificate> FromDer(const uint8_t *der, const size_t size) {
                try {
                    return impl::ParseCertificateDer<Variant>(der, size);
                } catch (...) {
                    return MakeErr(cpl::Error::OutOfMemory,
                                   std::string("[X] ") + Variant::Name() + ": certificate parsing ran out of memory " CPL_FILE_AND_LINE);
                }
            }

            static Result<Certificate> FromPem(const std::string &text) {
                const auto der = pem::Decode(text, "CERTIFICATE");
                if (!der) {
                    return cpl::Err(der.error());
                }
                return FromDer(der->data(), der->size());
            }

            // Builds the certificate of the template and signs it: tbsCertificate with
            // version 3, the Ed25519 identifiers and the extensions of the template, then
            // the Ed25519 signature of the signer. The result is returned only when it
            // passes FromDer and VerifySignature(signer) again.
            static Result<Certificate> Issue(const CertificateTemplate<Variant> &t,
                                           const PrivateKey<Variant> &signer) {
                if (t.serial < 1) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": the serial number of the template is not positive "
                                   CPL_FILE_AND_LINE);
                }
                if (t.notAfter <= t.notBefore) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": the validity window of the template is empty "
                                   CPL_FILE_AND_LINE);
                }
                if (!impl::IsNameDer(t.issuer)) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": the issuer of the template is not a well-formed name "
                                   CPL_FILE_AND_LINE);
                }
                if (!impl::IsNameDer(t.subject)) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": the subject of the template is not a well-formed name "
                                   CPL_FILE_AND_LINE);
                }
                if (impl::IsAllZero(t.publicKey.data(), t.publicKey.size())) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": the public key of the template is zero " CPL_FILE_AND_LINE);
                }
                const char *defect = impl::ExtensionListDefect(t.extensions);
                if (defect != nullptr) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string(std::string("[X] ") + Variant::Name() + ": the template ") + defect + " "
                                       CPL_FILE_AND_LINE);
                }
                const Stream notBeforeElement = der::X509Time(t.notBefore);
                const Stream notAfterElement = der::X509Time(t.notAfter);
                if (!impl::TimeRoundTrips(notBeforeElement, t.notBefore)
                        || !impl::TimeRoundTrips(notAfterElement, t.notAfter)) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": a time of the template is outside the range of X.509 "
                                   CPL_FILE_AND_LINE);
                }

                std::vector<Stream> tbsParts{};
                tbsParts.push_back(der::Tlv(der::TagVersion, der::Integer(2)));
                tbsParts.push_back(der::Integer(t.serial));
                tbsParts.push_back(Variant::AlgorithmId());
                tbsParts.push_back(t.issuer);
                tbsParts.push_back(der::Sequence({notBeforeElement, notAfterElement}));
                tbsParts.push_back(t.subject);
                const Stream keyOctets(t.publicKey.begin(), t.publicKey.end());
                tbsParts.push_back(der::Sequence({Variant::AlgorithmId(), der::BitString(keyOctets)}));
                if (!t.extensions.empty()) {
                    std::vector<Stream> items{};
                    for (size_t i = 0; i < t.extensions.size(); i++) {
                        items.push_back(impl::ExtensionSequence(t.extensions[i]));
                    }
                    tbsParts.push_back(der::Tlv(der::TagExtensions, der::Sequence(items)));
                }
                const Stream tbs = der::Sequence(tbsParts);
                const auto signature = signer.Sign(tbs);
                if (!signature) {
                    return cpl::Err(signature.error());
                }
                const Stream certificate = der::Sequence({
                    tbs,
                    Variant::AlgorithmId(),
                    der::BitString(signature.value()),
                });
                const auto parsed = FromDer(certificate.data(), certificate.size());
                if (!parsed) {
                    return MakeErr(der::DerError,
                                   std::string("[X] ") + Variant::Name() + ": issue rejected its own certificate: "
                                       + parsed.error().Reason + " " CPL_FILE_AND_LINE);
                }
                const auto verified = parsed.value().VerifySignature(signer.PublicKey());
                if (!verified) {
                    return MakeErr(BadSignature,
                                   std::string(std::string("[X] ") + Variant::Name() + ": issue rejected its own signature: ")
                                       + verified.error().Reason + " " CPL_FILE_AND_LINE);
                }
                return parsed;
            }

            // The octets as they were read or built; never a re-serialization.
            const Stream &Der() const {
                return der_;
            }

            std::string ToPem() const {
                return pem::Encode("CERTIFICATE", der_);
            }

            const typename Variant::PublicKey &PublicKey() const {
                return publicKey_;
            }

            const Stream &Subject() const {
                return subject_;
            }

            int64_t NotBefore() const {
                return notBefore_;
            }

            int64_t NotAfter() const {
                return notAfter_;
            }

            // The signature over tbsCertificate verifies with the key of the issuer.
            Int32Result VerifySignature(const typename Variant::PublicKey &issuerPublicKey) const {
                try {
                    return impl::VerifySignatureOf<Variant>(*this, issuerPublicKey);
                } catch (...) {
                    return MakeErr(cpl::Error::OutOfMemory,
                                   std::string("[X] ") + Variant::Name() + ": certificate verification ran out of memory " CPL_FILE_AND_LINE);
                }
            }

            // notBefore - graceSeconds <= nowUnix <= notAfter. An installed certificate that
            // stays valid forever is checked with the time of the caller's choice, or not
            // checked at all.
            Int32Result CheckValidity(const int64_t nowUnix, const int64_t graceSeconds = 0) const {
                if (graceSeconds < 0) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] ") + Variant::Name() + ": the grace of the validity window is negative " CPL_FILE_AND_LINE);
                }
                if (!impl::IsAtOrAfter(nowUnix, notBefore_, graceSeconds)) {
                    return MakeErr(NotYetValid, std::string("[X] ") + Variant::Name() + ": certificate is not yet valid " CPL_FILE_AND_LINE);
                }
                if (nowUnix > notAfter_) {
                    return MakeErr(Expired, std::string("[X] ") + Variant::Name() + ": certificate is expired " CPL_FILE_AND_LINE);
                }
                return 0;
            }

            // The seed of the key derives exactly the public key of the certificate.
            bool Matches(const PrivateKey<Variant> &key) const {
                return std::memcmp(key.PublicKey().data(), publicKey_.data(), publicKey_.size()) == 0;
            }

        private:
            friend Result<Certificate<Variant> >
                impl::ParseCertificateDer<Variant>(const uint8_t *der, const size_t size);
            friend Int32Result impl::VerifySignatureOf<Variant>(
                const Certificate<Variant> &cert, const typename Variant::PublicKey &issuerPublicKey);

            Stream der_;                    // the whole certificate
            Stream tbs_;                    // tbsCertificate
            Stream signature_;              // the octets of signatureValue
            Stream subject_;                // the DER Name of the subject
            typename Variant::PublicKey publicKey_{};
            int64_t notBefore_ = 0;         // Unix seconds (UTC)
            int64_t notAfter_ = 0;          // Unix seconds (UTC)
        };

        // A run of certificates, leaf first: SEQUENCE OF Certificate in DER, several PEM
        // blocks in text. Every certificate but the last one is signed by its successor;
        // the last one by the root the caller names.
        template <class Variant>
        class CertificateChain final {
        public:
            // A default constructed chain is empty and holds no certificate.
            CertificateChain() = default;

            static Result<CertificateChain> FromDer(const uint8_t *der, const size_t size) {
                if (der == nullptr) {
                    return MakeErr(cpl::Error::NullPointer,
                                   std::string("[X] ") + Variant::Name() + ": the der pointer of the chain is null " CPL_FILE_AND_LINE);
                }
                const auto header = der::ReadHeader(der, size);
                if (!header) {
                    return cpl::Err(header.error());
                }
                if (header->tag != der::TagSequence) {
                    return impl::CertError<Variant>("chain is not a sequence");
                }
                if (header->totalSize != size) {
                    return impl::CertError<Variant>("trailing octets after the chain");
                }
                const auto elements = der::Split(header->content, header->contentSize);
                if (!elements) {
                    return cpl::Err(elements.error());
                }
                if (elements->empty() || elements->size() > MaxChainCertificates) {
                    return impl::CertError<Variant>("chain does not hold one to sixteen certificates");
                }
                std::vector<Certificate<Variant> > certificates{};
                for (size_t i = 0; i < elements->size(); i++) {
                    const auto parsed = Certificate<Variant>::FromDer((*elements)[i].start,
                                                                  (*elements)[i].totalSize);
                    if (!parsed) {
                        return cpl::Err(parsed.error());
                    }
                    certificates.push_back(parsed.value());
                }
                return FromCertificates(certificates);
            }

            static Result<CertificateChain> FromPem(const std::string &text) {
                const auto blocks = pem::DecodeAll(text, "CERTIFICATE");
                if (!blocks) {
                    return cpl::Err(blocks.error());
                }
                std::vector<Certificate<Variant> > certificates{};
                for (size_t i = 0; i < blocks->size(); i++) {
                    const auto parsed = Certificate<Variant>::FromDer((*blocks)[i].data(),
                                                              (*blocks)[i].size());
                    if (!parsed) {
                        return cpl::Err(parsed.error());
                    }
                    certificates.push_back(parsed.value());
                }
                return FromCertificates(certificates);
            }

            static Result<CertificateChain> FromCertificates(
                const std::vector<Certificate<Variant> > &certs) {
                if (certs.empty() || certs.size() > MaxChainCertificates) {
                    return impl::CertError<Variant>("chain does not hold one to sixteen certificates");
                }
                CertificateChain out{};
                out.certificates_ = certs;
                return out;
            }

            // der::Sequence over the members. The reader rejects over-long forms, so
            // parsing this again reproduces the input byte for byte.
            Stream Der() const {
                std::vector<Stream> parts{};
                for (size_t i = 0; i < certificates_.size(); i++) {
                    parts.push_back(certificates_[i].Der());
                }
                return der::Sequence(parts);
            }

            std::string ToPem() const {
                std::vector<Stream> parts{};
                for (size_t i = 0; i < certificates_.size(); i++) {
                    parts.push_back(certificates_[i].Der());
                }
                return pem::EncodeAll("CERTIFICATE", parts);
            }

            size_t Size() const {
                return certificates_.size();
            }

            const Certificate<Variant> &Leaf() const {
                return certificates_[0];
            }

            const Certificate<Variant> &At(const size_t index) const {
                return certificates_[index];
            }

            // Every certificate is signed by its successor, the last one by the root.
            Int32Result VerifySignatures(const typename Variant::PublicKey &rootPublicKey) const {
                try {
                    for (size_t i = 0; i + 1 < certificates_.size(); i++) {
                        const auto signedOk = certificates_[i].VerifySignature(certificates_[i + 1].PublicKey());
                        if (!signedOk) {
                            return cpl::Err(signedOk.error());
                        }
                    }
                    return certificates_[certificates_.size() - 1].VerifySignature(rootPublicKey);
                } catch (...) {
                    return MakeErr(cpl::Error::OutOfMemory,
                                   std::string("[X] ") + Variant::Name() + ": chain verification ran out of memory " CPL_FILE_AND_LINE);
                }
            }

            // Every certificate of the chain is inside its window.
            Int32Result CheckValidity(const int64_t nowUnix, const int64_t graceSeconds = 0) const {
                for (size_t i = 0; i < certificates_.size(); i++) {
                    const auto valid = certificates_[i].CheckValidity(nowUnix, graceSeconds);
                    if (!valid) {
                        return cpl::Err(valid.error());
                    }
                }
                return 0;
            }

        private:
            std::vector<Certificate<Variant> > certificates_;
        };

        namespace impl {
            // The signature of the certificate verifies with the key of the issuer.
            template <class Variant>
            inline Int32Result VerifySignatureOf(const Certificate<Variant> &cert,
                                                 const typename Variant::PublicKey &issuerPublicKey) {
                if (cert.tbs_.empty() || cert.signature_.size() != Variant::SignatureBytes) {
                    return MakeErr(BadSignature,
                                   std::string("[X] ") + Variant::Name()
                                       + ": certificate signature is not "
                                       + std::to_string(Variant::SignatureBytes) + " bytes "
                                       CPL_FILE_AND_LINE);
                }
                if (!Variant::Verify(cert.signature_.data(), cert.tbs_.data(), cert.tbs_.size(),
                                     issuerPublicKey)) {
                    return MakeErr(BadSignature,
                                   std::string("[X] ") + Variant::Name()
                                       + ": certificate signature verify failed " CPL_FILE_AND_LINE);
                }
                return 0;
            }

            // A BIT STRING whose value occupies a whole number of octets. The first content
            // octet counts the unused bits of the last octet and must be zero; the function
            // returns the value octets.
            inline bool DerBitStringOctets(const der::Element &element, const uint8_t **octets,
                                           size_t *size_) {
                if (element.contentSize == 0 || element.content[0] != 0) {
                    return false;
                }
                *octets = element.content + 1;
                *size_ = element.contentSize - 1;
                return true;
            }

            // Parses one certificate: well-formed DER of the template (DerError) and Ed25519
            // in all three algorithm places (UnsupportedAlgorithm).
            template <class Variant>
            inline Result<Certificate<Variant> > ParseCertificateDer(const uint8_t *der,
                                                                        const size_t size) {
                Certificate<Variant> out{};
                if (size == 0) {
                    return CertError<Variant>("certificate der is empty");
                }
                if (der == nullptr) {
                    return MakeErr(cpl::Error::NullPointer,
                                   std::string("[X] ") + Variant::Name() + ": the der pointer of the certificate is null " CPL_FILE_AND_LINE);
                }

                // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
                der::Element certificate{};
                const char *defect = der::impl::ReadHeaderDefect(der, size, certificate);
                if (defect != nullptr) {
                    return der::impl::Error(defect);
                }
                if (certificate.tag != der::TagSequence) {
                    return CertError<Variant>("certificate is not a sequence");
                }
                if (certificate.totalSize != size) {
                    return CertError<Variant>("trailing garbage after the certificate");
                }
                const auto outer = der::Split(certificate.content, certificate.contentSize);
                if (!outer) {
                    return cpl::Err(outer.error());
                }
                if (outer->size() != 3) {
                    return CertError<Variant>("certificate does not have exactly three elements");
                }
                const der::Element &tbsCertificate = (*outer)[0];
                const der::Element &signatureAlgorithm = (*outer)[1];
                const der::Element &signatureValue = (*outer)[2];

                // Splits the content of an element and hands an error of the reader through.
                const auto splitOf = [](const der::Element &element) -> Result<std::vector<der::Element> > {
                    return der::Split(element.content, element.contentSize);
                };
                // Skipped elements must still be well-formed DER. A primitive element is
                // well-formed when its header is (the reader has checked it): its content octets
                // are not elements, and reading them as elements would reject valid identifiers.
                const auto isWellFormed = [](const der::Element &element) -> bool {
                    if ((element.tag & 0x20) == 0) {
                        return true;
                    }
                    return der::IsWellFormed(element.content, element.contentSize, der::DerMaxDepth);
                };

                // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature,
                //   issuer, validity, subject, subjectPublicKeyInfo, [1] OPTIONAL, [2] OPTIONAL,
                //   [3] OPTIONAL }
                if (tbsCertificate.tag != der::TagSequence) {
                    return CertError<Variant>("tbs certificate is not a sequence");
                }
                const auto tbs = splitOf(tbsCertificate);
                if (!tbs) {
                    return cpl::Err(tbs.error());
                }
                const size_t count = tbs->size();
                size_t position = 0;
                // The next element must exist and carry the given tag.
                const auto expect = [&](const uint8_t tag) -> const der::Element * {
                    if (position >= count || (*tbs)[position].tag != tag) {
                        return nullptr;
                    }
                    return &(*tbs)[position++];
                };
                // Rejects the element that expect() did not find.
                const auto rejectMissing = [&](const char *what) -> cpl::Err {
                    return CertError<Variant>((std::string("tbs certificate ") + what
                                      + " is missing or has the wrong tag").c_str());
                };
                // Rejects an element whose content is not well-formed DER.
                const auto rejectMalformed = [&](const char *what) -> cpl::Err {
                    return CertError<Variant>((std::string("tbs certificate ") + what
                                      + " is not well-formed der").c_str());
                };

                // version [0] EXPLICIT INTEGER DEFAULT v1
                const der::Element *version = nullptr;
                if (position < count && (*tbs)[position].tag == der::TagVersion) {
                    version = &(*tbs)[position++];
                }
                if (version != nullptr) {
                    const auto versionItems = splitOf(*version);
                    if (!versionItems) {
                        return cpl::Err(versionItems.error());
                    }
                    if (versionItems->size() != 1 || (*versionItems)[0].tag != der::TagInteger) {
                        return CertError<Variant>("tbs certificate version is not a single integer");
                    }
                }

                const der::Element *serialNumber = expect(der::TagInteger);
                if (serialNumber == nullptr) {
                    return rejectMissing("serial number");
                }
                if (serialNumber->contentSize == 0) {
                    return rejectMalformed("serial number");
                }
                const der::Element *tbsSignature = expect(der::TagSequence);
                if (tbsSignature == nullptr) {
                    return rejectMissing("signature algorithm");
                }
                if (!isWellFormed(*tbsSignature)) {
                    return rejectMalformed("signature algorithm");
                }
                const der::Element *issuer = expect(der::TagSequence);
                if (issuer == nullptr) {
                    return rejectMissing("issuer");
                }
                if (!isWellFormed(*issuer)) {
                    return rejectMalformed("issuer");
                }

                // validity ::= SEQUENCE { notBefore Time, notAfter Time }
                const der::Element *validity = expect(der::TagSequence);
                if (validity == nullptr) {
                    return rejectMissing("validity");
                }
                const auto times = splitOf(*validity);
                if (!times) {
                    return cpl::Err(times.error());
                }
                if (times->size() != 2) {
                    return CertError<Variant>("tbs certificate validity does not have two times");
                }
                if (!der::ReadX509Time((*times)[0], &out.notBefore_)) {
                    return CertError<Variant>("tbs certificate notBefore is not a utc or generalized time");
                }
                if (!der::ReadX509Time((*times)[1], &out.notAfter_)) {
                    return CertError<Variant>("tbs certificate notAfter is not a utc or generalized time");
                }

                const der::Element *subject = expect(der::TagSequence);
                if (subject == nullptr) {
                    return rejectMissing("subject");
                }
                if (!isWellFormed(*subject)) {
                    return rejectMalformed("subject");
                }

                // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
                //   subjectPublicKey BIT STRING }
                const der::Element *subjectPublicKeyInfo = expect(der::TagSequence);
                if (subjectPublicKeyInfo == nullptr) {
                    return rejectMissing("subject public key info");
                }
                const auto spki = splitOf(*subjectPublicKeyInfo);
                if (!spki) {
                    return cpl::Err(spki.error());
                }
                if (spki->size() != 2) {
                    return CertError<Variant>("subject public key info does not have two elements");
                }
                const der::Element &spkiAlgorithm = (*spki)[0];
                if (spkiAlgorithm.tag != der::TagSequence || !isWellFormed(spkiAlgorithm)) {
                    return CertError<Variant>("subject public key algorithm is not a well-formed sequence");
                }
                const der::Element &subjectPublicKey = (*spki)[1];
                if (subjectPublicKey.tag != der::TagBitString) {
                    return CertError<Variant>("subject public key is not a bit string");
                }
                const uint8_t *keyOctets = nullptr;
                size_t keySize = 0;
                if (!DerBitStringOctets(subjectPublicKey, &keyOctets, &keySize)) {
                    return CertError<Variant>("subject public key bit string is empty or has unused bits");
                }
                // The subject public key must have the size of the variant's key. The decision waits
                // until the structural checks are complete: a key of another size is the
                // consequence of another algorithm, and another algorithm is not a defect of
                // the DER.
                const bool keySizeOk = keySize == Variant::PublicKeyBytes;

                // issuerUniqueID [1], subjectUniqueID [2], extensions [3]: optional, each at
                // most once and in this order.
                const uint8_t optionalTags[] = {der::TagIssuerUniqueId, der::TagSubjectUniqueId,
                                                der::TagExtensions};
                for (size_t i = 0; i < sizeof(optionalTags) / sizeof(optionalTags[0]); i++) {
                    if (position < count && (*tbs)[position].tag == optionalTags[i]) {
                        if (!isWellFormed((*tbs)[position])) {
                            return rejectMalformed("optional element");
                        }
                        ++position;
                    }
                }
                if (position != count) {
                    return CertError<Variant>("tbs certificate has an unexpected element");
                }

                // signatureValue ::= BIT STRING. Its length is not fixed here (it must be an
                // Ed25519 signature of 64 bytes, which VerifySignature checks): a caller may
                // still want to inspect a certificate that fails that check.
                if (signatureValue.tag != der::TagBitString) {
                    return CertError<Variant>("signature value is not a bit string");
                }
                const uint8_t *signatureOctets = nullptr;
                size_t signatureSize = 0;
                if (!DerBitStringOctets(signatureValue, &signatureOctets, &signatureSize)) {
                    return CertError<Variant>("signature value bit string is empty or has unused bits");
                }
                // signatureAlgorithm is an AlgorithmIdentifier: a SEQUENCE.
                if (signatureAlgorithm.tag != der::TagSequence || !isWellFormed(signatureAlgorithm)) {
                    return CertError<Variant>("signature algorithm is not a well-formed sequence");
                }
                if (!keySizeOk) {
                    if (!Variant::IsAlgorithm(spkiAlgorithm)) {
                        return AlgoError<Variant>(std::string("subject public key algorithm is not ") + Variant::AlgorithmName());
                    }
                    return CertError<Variant>("subject public key is not "
                                             + std::to_string(Variant::PublicKeyBytes) + " bytes");
                }

                // Ed25519 in all three places.
                if (!Variant::IsAlgorithm(*tbsSignature)) {
                    return AlgoError<Variant>(std::string("tbs certificate signature algorithm is not ") + Variant::AlgorithmName());
                }
                if (!Variant::IsAlgorithm(signatureAlgorithm)) {
                    return AlgoError<Variant>(std::string("certificate signature algorithm is not ") + Variant::AlgorithmName());
                }
                if (!Variant::IsAlgorithm(spkiAlgorithm)) {
                    return AlgoError<Variant>(std::string("subject public key algorithm is not ") + Variant::AlgorithmName());
                }

                out.der_.assign(der, der + size);
                out.tbs_.assign(tbsCertificate.start, tbsCertificate.start + tbsCertificate.totalSize);
                out.signature_.assign(signatureOctets, signatureOctets + signatureSize);
                out.subject_.assign(subject->start, subject->start + subject->totalSize);
                std::memcpy(out.publicKey_.data(), keyOctets, out.publicKey_.size());
                return out;
            }

            // Parses one Extension of a certificate request: SEQUENCE { OID,
            // [BOOLEAN critical], OCTET STRING extnValue }.
            template <class Variant>
            inline Result<Extension> ParseExtensionDer(const der::Element &element) {
                if (element.tag != der::TagSequence) {
                    return CertError<Variant>("extension is not a sequence");
                }
                const auto parts = der::Split(element.content, element.contentSize);
                if (!parts) {
                    return cpl::Err(parts.error());
                }
                if (parts->size() != 2 && parts->size() != 3) {
                    return CertError<Variant>("extension does not have two or three elements");
                }
                const der::Element &oid = (*parts)[0];
                if (!IsValidOidOctets(std::vector<uint8_t>(oid.content, oid.content + oid.contentSize))) {
                    return CertError<Variant>("extension oid is not valid");
                }
                size_t valueIndex = 1;
                bool critical = false;
                if ((*parts)[1].tag == der::TagBoolean) {
                    if (parts->size() != 3 || (*parts)[1].contentSize != 1) {
                        return CertError<Variant>("extension critical flag is not a single boolean");
                    }
                    critical = (*parts)[1].content[0] != 0;
                    valueIndex = 2;
                }
                const der::Element &value = (*parts)[valueIndex];
                if (value.tag != der::TagOctetString) {
                    return CertError<Variant>("extension value is not an octet string");
                }
                Extension out{};
                out.oid.assign(oid.content, oid.content + oid.contentSize);
                out.critical = critical;
                out.value.assign(value.content, value.content + value.contentSize);
                return out;
            }

            // Parses one certificate request: well-formed DER of the PKCS#10 template
            // (DerError) and Ed25519 in both algorithm places (UnsupportedAlgorithm).
            template <class Variant>
            inline Result<CertificateRequest<Variant> > ParseCertificateRequestDer(
                const uint8_t *der, const size_t size) {
                CertificateRequest<Variant> out{};
                if (size == 0) {
                    return CertError<Variant>("certificate request der is empty");
                }
                if (der == nullptr) {
                    return MakeErr(cpl::Error::NullPointer,
                                   std::string("[X] ") + Variant::Name() + ": the der pointer of the certificate request is null "
                                   CPL_FILE_AND_LINE);
                }

                // CertificationRequest ::= SEQUENCE { certificationRequestInfo,
                //   signatureAlgorithm, signature }
                der::Element request{};
                const char *defect = der::impl::ReadHeaderDefect(der, size, request);
                if (defect != nullptr) {
                    return der::impl::Error(defect);
                }
                if (request.tag != der::TagSequence) {
                    return CertError<Variant>("certificate request is not a sequence");
                }
                if (request.totalSize != size) {
                    return CertError<Variant>("trailing octets after the certificate request");
                }
                const auto outer = der::Split(request.content, request.contentSize);
                if (!outer) {
                    return cpl::Err(outer.error());
                }
                if (outer->size() != 3) {
                    return CertError<Variant>("certificate request does not have exactly three elements");
                }
                const der::Element &info = (*outer)[0];
                const der::Element &signatureAlgorithm = (*outer)[1];
                const der::Element &signatureValue = (*outer)[2];

                const auto splitOf = [](const der::Element &element) -> Result<std::vector<der::Element> > {
                    return der::Split(element.content, element.contentSize);
                };
                const auto isWellFormed = [](const der::Element &element) -> bool {
                    if ((element.tag & 0x20) == 0) {
                        return true;
                    }
                    return der::IsWellFormed(element.content, element.contentSize, der::DerMaxDepth);
                };

                // CertificationRequestInfo ::= SEQUENCE { version, subject,
                //   subjectPublicKeyInfo, attributes [0] }
                if (info.tag != der::TagSequence) {
                    return CertError<Variant>("certification request info is not a sequence");
                }
                const auto infoParts = splitOf(info);
                if (!infoParts) {
                    return cpl::Err(infoParts.error());
                }
                if (infoParts->size() != 4) {
                    return CertError<Variant>("certification request info does not have exactly four elements");
                }
                const der::Element &version = (*infoParts)[0];
                const der::Element &subject = (*infoParts)[1];
                const der::Element &subjectPublicKeyInfo = (*infoParts)[2];
                const der::Element &attributes = (*infoParts)[3];

                if (version.tag != der::TagInteger || version.contentSize != 1
                        || version.content[0] != 0) {
                    return CertError<Variant>("certificate request version is not zero");
                }
                if (subject.tag != der::TagSequence || !isWellFormed(subject)) {
                    return CertError<Variant>("certificate request subject is not a well-formed name");
                }
                if (subjectPublicKeyInfo.tag != der::TagSequence) {
                    return CertError<Variant>("certificate request subject public key info is not a sequence");
                }
                const auto spki = splitOf(subjectPublicKeyInfo);
                if (!spki) {
                    return cpl::Err(spki.error());
                }
                if (spki->size() != 2) {
                    return CertError<Variant>("certificate request subject public key info does not have two elements");
                }
                const der::Element &spkiAlgorithm = (*spki)[0];
                if (spkiAlgorithm.tag != der::TagSequence || !isWellFormed(spkiAlgorithm)) {
                    return CertError<Variant>("certificate request subject public key algorithm is not a well-formed sequence");
                }
                const der::Element &subjectPublicKey = (*spki)[1];
                if (subjectPublicKey.tag != der::TagBitString) {
                    return CertError<Variant>("certificate request subject public key is not a bit string");
                }
                const uint8_t *keyOctets = nullptr;
                size_t keySize = 0;
                if (!DerBitStringOctets(subjectPublicKey, &keyOctets, &keySize)) {
                    return CertError<Variant>("certificate request subject public key bit string is empty"
                                     " or has unused bits");
                }
                // attributes [0] IMPLICIT SET OF Attribute: the content holds the attributes
                // directly. RFC 2986 does not mark it optional, so it is demanded here; an
                // empty SET OF is A0 00, the form Go and OpenSSL write as well.
                if (attributes.tag != der::TagAttributes) {
                    return CertError<Variant>("certification request info has no attributes element");
                }
                if (!der::IsWellFormed(attributes.content, attributes.contentSize,
                                       der::DerMaxDepth)) {
                    return CertError<Variant>("certificate request attributes are not well-formed der");
                }
                // Every attribute is SEQUENCE { OID, SET OF values }; the one this library
                // reads is extensionRequest, whose SET holds one Extensions sequence.
                static const uint8_t extensionRequestOid[] = {0x2A, 0x86, 0x48, 0x86, 0xF7,
                                                              0x0D, 0x01, 0x09, 0x0E};
                const auto attributeList = der::Split(attributes.content, attributes.contentSize);
                if (!attributeList) {
                    return cpl::Err(attributeList.error());
                }
                bool sawExtensionRequest = false;
                for (size_t i = 0; i < attributeList->size(); i++) {
                    const der::Element &attribute = (*attributeList)[i];
                    if (attribute.tag != der::TagSequence) {
                        return CertError<Variant>("certificate request attribute is not a sequence");
                    }
                    const auto parts = splitOf(attribute);
                    if (!parts) {
                        return cpl::Err(parts.error());
                    }
                    if (parts->size() != 2) {
                        return CertError<Variant>("certificate request attribute does not have two elements");
                    }
                    const der::Element &type = (*parts)[0];
                    const der::Element &values = (*parts)[1];
                    if (type.tag != der::TagObjectId) {
                        return CertError<Variant>("certificate request attribute type is not an oid");
                    }
                    if (values.tag != der::TagSet || !isWellFormed(values)) {
                        return CertError<Variant>("certificate request attribute values are not a set");
                    }
                    const bool isExtensionRequest = type.contentSize == sizeof(extensionRequestOid)
                            && std::memcmp(type.content, extensionRequestOid,
                                           sizeof(extensionRequestOid)) == 0;
                    if (!isExtensionRequest) {
                        continue;  // an attribute this library does not read
                    }
                    if (sawExtensionRequest) {
                        return CertError<Variant>("certificate request has more than one extension request attribute");
                    }
                    sawExtensionRequest = true;
                    const auto extensions = splitOf(values);
                    if (!extensions) {
                        return cpl::Err(extensions.error());
                    }
                    if (extensions->size() != 1 || (*extensions)[0].tag != der::TagSequence) {
                        return CertError<Variant>("extension request values do not hold one extensions sequence");
                    }
                    const auto items = splitOf((*extensions)[0]);
                    if (!items) {
                        return cpl::Err(items.error());
                    }
                    if (items->size() > MaxExtensions) {
                        return CertError<Variant>("extension request has too many extensions");
                    }
                    for (size_t j = 0; j < items->size(); j++) {
                        const auto parsed = ParseExtensionDer<Variant>((*items)[j]);
                        if (!parsed) {
                            return cpl::Err(parsed.error());
                        }
                        out.requestedExtensions_.push_back(parsed.value());
                    }
                }

                if (signatureValue.tag != der::TagBitString) {
                    return CertError<Variant>("certificate request signature value is not a bit string");
                }
                const uint8_t *signatureOctets = nullptr;
                size_t signatureSize = 0;
                if (!DerBitStringOctets(signatureValue, &signatureOctets, &signatureSize)) {
                    return CertError<Variant>("certificate request signature value bit string is empty"
                                     " or has unused bits");
                }
                if (signatureAlgorithm.tag != der::TagSequence || !isWellFormed(signatureAlgorithm)) {
                    return CertError<Variant>("certificate request signature algorithm is not a well-formed"
                                     " sequence");
                }
                if (keySize != Variant::PublicKeyBytes) {
                    if (!Variant::IsAlgorithm(spkiAlgorithm)) {
                        return AlgoError<Variant>(std::string("certificate request subject public key algorithm is not ") + Variant::AlgorithmName());
                    }
                    return CertError<Variant>("certificate request subject public key is not "
                                             + std::to_string(Variant::PublicKeyBytes) + " bytes");
                }
                if (!Variant::IsAlgorithm(spkiAlgorithm)) {
                    return AlgoError<Variant>(std::string("certificate request subject public key algorithm is not ") + Variant::AlgorithmName());
                }
                if (!Variant::IsAlgorithm(signatureAlgorithm)) {
                    return AlgoError<Variant>(std::string("certificate request signature algorithm is not ") + Variant::AlgorithmName());
                }

                out.der_.assign(der, der + size);
                out.info_.assign(info.start, info.start + info.totalSize);
                out.signature_.assign(signatureOctets, signatureOctets + signatureSize);
                out.subject_.assign(subject.start, subject.start + subject.totalSize);
                std::memcpy(out.publicKey_.data(), keyOctets, out.publicKey_.size());
                return out;
            }
        }
    }
}

#endif // CPL_CERT_HPP_ORBIT_LANTERN_MODERN_CAPTURE_SEASON_GLACIER_TEXTBOOK_PICNIC_CREDIT
