/*
 * cert.hpp
 * Ed25519 X.509 certificates and Ed25519 PKCS#8 private keys: the interface
 * layer of the algorithm-independent core in cert_core.hpp (plan07). This
 * header defines the Ed25519 variant table and restores the plain names, so
 * the public API, behaviour and error codes are unchanged and the reason
 * strings keep their words; the <file:line> tags report the true location of
 * the code, which now is cert_core.hpp.
 *
 * See cert_core.hpp for what is checked and how the DER is treated.
 */

#ifndef CPL_CERT_HPP_ORBIT_LANTERN_MODERN_CAPTURE_SEASON_GLACIER_TEXTBOOK_PICNIC_CREDIT
#define CPL_CERT_HPP_ORBIT_LANTERN_MODERN_CAPTURE_SEASON_GLACIER_TEXTBOOK_PICNIC_CREDIT

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../base.hpp"
#include "der.hpp"
#include "pem.hpp"
#include "naion.hpp"
#include "cert_core.hpp"

namespace cpl {
    namespace cert {
        // Errors. A parse failure is DerError (or UnsupportedAlgorithm when the input is
        // well-formed DER of another algorithm); the failures of the checks carry their
        // own codes. Parameter errors use the codes of cpl::Error.
        enum : int64_t {
            UnsupportedAlgorithm = certcore::UnsupportedAlgorithm,
            BadSignature         = certcore::BadSignature,
            NotYetValid          = certcore::NotYetValid,
            Expired              = certcore::Expired,
            KeyMismatch          = certcore::KeyMismatch,
        };

        enum : size_t {
            PublicKeyBytes      = 32,
            SignatureBytes      = 64,
            MaxChainCertificates = certcore::MaxChainCertificates,
            MaxExtensions        = certcore::MaxExtensions,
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

        // The Ed25519 variant table of cert_core.hpp.
        struct Variant final {
            using Seed       = naion::ESD;   // 32 bytes
            using Secret     = naion::ESD;   // the PKCS#8 form stores the seed
            using SigningKey = naion::ESK;   // the secret key of naion
            using PublicKey  = naion::EPK;   // 32 bytes

            enum : size_t { SecretBytes = 32, PublicKeyBytes = 32, SignatureBytes = 64 };
            enum : bool { SecretIsSeed = true };

            static const char *Name() { return "cert"; }
            static const char *AlgorithmName() { return "ed25519"; }
            static const char *SecretKindName() { return "seed"; }

            // "SEQUENCE { OID 1.3.101.112 }" with absent parameters (RFC 8410);
            // anything else, including a NULL parameter, is another algorithm.
            static bool IsAlgorithm(const der::Element &element) {
                static const uint8_t identifier[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
                return element.totalSize == sizeof(identifier)
                       && std::memcmp(element.start, identifier, sizeof(identifier)) == 0;
            }

            static Stream AlgorithmId() {
                return der::Sequence({der::Oid(std::vector<uint8_t>{0x2B, 0x65, 0x70})});
            }

            static bool DeriveFromSeed(const Seed &seed, SigningKey &key, PublicKey &publicKey) {
                return naion_sign_ed25519_seed_keypair(publicKey.data(), key.data(), seed.data())
                    == 0;
            }

            // The PKCS#8 secret of Ed25519 is the seed itself. The stored
            // input is a template parameter because the core passes the seed
            // on the FromSeed path and the stored secret on the FromDer path;
            // for Ed25519 the two types are the same.
            template <class Stored>
            static void FillSecret(Secret &secret, const Stored &stored, const SigningKey &) {
                secret = stored;
            }

            static bool DeriveFromSecret(const Secret &secret, SigningKey &key,
                                         PublicKey &publicKey) {
                return DeriveFromSeed(secret, key, publicKey);
            }

            static bool Sign(uint8_t *signature, const uint8_t *message, size_t size,
                             const SigningKey &key) {
                unsigned long long signatureSize = 0;
                return naion_sign_ed25519_detached(signature, &signatureSize, message,
                                                   static_cast<unsigned long long>(size),
                                                   key.data()) == 0
                       && signatureSize == SignatureBytes;
            }

            static bool Verify(const uint8_t *signature, const uint8_t *message, size_t size,
                               const PublicKey &publicKey) {
                return naion_sign_ed25519_verify_detached(
                           signature, message, static_cast<unsigned long long>(size),
                           publicKey.data()) == 0;
            }

            // naion::Errors::CryptoSignDetached / CryptoSignSeedKeypair. The
            // functions return the enum values below, and the static_asserts
            // bind those to the constants of naion::Errors; neither side can
            // drift silently. (The values are not read from the Errors
            // members at runtime because that would ODR-use them, base.hpp.)
            enum : int64_t {
                kSignErrorCode    = (static_cast<int64_t>(4) << 32) | 3,
                kDeriveErrorCode  = (static_cast<int64_t>(4) << 32) | 5,
            };

            static_assert(kSignErrorCode == naion::Errors::CryptoSignDetached.i64,
                          "the sign error of cert.hpp drifted from naion::Errors");
            static_assert(kDeriveErrorCode == naion::Errors::CryptoSignSeedKeypair.i64,
                          "the derive error of cert.hpp drifted from naion::Errors");

            static cpl::Error::CodeDef SignErrorCode() {
                cpl::Error::CodeDef code{};
                code.i64 = kSignErrorCode;
                return code;
            }

            static cpl::Error::CodeDef DeriveErrorCode() {
                cpl::Error::CodeDef code{};
                code.i64 = kDeriveErrorCode;
                return code;
            }
        };

        using Extension           = certcore::Extension;
        using CertificateTemplate = certcore::CertificateTemplate<Variant>;
        using PrivateKey          = certcore::PrivateKey<Variant>;
        using Certificate         = certcore::Certificate<Variant>;
        using CertificateRequest  = certcore::CertificateRequest<Variant>;
        using CertificateChain    = certcore::CertificateChain<Variant>;
        using certcore::NameFromCommonName;

        // The old namespace kept this helper visible for the tests.
        namespace impl {
            using certcore::impl::IsAtOrAfter;
        }
    }
}

#endif // CPL_CERT_HPP_ORBIT_LANTERN_MODERN_CAPTURE_SEASON_GLACIER_TEXTBOOK_PICNIC_CREDIT
