/*
 * cert448.hpp
 * Ed448 X.509 certificates and Ed448 PKCS#8 private keys: the interface
 * layer of the algorithm-independent core in cert_core.hpp (plan07). This
 * header defines the Ed448 variant table and gives the plain names, so the
 * public API, the behaviour and the error codes are those of cpl::cert with
 * the octet sizes and the object identifier of Ed448.
 *
 * The PKCS#8 form stores the 57 byte secret key itself (RFC 8410), not a
 * seed: PrivateKey::FromSeed derives a key pair from 32 bytes of identity
 * seed, PrivateKey::SecretKey() returns the 57 bytes and PrivateKey::Der()
 * wraps them into the 73 byte PKCS#8 structure.
 *
 * See cert_core.hpp for what is checked and how the DER is treated.
 */

#ifndef CPL_CERT448_HPP_ORBIT_LANTERN_MODERN_CAPTURE_SEASON_GLACIER_TEXTBOOK_PICNIC_CREDIT
#define CPL_CERT448_HPP_ORBIT_LANTERN_MODERN_CAPTURE_SEASON_GLACIER_TEXTBOOK_PICNIC_CREDIT

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../base.hpp"
#include "der.hpp"
#include "pem.hpp"
#include "naion448.hpp"
#include "cert_core.hpp"

namespace cpl {
    namespace cert448 {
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
            PublicKeyBytes      = 57,
            SignatureBytes      = 114,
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

        // The Ed448 variant table of cert_core.hpp.
        struct Variant final {
            using Seed       = naion448::ESD;         // 32 bytes
            using Secret     = naion448::ESK;         // the PKCS#8 form stores the secret key
            using SigningKey = naion448_keypair;      // public key + secret key
            using PublicKey  = naion448::EPK;         // 57 bytes

            enum : size_t { SecretBytes = 57, PublicKeyBytes = 57, SignatureBytes = 114 };
            enum : bool { SecretIsSeed = false };

            static const char *Name() { return "cert448"; }
            static const char *AlgorithmName() { return "ed448"; }
            static const char *SecretKindName() { return "secret key"; }

            // "SEQUENCE { OID 1.3.101.113 }" with absent parameters (RFC 8410);
            // anything else, including a NULL parameter, is another algorithm.
            static bool IsAlgorithm(const der::Element &element) {
                static const uint8_t identifier[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71};
                return element.totalSize == sizeof(identifier)
                       && std::memcmp(element.start, identifier, sizeof(identifier)) == 0;
            }

            static Stream AlgorithmId() {
                return der::Sequence({der::Oid(std::vector<uint8_t>{0x2B, 0x65, 0x71})});
            }

            static bool DeriveFromSeed(const Seed &seed, SigningKey &key, PublicKey &publicKey) {
                if (naion448_sign_keypair(&key, seed.data()) != 0) {
                    return false;
                }
                std::memcpy(publicKey.data(), key.public_key, publicKey.size());
                return true;
            }

            // The PKCS#8 secret of Ed448 is the 57 byte secret key of the
            // pair, whichever way the pair was derived. The stored input is a
            // template parameter because the core passes the seed on the
            // FromSeed path and the stored secret on the FromDer path.
            template <class Stored>
            static void FillSecret(Secret &secret, const Stored &, const SigningKey &key) {
                std::memcpy(secret.data(), key.secret_key, secret.size());
            }

            static bool DeriveFromSecret(const Secret &secret, SigningKey &key,
                                         PublicKey &publicKey) {
                if (naion448_sign_sk_to_keypair(&key, secret.data()) != 0) {
                    return false;
                }
                std::memcpy(publicKey.data(), key.public_key, publicKey.size());
                return true;
            }

            static bool Sign(uint8_t *signature, const uint8_t *message, size_t size,
                             const SigningKey &key) {
                return naion448_sign(signature, &key, message, size) == 0;
            }

            static bool Verify(const uint8_t *signature, const uint8_t *message, size_t size,
                               const PublicKey &publicKey) {
                return naion448_sign_verify(signature, publicKey.data(), message, size) == 0;
            }

            // naion448::Errors::Sign / KeypairFromSeed. The functions return
            // the enum values below, and the static_asserts bind those to the
            // constants of naion448::Errors; neither side can drift silently.
            // (The values are not read from the Errors members at runtime
            // because that would ODR-use them, base.hpp.)
            enum : int64_t {
                kSignErrorCode   = (static_cast<int64_t>(7) << 32) | 1,
                kDeriveErrorCode = (static_cast<int64_t>(7) << 32) | 3,
            };

            static_assert(kSignErrorCode == naion448::Errors::Sign.i64,
                          "the sign error of cert448.hpp drifted from naion448::Errors");
            static_assert(kDeriveErrorCode == naion448::Errors::KeypairFromSeed.i64,
                          "the derive error of cert448.hpp drifted from naion448::Errors");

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

        // The tests reach the grace arithmetic through the namespace of the
        // interface layer, as they did before the core was split out.
        namespace impl {
            using certcore::impl::IsAtOrAfter;
        }
    }
}

#endif // CPL_CERT448_HPP_ORBIT_LANTERN_MODERN_CAPTURE_SEASON_GLACIER_TEXTBOOK_PICNIC_CREDIT
