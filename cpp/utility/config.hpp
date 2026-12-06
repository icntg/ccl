/*
 * utility/config.hpp
 * Ed25519 signed configuration tokens: the interface layer of the
 * algorithm-independent core in config_core.hpp (plan07). This header
 * defines the Ed25519 variant table and restores the plain names, so the
 * public API, behaviour, error codes and reason strings are exactly what
 * they were before the core was split out. See config_core.hpp for the
 * token form and the rules R1 to R8.
 */

#ifndef CPL_UTILITY_CONFIG_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK
#define CPL_UTILITY_CONFIG_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK

#include <cstdint>
#include <string>
#include <vector>

#include "../base.hpp"
#include "../naion/base64.hpp"
#include "../naion/cert.hpp"
#include "../vendor/nlohmann/json/json.hpp"
#include "config_core.hpp"

namespace cpl {
    namespace config {
        // The Ed25519 variant table of config_core.hpp.
        struct Variant final {
            using PublicKey        = naion::EPK;
            using Certificate      = cert::Certificate;
            using CertificateChain = cert::CertificateChain;
            using PrivateKey       = cert::PrivateKey;

            enum : size_t { SignatureBytes = 64, MaxChainCertificates = 16 };

            enum : int64_t {
                UnsupportedAlgorithm = cert::UnsupportedAlgorithm,
                KeyMismatch          = cert::KeyMismatch,
            };

            static const char *Name() { return "config"; }

            // The interface header the reason strings carry as their origin.
            static const char *Origin() { return "config.hpp"; }

            // RFC 8037 writes "EdDSA" for both EdDSA algorithms; this
            // variant accepts only that name and writes only that name.
            static bool AcceptsAlg(const std::string &alg) { return alg == "EdDSA"; }
            static const char *WrittenAlg() { return "EdDSA"; }
            static const char *AlgNames() { return "EdDSA"; }

            static bool Verify(const uint8_t *signature, const uint8_t *message, size_t size,
                               const PublicKey &publicKey) {
                return naion_sign_ed25519_verify_detached(
                           signature, message, static_cast<unsigned long long>(size),
                           publicKey.data()) == 0;
            }
        };

        using Jwt = configcore::Jwt<Variant>;
    }
}

#endif // CPL_UTILITY_CONFIG_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK
