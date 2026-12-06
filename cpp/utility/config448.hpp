/*
 * utility/config448.hpp
 * Ed448 signed configuration tokens: the Ed448 interface layer of the
 * algorithm-independent core in config_core.hpp (plan07). The token form
 * and the rules R1 to R8 are those of cpl::config; only the octet sizes
 * and the crypto differ. See config_core.hpp for the details.
 *
 * plan07 D7: Save writes the alg "Ed448"; Load accepts "Ed448" and the
 * RFC 8037 name "EdDSA".
 */

#ifndef CPL_UTILITY_CONFIG448_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK
#define CPL_UTILITY_CONFIG448_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK

#include <cstdint>
#include <string>
#include <vector>

#include "../base.hpp"
#include "../naion/base64.hpp"
#include "../naion/naion448.hpp"
#include "../naion/cert448.hpp"
#include "../vendor/nlohmann/json/json.hpp"
#include "config_core.hpp"

namespace cpl {
    namespace config448 {
        // The Ed448 variant table of config_core.hpp.
        struct Variant final {
            using PublicKey        = naion448::EPK;
            using Certificate      = cert448::Certificate;
            using CertificateChain = cert448::CertificateChain;
            using PrivateKey       = cert448::PrivateKey;

            enum : size_t { SignatureBytes = 114, MaxChainCertificates = 16 };

            enum : int64_t {
                UnsupportedAlgorithm = cert448::UnsupportedAlgorithm,
                KeyMismatch          = cert448::KeyMismatch,
            };

            static const char *Name() { return "config448"; }

            // The interface header the reason strings carry as their origin.
            static const char *Origin() { return "config448.hpp"; }

            // Save writes the name of the algorithm; Load also accepts the
            // generic RFC 8037 name, which names Ed448 as well.
            static bool AcceptsAlg(const std::string &alg) {
                return alg == "Ed448" || alg == "EdDSA";
            }
            static const char *WrittenAlg() { return "Ed448"; }
            static const char *AlgNames() { return "'Ed448' or 'EdDSA'"; }

            static bool Verify(const uint8_t *signature, const uint8_t *message, size_t size,
                               const PublicKey &publicKey) {
                return naion448_sign_verify(signature, publicKey.data(), message, size) == 0;
            }
        };

        using Jwt = configcore::Jwt<Variant>;

        // The shell is algorithm-independent (plan07 6.3): the types stay in
        // cpl::config and this namespace only points at them.
        using IConfig = cpl::config::IConfig;
        using JsonConfig = cpl::config::JsonConfig;
        using VerifyOptions = cpl::config::VerifyOptions;
        using SignOptions = cpl::config::SignOptions;

        enum : int64_t {
            RuleViolatedBase = cpl::config::RuleViolatedBase,
        };
    }
}

#endif // CPL_UTILITY_CONFIG448_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK
