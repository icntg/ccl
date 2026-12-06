#ifndef CPL_NAION448_HPP_GENTLE_MEADOW_PATIENCE_WILLOW_HORIZON_LANTERN
#define CPL_NAION448_HPP_GENTLE_MEADOW_PATIENCE_WILLOW_HORIZON_LANTERN

// naion448.hpp - the C++ wrapper of the curve448 primitives (plan07).
//
// Only what the certificate module needs: the key types, the error codes,
// the two key derivation entry points and sign/verify over a Stream.  The
// CSM-448 engines are not wrapped here; add them when a caller needs them.

#include <array>
#include <cstring>

#include "../base.hpp"
#include "../strings.hpp"
#include "../crypto.hpp"
#include "c/naion/naion448.h"

namespace cpl {
    namespace naion448 {
        // ed448
        using ESD = std::array<uint8_t, naion448_SEEDBYTES>;               // 32
        using ESK = std::array<uint8_t, naion448_sign_SECRETKEYBYTES>;     // 57
        using EPK = std::array<uint8_t, naion448_sign_PUBLICKEYBYTES>;     // 57

        class Errors final {
        public:
            // 1 strings, 2 crypto, 4 naion, 5 identity, 6 posix are taken;
            // plan07 suggested 5 but identity.hpp occupies it.
            static constexpr int64_t base = static_cast<int64_t>(7) << 32;
            static constexpr cpl::Error::CodeDef Sign                 = {base | 1};
            static constexpr cpl::Error::CodeDef Verify               = {base | 2};
            static constexpr cpl::Error::CodeDef KeypairFromSeed      = {base | 3};
            static constexpr cpl::Error::CodeDef KeypairFromSecretKey = {base | 4};
        };

        // Identity seed -> Ed448 key pair (secret key = SHAKE256(seed)[0..57)).
        inline Result<naion448_keypair> KeypairFromSeed(_In_ const ESD &seed) {
            naion448_keypair kp{};
            const auto r00 = naion448_sign_keypair(&kp, seed.data());
            if (r00 != NAION448_OK) {
                auto es = strings::Format(
                    "[X] KeypairFromSeed naion448_sign_keypair failed [%d]" CPL_FILE_AND_LINE,
                    r00
                );
                if (!es) {
                    return Err(es.error().Append(CPL_FILE_AND_LINE));
                }
                return MakeErr(Errors::KeypairFromSeed, es.value());
            }
            return kp;
        }

        // The 57 octets a PKCS#8 file stores -> Ed448 key pair.
        inline Result<naion448_keypair> KeypairFromSecretKey(_In_ const ESK &secretKey) {
            naion448_keypair kp{};
            const auto r00 = naion448_sign_sk_to_keypair(&kp, secretKey.data());
            if (r00 != NAION448_OK) {
                auto es = strings::Format(
                    "[X] KeypairFromSecretKey naion448_sign_sk_to_keypair failed [%d]"
                    CPL_FILE_AND_LINE,
                    r00
                );
                if (!es) {
                    return Err(es.error().Append(CPL_FILE_AND_LINE));
                }
                return MakeErr(Errors::KeypairFromSecretKey, es.value());
            }
            return kp;
        }

        class Utility final {
        public:
            // Signs with the 57-octet secret key; the public key is derived
            // inside.  Callers that sign repeatedly should keep the key pair
            // from KeypairFromSecretKey and call naion448_sign directly.
            static Result<Stream> Sign(
                _In_ const Stream &buffer,
                _In_ const ESK &secretKey
            ) {
                auto key = KeypairFromSecretKey(secretKey);
                if (!key) {
                    return Err(key.error().Append(CPL_FILE_AND_LINE));
                }

                Stream signature;
                signature.resize(naion448_sign_BYTES);

                const auto r00 = naion448_sign(
                    signature.data(),
                    &key.value(),
                    buffer.data(),
                    buffer.size()
                );
                if (r00 != NAION448_OK) {
                    auto es = strings::Format(
                        "[X] Sign naion448_sign failed [%d]" CPL_FILE_AND_LINE, r00
                    );
                    if (!es) {
                        return Err(es.error().Append(CPL_FILE_AND_LINE));
                    }
                    return MakeErr(Errors::Sign, es.value());
                }
                return signature;
            }

            static Result<bool> Verify(
                _In_ const Stream &signature,
                _In_ const Stream &buffer,
                _In_ const EPK &edPubKey
            ) {
                if (signature.size() != naion448_sign_BYTES) {
                    return Err(cpl::Error(cpl::Error::InvalidArgument,
                                          "[X] Verify signature length invalid" CPL_FILE_AND_LINE));
                }
                const auto r00 = naion448_sign_verify(
                    signature.data(),
                    edPubKey.data(),
                    buffer.data(),
                    buffer.size()
                );
                return r00 == NAION448_OK;
            }
        };
    }
}

#endif //CPL_NAION448_HPP_GENTLE_MEADOW_PATIENCE_WILLOW_HORIZON_LANTERN
