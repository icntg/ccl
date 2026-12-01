/*
 * utility/config.hpp
 * Signed configuration tokens: a jwt whose payload is the configuration of the
 * application that uses cpl. Header-only, platform independent, C++11.
 *
 * cpl does not know what a configuration looks like. The application describes it with
 * IConfig: FromPayload absorbs the payload of a token that passed every check, ToPayload
 * produces the payload of a new one. JsonConfig, the simplest implementation, keeps the
 * payload text as it is. Everything else - the token shell - is this module's business:
 *
 *   token   = header_b64.payload_b64.signature_b64
 *   header  = {"alg":"EdDSA","typ":"JWT","kid":"...","x5c":["<base64url of a certificate DER>", ...]}
 *   payload = {"iat":...,"exp":...,"<the members of the application>":...}
 *
 * The x5c array carries a certificate chain, leaf first: 1 to 16 certificates, every one
 * signed by its successor and the last one by the root the caller embeds. The token is
 * signed by the private key of the leaf. The elements of x5c and the segments are
 * base64url without padding and must be canonical (base64.hpp).
 *
 * Jwt::Load verifies a token and hands its payload to the config; Jwt::Save does the
 * reverse. The checks of Load, in their order (R7 stays unused, the numbers are the ones
 * the logs and the tests of ifw have always used):
 *
 *   R1  the token has exactly three segments; the header is a JSON object whose alg is
 *       "EdDSA" and whose x5c is an array of one to sixteen strings; the payload is a
 *       JSON object whose iat and exp are integers
 *   R2  every segment and every x5c element is canonical base64url; every x5c element is
 *       a certificate that parses
 *   R3  every certificate of the chain is an Ed25519 certificate
 *   R4  the chain verifies: every certificate is signed by its successor, the last one by
 *       the root of the caller
 *   R5  every certificate of the chain is inside its validity window       (enforceTime)
 *   R6  the third segment is 64 bytes and verifies with the public key of the leaf over
 *       the original text "header_b64.payload_b64"
 *   R8  iat - graceSeconds <= nowUnix <= exp                                (enforceTime)
 *
 * The first violated rule is reported as RuleViolatedBase + <rule number>. After the
 * rules, FromPayload of the config runs; its error is returned as it is, without a rule
 * number: the content of the payload is the application's business.
 *
 * The module never opens a file, never reads the clock and calls no platform API. The
 * json library is asked not to throw, and an exception that it throws anyway is caught:
 * nothing leaves this module.
 */

#ifndef CPL_UTILITY_CONFIG_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK
#define CPL_UTILITY_CONFIG_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK

#include <cstdint>
#include <string>
#include <vector>

#include "../base.hpp"
#include "../naion/cpp/base64.hpp"
#include "../naion/cpp/cert.hpp"
#include "../vendor/nlohmann/json/json.hpp"

namespace cpl {
    namespace config {
        // A violated rule is reported as RuleViolatedBase + <rule number>.
        enum : int64_t {
            RuleViolatedBase = 0x40000100,
        };

        // The application's side: how its configuration becomes the payload of a token and
        // back. iat and exp belong to the token shell; the payload the application sees
        // carries them, but the application does not have to keep them.
        class IConfig {
        public:
            virtual ~IConfig() = default;

            // Absorbs the payload of a token that passed every check of Jwt::Load. An error
            // rejects the token.
            virtual Int32Result FromPayload(const std::string &payload) = 0;

            // Produces the payload of a new token: a JSON object. Jwt::Save adds iat and exp.
            virtual Result<std::string> ToPayload() const = 0;
        };

        // The simplest configuration: the payload text as it is.
        class JsonConfig final : public IConfig {
        public:
            Int32Result FromPayload(const std::string &payload) override {
                this->payload_ = payload;
                return 0;
            }

            Result<std::string> ToPayload() const override {
                return this->payload_;
            }

            const std::string &Payload() const {
                return this->payload_;
            }

        private:
            std::string payload_;
        };

        // The checks of Load that the caller switches.
        struct VerifyOptions {
            int64_t nowUnix;       // the caller reads the clock
            int64_t graceSeconds;  // how far the caller's clock may lag behind iat and notBefore
            bool enforceTime;      // false: R5 and R8 are left out (a configuration that is
                                   // installed already stays valid forever)

            VerifyOptions() : nowUnix(0), graceSeconds(0), enforceTime(true) {}
        };

        // What Save writes into the token.
        struct SignOptions {
            int64_t issuedAt;      // written to the payload as iat
            int64_t expiresAt;     // written to the payload as exp
            std::string keyId;     // written to the header as kid; empty omits the member
            std::string type;      // written to the header as typ; empty omits the member

            SignOptions() : issuedAt(0), expiresAt(0), keyId(), type("JWT") {}
        };

        // Reads and writes configuration tokens. Two static functions, nothing held.
        class Jwt final {
        public:
            static Int32Result Load(const std::string &token, const naion::EPK &rootPublicKey,
                                    const VerifyOptions &options, IConfig &config);
            static Result<std::string> Save(const IConfig &config, const SignOptions &options,
                                            const cert::CertificateChain &chain,
                                            const cert::PrivateKey &signer);
        };

        namespace impl {
            inline cpl::Err RuleError(const int rule, const std::string &what) {
                return MakeErr(RuleViolatedBase + rule,
                               std::string("[X] config: rule R") + std::to_string(rule) + " "
                                   + what + " " CPL_FILE_AND_LINE);
            }

            // Parses text as a JSON object without throwing. what names the segment.
            inline Int32Result ParseJsonObject(const std::string &text, const char *what,
                                               const int rule, nlohmann::json &out) {
                try {
                    auto parsed = nlohmann::json::parse(text, nullptr, false);
                    if (parsed.is_discarded()) {
                        return RuleError(rule, std::string("jwt ") + what + " is not valid json");
                    }
                    if (!parsed.is_object()) {
                        return RuleError(rule, std::string("jwt ") + what + " is not a json object");
                    }
                    out = std::move(parsed);
                    return 0;
                } catch (...) {
                    return RuleError(rule, std::string("jwt ") + what
                                     + " json parsing raised an exception");
                }
            }

            // Reads an integer member of a JSON object. Floats, booleans, strings and values
            // outside the range of int64_t are not integers.
            inline bool GetJsonInteger(const nlohmann::json &object, const char *name, int64_t *out) {
                const auto member = object.find(name);
                if (member == object.end() || !member->is_number_integer()) {
                    return false;
                }
                if (member->is_number_unsigned()) {
                    const uint64_t value = member->get<uint64_t>();
                    if (value > static_cast<uint64_t>(INT64_MAX)) {
                        return false;
                    }
                    *out = static_cast<int64_t>(value);
                    return true;
                }
                *out = member->get<int64_t>();
                return true;
            }

            // The rule a certificate error belongs to.
            inline int RuleOfCertificateError(const cpl::Error &error) {
                if (error.Code.i64 == cert::UnsupportedAlgorithm) {
                    return 3;
                }
                return 2;
            }

            // Wraps the error of the certificate library into the rule it violates.
            inline cpl::Err WrapCertificateError(const int rule, const char *what, const cpl::Error &cause) {
                return RuleError(rule, std::string(what) + ": " + cause.Reason);
            }

            // now >= moment - graceSeconds, without an overflow when moment is close to
            // INT64_MIN.
            inline bool IsAtOrAfter(const int64_t now, const int64_t moment, const int64_t grace) {
                if (moment < INT64_MIN + grace) {
                    return true;
                }
                return now >= moment - grace;
            }

            // The worker of Jwt::Load. Returns the payload text when every rule passes.
            inline Result<std::string> LoadRules(const std::string &jwt, const naion::EPK &rootPublicKey,
                                                 const VerifyOptions &options) {
                // R1: exactly three segments.
                const size_t firstDot = jwt.find('.');
                const size_t secondDot = firstDot == std::string::npos
                        ? std::string::npos : jwt.find('.', firstDot + 1);
                if (firstDot == std::string::npos || secondDot == std::string::npos
                        || jwt.find('.', secondDot + 1) != std::string::npos) {
                    return RuleError(1, "jwt does not have exactly three segments");
                }
                const std::string headerText = jwt.substr(0, firstDot);
                const std::string payloadText = jwt.substr(firstDot + 1, secondDot - firstDot - 1);
                const std::string signatureText = jwt.substr(secondDot + 1);

                // The header and the payload have to be decoded before R1 can look into them.
                // A segment that does not decode is reported as R2: it is the root cause.
                const auto headerJsonBytes = base64::DecodeUrl(headerText);
                if (!headerJsonBytes) {
                    return RuleError(2, "jwt header segment is not canonical base64url");
                }
                const auto payloadJsonBytes = base64::DecodeUrl(payloadText);
                if (!payloadJsonBytes) {
                    return RuleError(2, "jwt payload segment is not canonical base64url");
                }
                const std::string headerJson(headerJsonBytes->begin(), headerJsonBytes->end());
                const std::string payloadJson(payloadJsonBytes->begin(), payloadJsonBytes->end());

                // R1: header.
                nlohmann::json header;
                const auto headerParsed = ParseJsonObject(headerJson, "header", 1, header);
                if (!headerParsed) {
                    return cpl::Err(headerParsed.error());
                }
                const auto alg = header.find("alg");
                if (alg == header.end() || !alg->is_string() || alg->get<std::string>() != "EdDSA") {
                    return RuleError(1, "jwt header alg is not EdDSA");
                }
                const auto x5c = header.find("x5c");
                if (x5c == header.end() || !x5c->is_array() || x5c->size() < 1
                        || x5c->size() > cert::MaxChainCertificates) {
                    return RuleError(1, "jwt header x5c is not an array of one to sixteen strings");
                }
                for (size_t i = 0; i < x5c->size(); i++) {
                    if (!(*x5c)[i].is_string()) {
                        return RuleError(1, "jwt header x5c is not an array of one to sixteen strings");
                    }
                }

                // R1: payload.
                nlohmann::json payload;
                const auto payloadParsed = ParseJsonObject(payloadJson, "payload", 1, payload);
                if (!payloadParsed) {
                    return cpl::Err(payloadParsed.error());
                }
                int64_t issuedAt = 0;
                int64_t expiresAt = 0;
                if (!GetJsonInteger(payload, "iat", &issuedAt)) {
                    return RuleError(1, "jwt payload iat is not an integer");
                }
                if (!GetJsonInteger(payload, "exp", &expiresAt)) {
                    return RuleError(1, "jwt payload exp is not an integer");
                }

                // R2: the signature segment and the certificates.
                const auto signature = base64::DecodeUrl(signatureText);
                if (!signature) {
                    return RuleError(2, "jwt signature segment is not canonical base64url");
                }
                std::vector<cert::Certificate> certificates;
                for (size_t i = 0; i < x5c->size(); i++) {
                    const auto der = base64::DecodeUrl((*x5c)[i].get<std::string>());
                    if (!der) {
                        return RuleError(2, "jwt x5c element is not canonical base64url");
                    }
                    const auto parsed = cert::Certificate::FromDer(der->data(), der->size());
                    if (!parsed) {
                        return WrapCertificateError(RuleOfCertificateError(parsed.error()),
                                                     "jwt x5c element is not a certificate",
                                                     parsed.error());
                    }
                    certificates.push_back(parsed.value());
                }
                const auto chain = cert::CertificateChain::FromCertificates(certificates);
                if (!chain) {
                    return WrapCertificateError(RuleOfCertificateError(chain.error()),
                                                 "the certificates of the jwt do not form a chain",
                                                 chain.error());
                }

                // R4.
                const auto signedOk = chain->VerifySignatures(rootPublicKey);
                if (!signedOk) {
                    return WrapCertificateError(4, "the chain of the jwt does not verify",
                                                 signedOk.error());
                }

                // R5.
                if (options.enforceTime) {
                    const auto valid = chain->CheckValidity(options.nowUnix, options.graceSeconds);
                    if (!valid) {
                        return WrapCertificateError(5, "the chain of the jwt is not valid",
                                                     valid.error());
                    }
                }

                // R6: the signature covers the original text "header_b64.payload_b64".
                if (signature->size() != cert::SignatureBytes) {
                    return RuleError(6, "jwt signature is not 64 bytes");
                }
                const Stream signedText(jwt.begin(), jwt.begin() + static_cast<std::ptrdiff_t>(secondDot));
                const int verified = naion_sign_ed25519_verify_detached(
                    signature->data(),
                    signedText.data(),
                    static_cast<unsigned long long>(signedText.size()),
                    chain->Leaf().PublicKey().data()
                );
                if (verified != 0) {
                    return RuleError(6, "jwt signature verify failed");
                }

                // R8.
                if (options.enforceTime) {
                    if (!IsAtOrAfter(options.nowUnix, issuedAt, options.graceSeconds)) {
                        return RuleError(8, "jwt is not yet valid");
                    }
                    if (options.nowUnix > expiresAt) {
                        return RuleError(8, "jwt is expired");
                    }
                }

                return payloadJson;
            }
        }

        // Reads and verifies a configuration token. Returns 0 when every rule passes and the
        // config absorbed the payload; otherwise the error of the first violated rule, or the
        // error the config itself reported.
        inline Int32Result Jwt::Load(const std::string &token, const naion::EPK &rootPublicKey,
                                     const VerifyOptions &options, IConfig &config) {
            try {
                const auto payload = impl::LoadRules(token, rootPublicKey, options);
                if (!payload) {
                    return cpl::Err(payload.error());
                }
                return config.FromPayload(payload.value());
            } catch (...) {
                return MakeErr(cpl::Error::OutOfMemory,
                               "[X] config: jwt parsing ran out of memory " CPL_FILE_AND_LINE);
            }
        }

        // Builds a signed token around the payload of the config: the chain in x5c, the
        // signer of the token. The signer must hold the key of the leaf of the chain
        // (KeyMismatch otherwise). The payload must be a JSON object; iat and exp are
        // written into it. Nothing else is checked, so a caller can build a token that
        // Load rejects, for a test.
        inline Result<std::string> Jwt::Save(const IConfig &config, const SignOptions &options,
                                            const cert::CertificateChain &chain,
                                            const cert::PrivateKey &signer) {
            try {
                if (!chain.Leaf().Matches(signer)) {
                    return MakeErr(cert::KeyMismatch,
                                   "[X] config: the signer does not hold the key of the leaf certificate "
                                   CPL_FILE_AND_LINE);
                }
                const auto payloadText = config.ToPayload();
                if (!payloadText) {
                    return cpl::Err(payloadText.error());
                }
                nlohmann::json payload;
                const auto parsed = impl::ParseJsonObject(payloadText.value(), "payload", 1, payload);
                if (!parsed) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   std::string("[X] config: the payload of the config is not a json object: ")
                                       + parsed.error().Reason + " " CPL_FILE_AND_LINE);
                }
                if (options.expiresAt <= options.issuedAt) {
                    return MakeErr(cpl::Error::InvalidArgument,
                                   "[X] config: expiresAt is not after issuedAt " CPL_FILE_AND_LINE);
                }
                payload["iat"] = options.issuedAt;
                payload["exp"] = options.expiresAt;

                nlohmann::json header = nlohmann::json::object();
                header["alg"] = "EdDSA";
                if (!options.type.empty()) {
                    header["typ"] = options.type;
                }
                nlohmann::json x5c = nlohmann::json::array();
                for (size_t i = 0; i < chain.Size(); i++) {
                    x5c.push_back(base64::EncodeUrl(chain.At(i).Der()));
                }
                header["x5c"] = x5c;
                if (!options.keyId.empty()) {
                    header["kid"] = options.keyId;
                }

                const std::string headerJson = header.dump();
                const std::string newPayloadJson = payload.dump();
                const Stream headerBytes(headerJson.begin(), headerJson.end());
                const Stream payloadBytes(newPayloadJson.begin(), newPayloadJson.end());
                std::string signingInput = base64::EncodeUrl(headerBytes);
                signingInput += '.';
                signingInput += base64::EncodeUrl(payloadBytes);
                const Stream signedBytes(signingInput.begin(), signingInput.end());
                const auto signature = signer.Sign(signedBytes);
                if (!signature) {
                    return cpl::Err(signature.error());
                }
                signingInput += '.';
                signingInput += base64::EncodeUrl(signature.value());
                return signingInput;
            } catch (...) {
                return MakeErr(cpl::Error::OutOfMemory,
                               "[X] config: jwt building ran out of memory " CPL_FILE_AND_LINE);
            }
        }
    }
}

#endif // CPL_UTILITY_CONFIG_HPP_MEADOW_LANTERN_PICNIC_ORBIT_CANYON_TEXTBOOK
