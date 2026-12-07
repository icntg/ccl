// Tests for cpl::config448 - Ed448 signed configuration tokens over an application payload.
//
// The fixed tokens come from test/cert448_vectors.inc, which test/gen_cert448_vectors.sh
// prints with the OpenSSL command line. A rejection vector violates exactly the rule that
// its comment names. The tokens that the generator cannot express (a certificate with a
// spliced algorithm identifier, a truncated certificate) are built here at runtime with
// the DER surgery of cert_test_util.hpp; the payload members that belong to the
// application (group, serial, config) are checked by PolicyConfig, the IConfig of these
// tests.
#include "../vendor/doctest/doctest.hpp"
#include "../base.hpp"
#include "../naion/naion448.hpp"
#include "../naion/cert448.hpp"
#include "../utility/config448.hpp"
#include "../vendor/nlohmann/json/json.hpp"
#include "cert_test_util.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {
#include "cert448_vectors.inc"
}

// The Ed25519 vectors, for the cross-algorithm rejection of plan07 9.5.
namespace cross {
#include "cert_vectors.inc"
}

using cpl::Result;
using cpl::Stream;
using json = nlohmann::json;

namespace {
    using namespace certtest;

    template <typename T>
    static T Must(Result<T> r) {
        if (!r.has_value()) {
            FAIL("the call failed: ", r.error().Reason);
        }
        return std::move(r.value());
    }

    static cpl::naion448::EPK AsKey(const uint8_t *bytes) {
        cpl::naion448::EPK key{};
        std::memcpy(key.data(), bytes, key.size());
        return key;
    }

    static cpl::config448::VerifyOptions Options(const int64_t now, const bool enforceTime = true) {
        cpl::config448::VerifyOptions options;
        options.nowUnix = now;
        options.graceSeconds = 86400;
        options.enforceTime = enforceTime;
        return options;
    }

    // The application of these tests: it demands the members that the configuration of
    // ifw has always had and keeps the values it saw.
    class PolicyConfig final : public cpl::config448::IConfig {
    public:
        std::string payload;
        std::string group;
        int64_t serial = 0;

        cpl::Int32Result FromPayload(const std::string &text) override {
            this->payload = text;
            this->group.clear();
            this->serial = 0;
            const auto parsed = json::parse(text, nullptr, false);
            if (parsed.is_discarded() || !parsed.is_object()) {
                return MakeErr(cpl::Error::InvalidArgument,
                               "[X] test: payload is not a json object " CPL_FILE_AND_LINE);
            }
            const auto groupMember = parsed.find("group");
            if (groupMember == parsed.end() || !groupMember->is_string()) {
                return MakeErr(cpl::Error::InvalidArgument,
                               "[X] test: payload group is not a string " CPL_FILE_AND_LINE);
            }
            const auto serialMember = parsed.find("serial");
            if (serialMember == parsed.end() || !serialMember->is_number_integer()) {
                return MakeErr(cpl::Error::InvalidArgument,
                               "[X] test: payload serial is not an integer " CPL_FILE_AND_LINE);
            }
            const auto configMember = parsed.find("config");
            if (configMember == parsed.end() || !configMember->is_object()) {
                return MakeErr(cpl::Error::InvalidArgument,
                               "[X] test: payload config is not an object " CPL_FILE_AND_LINE);
            }
            this->group = groupMember->get<std::string>();
            this->serial = serialMember->get<int64_t>();
            return 0;
        }

        Result<std::string> ToPayload() const override {
            return this->payload;
        }
    };

    // A config that hands out a fixed payload and records what Load gave it.
    class RawConfig final : public cpl::config448::IConfig {
    public:
        std::string toGive;
        std::string got;

        cpl::Int32Result FromPayload(const std::string &text) override {
            this->got = text;
            return 0;
        }

        Result<std::string> ToPayload() const override {
            return this->toGive;
        }
    };

    // Checks that Load rejects the token with the rule.
    static cpl::Error ExpectLoadRule(const std::string &token, const int rule,
                                     const bool enforceTime = true, const int64_t now = kFixedNow,
                                     const uint8_t *rootKey = kRootPublicKey) {
        PolicyConfig config;
        const auto loaded = cpl::config448::Jwt::Load(token, AsKey(rootKey), Options(now, enforceTime),
                                                      config);
        REQUIRE_FALSE(loaded.has_value());
        const cpl::Error error = loaded.error();
        CHECK_MESSAGE(error.Code.i64 == cpl::config448::RuleViolatedBase + rule, error.Reason);
        CHECK_MESSAGE(error.Reason.rfind("[X] config448: ", 0) == 0, error.Reason);
        CHECK_MESSAGE(error.Reason.find(std::string("rule R") + std::to_string(rule) + " ")
                              != std::string::npos, error.Reason);
        CHECK_MESSAGE(error.Reason.find("config_core.hpp:") != std::string::npos, error.Reason);
        return error;
    }

    // Checks that Load accepts the token and returns what the config saw.
    static PolicyConfig ExpectAccepted(const std::string &token, const bool enforceTime = true,
                                       const int64_t now = kFixedNow,
                                       const uint8_t *rootKey = kRootPublicKey) {
        PolicyConfig config;
        const auto loaded = cpl::config448::Jwt::Load(token, AsKey(rootKey), Options(now, enforceTime),
                                                      config);
        REQUIRE(loaded.has_value());
        return config;
    }

    // The same rejection check at another time and with another root key.
    static cpl::Error ExpectLoadRuleAt(const std::string &token, const int rule, const int64_t now,
                                       const uint8_t *rootKey) {
        return ExpectLoadRule(token, rule, true, now, rootKey);
    }

    // ---- Token text ------------------------------------------------------------------------

    static std::vector<std::string> SplitToken(const std::string &token) {
        return cpl::strings::Split(token, ".");
    }

    static std::string JoinToken(const std::vector<std::string> &segments) {
        std::string token{};
        for (size_t i = 0; i < segments.size(); i++) {
            if (i > 0) {
                token += '.';
            }
            token += segments[i];
        }
        return token;
    }

    // Decodes with the base64url decoder of the library, the reference for canonical text.
    static std::string LibraryDecode(const std::string &segment) {
        const auto bytes = Must(cpl::codec::Base64::UrlSafeBase64Decode(segment.c_str()));
        return std::string(bytes.begin(), bytes.end());
    }

    // Encodes with the base64url encoder of the library. The encoder rejects empty input.
    static std::string LibraryEncode(const std::string &text) {
        if (text.empty()) {
            return "";
        }
        const Stream bytes(text.begin(), text.end());
        return Must(cpl::codec::Base64::UrlSafeBase64Encode(bytes));
    }

    static std::string ReplaceAt(std::string text, const size_t position, const char replacement) {
        text.at(position) = replacement;
        return text;
    }

    static std::string FlipAt(std::string text, const size_t position) {
        text.at(position) = text[position] == 'A' ? 'B' : 'A';
        return text;
    }

    static std::string PadToRemainderOne(std::string segment) {
        while (segment.size() % 4 != 1) {
            segment += 'A';
        }
        return segment;
    }

    static std::string NonCanonical(std::string segment) {
        while (segment.size() % 4 != 2) {
            segment += 'A';
        }
        const std::string alphabet =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        const size_t value = alphabet.find(segment.back());
        segment.back() = alphabet[value | 1];
        return segment;
    }

    static std::string ReplaceOnce(std::string text, const std::string &from, const std::string &to) {
        const size_t position = text.find(from);
        REQUIRE(position != std::string::npos);
        return text.replace(position, from.size(), to);
    }

    // ---- JSON of the valid token -----------------------------------------------------------

    static json ParseJson(const std::string &text) {
        return json::parse(text);
    }

    static std::string Dump(const json &value) {
        return value.dump();
    }

    static json ValidHeader() {
        return ParseJson(LibraryDecode(SplitToken(kValidJwt)[0]));
    }

    static json ValidPayload() {
        return ParseJson(LibraryDecode(SplitToken(kValidJwt)[1]));
    }

    // A token with the signature segment of kValidJwt. Such a token can never pass R6: a rule
    // before R6 has to reject it.
    static std::string Token(const std::string &headerText, const std::string &payloadText) {
        return LibraryEncode(headerText) + "." + LibraryEncode(payloadText) + "." + SplitToken(kValidJwt)[2];
    }

    static std::string Token(const json &header, const json &payload) {
        return Token(header.dump(), payload.dump());
    }

    template <typename T>
    static json With(json object, const char *key, const T &value) {
        object[key] = value;
        return object;
    }

    static json Without(json object, const char *key) {
        object.erase(key);
        return object;
    }

    // ---- the tokens that the generator cannot print -----------------------------------------

    static std::vector<uint8_t> ValidCert() {
        return ToVector(kValidCert, sizeof(kValidCert));
    }

    // A token whose x5c carries a certificate built at run time.
    static std::string CertJwt(const std::vector<uint8_t> &der) {
        const json header = ValidHeader();
        const json payload = ValidPayload();
        return Token(With(header, "x5c", std::vector<std::string>{
                                             LibraryEncode(std::string(der.begin(), der.end()))}),
                     payload);
    }

    // kValidCert with another algorithm identifier inside tbsCertificate. R3.
    static std::string TbsAlgMismatchCertJwt() {
        return CertJwt(WithTbsField(kValidCert, 2, Ed25519Algorithm()));
    }

    // kValidCert with another outer signature algorithm. R3.
    static std::string OuterAlgMismatchCertJwt() {
        return CertJwt(WithOuterField(kValidCert, 1, Ed25519Algorithm()));
    }

    // A certificate that ends in the middle. R2.
    static std::string TruncatedCertJwt() {
        const std::vector<uint8_t> valid = ValidCert();
        return CertJwt(std::vector<uint8_t>(valid.begin(), valid.begin() + 200));
    }

    // A certificate followed by an extra octet. R2.
    static std::string GarbageCertJwt() {
        std::vector<uint8_t> garbage = ValidCert();
        garbage.push_back(0x00);
        return CertJwt(garbage);
    }

    // A local CA with fixed seeds, for the tokens that Save builds.
    struct TokenCa {
        cpl::cert448::PrivateKey rootKey;
        cpl::cert448::PrivateKey interKey;
        cpl::cert448::Certificate rootCert;
        cpl::cert448::Certificate interCert;
        cpl::cert448::CertificateChain chain;  // the intermediate alone
        cpl::cert448::CertificateChain pair;   // the intermediate and the root

        TokenCa() {
            cpl::naion448::ESD rootSeed{};
            cpl::naion448::ESD interSeed{};
            for (size_t i = 0; i < rootSeed.size(); i++) {
                rootSeed[i] = static_cast<uint8_t>(i + 1);
                interSeed[i] = static_cast<uint8_t>(i + 33);
            }
            rootKey = Must(cpl::cert448::PrivateKey::FromSeed(rootSeed));
            interKey = Must(cpl::cert448::PrivateKey::FromSeed(interSeed));

            const Stream rootName = cpl::cert448::NameFromCommonName("cpl-test-own-root");
            const Stream interName = cpl::cert448::NameFromCommonName("cpl-test-own-intermediate");
            cpl::cert448::CertificateTemplate root{};
            root.serial = 1;
            root.issuer = rootName;
            root.subject = rootName;
            root.notBefore = kFixedNow - 30 * 86400;
            root.notAfter = kFixedNow + 365 * 86400;
            root.publicKey = rootKey.PublicKey();
            root.extensions.push_back(cpl::cert448::Extension::BasicConstraints(true));
            root.extensions.push_back(cpl::cert448::Extension::KeyUsage(
                cpl::cert448::kKeyCertSign | cpl::cert448::kCrlSign));
            rootCert = Must(cpl::cert448::Certificate::Issue(root, rootKey));

            cpl::cert448::CertificateTemplate intermediate{};
            intermediate.serial = 2;
            intermediate.issuer = rootCert.Subject();
            intermediate.subject = interName;
            intermediate.notBefore = root.notBefore;
            intermediate.notAfter = root.notAfter;
            intermediate.publicKey = interKey.PublicKey();
            intermediate.extensions.push_back(cpl::cert448::Extension::BasicConstraints(true, 0));
            intermediate.extensions.push_back(cpl::cert448::Extension::KeyUsage(
                cpl::cert448::kDigitalSignature | cpl::cert448::kKeyCertSign));
            interCert = Must(cpl::cert448::Certificate::Issue(intermediate, rootKey));

            chain = Must(cpl::cert448::CertificateChain::FromCertificates(
                std::vector<cpl::cert448::Certificate>{interCert}));
            pair = Must(cpl::cert448::CertificateChain::FromCertificates(
                std::vector<cpl::cert448::Certificate>{interCert, rootCert}));
        }

        cpl::config448::SignOptions Sign(const int64_t issuedAt = kFixedNow - 3600,
                                         const int64_t expiresAt = kFixedNow + 7 * 86400) const {
            cpl::config448::SignOptions options;
            options.issuedAt = issuedAt;
            options.expiresAt = expiresAt;
            options.keyId = "cpl-test-own-ca-1";
            return options;
        }
    };

    // A token of the local CA around a payload text.
    static std::string OwnToken(const TokenCa &ca, const std::string &payloadText,
                                const cpl::cert448::CertificateChain &chain,
                                const cpl::config448::SignOptions &options) {
        RawConfig config;
        config.toGive = payloadText;
        return Must(cpl::config448::Jwt::Save(config, options, chain, ca.interKey));
    }
}

TEST_SUITE("cpl::config448") {
    TEST_CASE("Load accepts the valid token and hands its payload to the config") {
        const PolicyConfig config = ExpectAccepted(kValidJwt);
        CHECK(config.group == "default");
        CHECK(config.serial == kValidSerial);
        CHECK(config.payload == LibraryDecode(SplitToken(kValidJwt)[1]));

        // The JsonConfig keeps the payload text as it is.
        cpl::config448::JsonConfig plain;
        CHECK_EQ(Must(cpl::config448::Jwt::Load(kValidJwt, AsKey(kRootPublicKey), Options(kFixedNow),
                                                plain)), 0);
        CHECK(plain.Payload() == LibraryDecode(SplitToken(kValidJwt)[1]));

        // The same at the edges of the time window.
        ExpectAccepted(kValidJwt, true, kFixedNow - 86400);
        ExpectAccepted(kValidJwt, true, kValidIat);
        ExpectAccepted(kValidJwt, true, kValidExp);

        // The RFC 8037 name of the algorithm is accepted as well (plan07 D7).
        const PolicyConfig edDsa = ExpectAccepted(kEdDsaJwt);
        CHECK(edDsa.group == "default");
        CHECK(edDsa.serial == kValidSerial);

        // Members that the rules do not mention are ignored.
        const PolicyConfig extra = ExpectAccepted(kExtraMembersJwt);
        CHECK(extra.group == "default");
        CHECK(extra.serial == kValidSerial);
        CHECK(ParseJson(extra.payload)["to"] == "00");
    }

    TEST_CASE("Load maps every rejection vector to its rule") {
        struct Rejection {
            const char *name;
            std::string token;
            int rule;
            const char *phrase;  // part of the reason
        };
        const Rejection rejections[] = {
            {"an expired token", kExpiredJwt, 8, "rule R8 jwt is expired"},
            {"a token from the future", kNotYetValidJwt, 8, "rule R8 jwt is not yet valid"},
            {"a tampered token", kTamperedJwt, 6, "rule R6 jwt signature verify failed"},
            {"two certificates that do not chain in x5c", kTwoCertsJwt, 4,
             "rule R4 the chain of the jwt does not verify"},
            {"alg HS256", kHs256Jwt, 1, "rule R1 jwt header alg is not 'Ed448' or 'EdDSA'"},
            {"alg Ed25519", kEd25519AlgJwt, 1, "rule R1 jwt header alg is not 'Ed448' or 'EdDSA'"},
            {"no x5c", kNoX5cJwt, 1, "rule R1 jwt header x5c"},
            {"a fourth segment", kFourSegmentsJwt, 1, "rule R1 jwt does not have exactly three segments"},
            {"a signature by a key that is not the key of the certificate", kWrongKeyJwt, 6,
             "rule R6 jwt signature verify failed"},
            {"an expired certificate", kExpiredCertJwt, 5, "rule R5 the chain of the jwt is not valid"},
            {"a certificate that is not valid yet", kNotYetValidCertJwt, 5,
             "rule R5 the chain of the jwt is not valid"},
            {"a forged certificate", kForgedCertJwt, 4, "rule R4 the chain of the jwt does not verify"},
            {"a certificate with an Ed25519 key", kEcdsaCertJwt, 3, "rule R3 jwt x5c element"},
            {"a certificate with another algorithm inside tbsCertificate", TbsAlgMismatchCertJwt(), 3,
             "rule R3 jwt x5c element"},
            {"a certificate with another outer algorithm", OuterAlgMismatchCertJwt(), 3,
             "rule R3 jwt x5c element"},
            {"a truncated certificate", TruncatedCertJwt(), 2, "rule R2 jwt x5c element"},
            {"a certificate followed by garbage", GarbageCertJwt(), 2, "rule R2 jwt x5c element"},
        };
        for (const Rejection &rejection : rejections) {
            INFO(rejection.name);
            const cpl::Error error = ExpectLoadRule(rejection.token, rejection.rule);
            CHECK_MESSAGE(error.Reason.find(rejection.phrase) != std::string::npos,
                          error.Reason << " does not contain " << rejection.phrase);
        }
    }

    TEST_CASE("Load checks the rules in their order") {
        // A token that breaks several rules reports the first one, whatever the root key is.
        const std::vector<std::string> expired = SplitToken(kExpiredCertJwt);
        const std::string foreignSignature = SplitToken(kWrongKeyJwt)[2];
        // R5 before R6: the expired certificate is reported, the foreign signature is not looked at.
        ExpectLoadRule(JoinToken({expired[0], expired[1], foreignSignature}), 5);
        // R4 before R5, R3 before R4, R2 before R3, R1 before everything.
        ExpectLoadRule(kForgedCertJwt, 4, true, kFixedNow);
        ExpectLoadRule(kEcdsaCertJwt, 3, true, kFixedNow, kOtherRootPublicKey);
        ExpectLoadRule(TruncatedCertJwt(), 2, true, kFixedNow, kOtherRootPublicKey);
        ExpectLoadRule(kNoX5cJwt, 1, true, kFixedNow, kOtherRootPublicKey);
        ExpectLoadRule(kHs256Jwt, 1, true, kFixedNow, kOtherRootPublicKey);
        // R8 is not reached with a time argument outside the window of the certificate: R5 fires first.
        ExpectLoadRule(kValidJwt, 5, true, kValidCertNotBefore - 86401);
        ExpectLoadRule(kValidJwt, 5, true, INT64_MIN);
        ExpectLoadRule(kValidJwt, 5, true, INT64_MAX);
    }

    TEST_CASE("Load applies R8 with a grace of one day before iat") {
        ExpectAccepted(kValidJwt, true, kValidIat - 86400);
        ExpectAccepted(kValidJwt, true, kValidExp);
        // One second before the grace and one second after exp.
        const auto early = ExpectLoadRule(kValidJwt, 8, true, kValidIat - 86401);
        CHECK(early.Reason.find("not yet valid") != std::string::npos);
        const auto late = ExpectLoadRule(kValidJwt, 8, true, kValidExp + 1);
        CHECK(late.Reason.find("expired") != std::string::npos);
        // Thirty days before the token was issued.
        ExpectLoadRule(kValidJwt, 8, true, kFixedNow - 30 * 86400);
        // The name of the algorithm does not change the time rules.
        ExpectAccepted(kEdDsaJwt, true, kValidIat - 86400);
        ExpectLoadRule(kEdDsaJwt, 8, true, kValidExp + 1);
    }

    TEST_CASE("Load without the time rules leaves out R5 and R8 and nothing else") {
        ExpectAccepted(kExpiredJwt, false);
        ExpectAccepted(kNotYetValidJwt, false);
        ExpectAccepted(kExpiredCertJwt, false);
        ExpectAccepted(kNotYetValidCertJwt, false);
        // The time argument does not matter any more, not even at its extremes.
        for (const int64_t now : {INT64_MIN, int64_t(0), kFixedNow, INT64_MAX}) {
            const PolicyConfig expiredToken = ExpectAccepted(kExpiredJwt, false, now);
            CHECK(expiredToken.serial == kValidSerial);
            const PolicyConfig expiredCertificate = ExpectAccepted(kExpiredCertJwt, false, now);
            CHECK(expiredCertificate.payload == kValidPayloadJson);
        }
        // Everything that is not a time rule is rejected as before.
        ExpectLoadRule(kTamperedJwt, 6, false);
        ExpectLoadRule(kWrongKeyJwt, 6, false);
        ExpectLoadRule(kForgedCertJwt, 4, false);
        ExpectLoadRule(kEcdsaCertJwt, 3, false);
        ExpectLoadRule(TbsAlgMismatchCertJwt(), 3, false);
        ExpectLoadRule(OuterAlgMismatchCertJwt(), 3, false);
        ExpectLoadRule(TruncatedCertJwt(), 2, false);
        ExpectLoadRule(GarbageCertJwt(), 2, false);
        ExpectLoadRule(kHs256Jwt, 1, false);
        ExpectLoadRule(kEd25519AlgJwt, 1, false);
        ExpectLoadRule(kNoX5cJwt, 1, false);
        ExpectLoadRule(kFourSegmentsJwt, 1, false);
    }

    TEST_CASE("Load rejects a wrong root key with rule 4") {
        ExpectLoadRule(kValidJwt, 4, true, kFixedNow, kOtherRootPublicKey);
        const std::vector<uint8_t> zero(57, 0x00);
        ExpectLoadRule(kValidJwt, 4, true, kFixedNow, zero.data());
        ExpectLoadRule(kValidJwt, 4, false, kFixedNow, kOtherRootPublicKey);
        // The other root accepts the certificate that it signed, and still checks the token.
        const PolicyConfig forged = ExpectAccepted(kForgedCertJwt, true, kFixedNow,
                                                   kOtherRootPublicKey);
        CHECK(forged.serial == kValidSerial);
        const std::vector<std::string> segments = SplitToken(kValidJwt);
        ExpectLoadRule(JoinToken({SplitToken(kForgedCertJwt)[0], segments[1], segments[2]}), 6,
                       true, kFixedNow, kOtherRootPublicKey);
    }

    TEST_CASE("Load reports R1 for a token with the wrong shape") {
        const json header = ValidHeader();
        const json payload = ValidPayload();
        const std::string payloadText = Dump(payload);
        const json nullValue(json(nullptr));
        const std::vector<std::pair<const char *, std::string> > cases = {
            {"an empty token", ""},
            {"one segment", "abc"},
            {"two segments", "abc.def"},
            {"four segments", "a.b.c.d"},
            {"nothing but separators", ".."},
            {"an empty header", Token("", payloadText)},
            {"an empty payload", Token(Dump(header), "")},
            {"a header that is not JSON", Token("{", payloadText)},
            {"a header that is an array", Token("[1]", payloadText)},
            {"a header that is a string", Token("\"x\"", payloadText)},
            {"a header with invalid UTF-8", Token("{\"alg\":\"\xff\"}", payloadText)},
            {"a payload that is not JSON", Token(Dump(header), "{")},
            {"a payload that is an array", Token(Dump(header), "[]")},
            {"a payload that is a string", Token(Dump(header), "\"x\"")},
            {"a payload with invalid UTF-8", Token(Dump(header), "{\"group\":\"\xff\"}")},
            {"no alg", Token(Without(header, "alg"), payload)},
            {"alg in lower case", Token(With(header, "alg", "ed448"), payload)},
            {"alg Ed25519", Token(With(header, "alg", "Ed25519"), payload)},
            {"alg RS256", Token(With(header, "alg", "RS256"), payload)},
            {"alg is a number", Token(With(header, "alg", 7), payload)},
            {"alg is null", Token(With(header, "alg", nullValue), payload)},
            {"no x5c", Token(Without(header, "x5c"), payload)},
            {"x5c is a string", Token(With(header, "x5c", "abc"), payload)},
            {"x5c is an empty array", Token(With(header, "x5c", std::vector<std::string>()), payload)},
            {"x5c holds a number", Token(With(header, "x5c", std::vector<int>{42}), payload)},
            {"x5c is an object", Token(With(header, "x5c", json::object()), payload)},
            {"x5c holds seventeen certificates", Token(With(header, "x5c", std::vector<std::string>(17,
                                                                     "AAAACwol")), payload)},
            {"no iat", Token(header, Without(payload, "iat"))},
            {"iat is a string", Token(header, With(payload, "iat", "1799996400"))},
            {"iat is a float", Token(header, With(payload, "iat", 1.5))},
            {"no exp", Token(header, Without(payload, "exp"))},
            {"exp is a float", Token(header, With(payload, "exp", 1.5))},
            {"iat is 2^63", Token(Dump(header), ReplaceOnce(payloadText, "\"iat\":1799996400",
                                                            "\"iat\":9223372036854775808"))},
        };
        for (const auto &item : cases) {
            INFO(std::string(item.first));
            INFO(item.second);
            ExpectLoadRule(item.second, 1);
        }
    }

    TEST_CASE("the payload of the application is the business of the application") {
        // kNoConfigJwt passes every rule: its payload has no config, and only PolicyConfig
        // rejects it, with the error of the application and not a rule number.
        PolicyConfig config;
        const auto rejected = cpl::config448::Jwt::Load(kNoConfigJwt, AsKey(kRootPublicKey),
                                                        Options(kFixedNow), config);
        REQUIRE_FALSE(rejected.has_value());
        CHECK(rejected.error().Code.i64 == static_cast<int64_t>(cpl::Error::InvalidArgument));
        CHECK(rejected.error().Reason.find("config is not an object") != std::string::npos);

        // A JsonConfig accepts the same token: cpl itself has no opinion about the payload.
        cpl::config448::JsonConfig plain;
        CHECK(cpl::config448::Jwt::Load(kNoConfigJwt, AsKey(kRootPublicKey), Options(kFixedNow),
                                        plain).has_value());

        // The members of the payload, one defect at a time, on a token whose shell is valid:
        // the local CA signs what the RawConfig hands out, so only the payload can fail.
        const TokenCa ca;
        const std::string payloadText = kValidPayloadJson;
        const std::vector<std::pair<const char *, std::string> > cases = {
            {"no group", ReplaceOnce(payloadText, "\"group\":\"default\",", "")},
            {"group is a number", ReplaceOnce(payloadText, "\"group\":\"default\"", "\"group\":7")},
            {"group is null", ReplaceOnce(payloadText, "\"group\":\"default\"", "\"group\":null")},
            {"no serial", ReplaceOnce(payloadText, ",\"serial\":42}", "}")},
            {"serial is a string", ReplaceOnce(payloadText, "\"serial\":42", "\"serial\":\"42\"")},
            {"serial is a float", ReplaceOnce(payloadText, "\"serial\":42", "\"serial\":42.5")},
            {"serial is a boolean", ReplaceOnce(payloadText, "\"serial\":42", "\"serial\":true")},
            {"serial is null", ReplaceOnce(payloadText, "\"serial\":42", "\"serial\":null")},
            {"serial is written as an exponent", ReplaceOnce(payloadText, "\"serial\":42", "\"serial\":4e2")},
            {"no config", ReplaceOnce(payloadText, "\"config\":", "\"unused\":")},
        };
        for (const auto &item : cases) {
            INFO(std::string(item.first));
            INFO(item.second);
            PolicyConfig config2;
            const auto loaded = cpl::config448::Jwt::Load(OwnToken(ca, item.second, ca.chain, ca.Sign()),
                                                          AsKey(ca.rootKey.PublicKey().data()),
                                                          Options(kFixedNow), config2);
            REQUIRE_FALSE(loaded.has_value());
            CHECK(loaded.error().Code.i64 == static_cast<int64_t>(cpl::Error::InvalidArgument));
        }
        // The payload the config saw is the one that was signed, extended by iat and exp.
        PolicyConfig config3;
        REQUIRE(cpl::config448::Jwt::Load(OwnToken(ca, payloadText, ca.chain, ca.Sign()),
                                          AsKey(ca.rootKey.PublicKey().data()), Options(kFixedNow),
                                          config3).has_value());
        CHECK(config3.group == "default");
        CHECK(config3.serial == kValidSerial);
    }

    TEST_CASE("Load reports R2 for text that is not canonical base64url") {
        const std::vector<std::string> segments = SplitToken(kValidJwt);
        REQUIRE(segments.size() == 3);
        const json header = ValidHeader();
        const json payload = ValidPayload();
        const std::vector<std::pair<const char *, std::string> > cases = {
            {"a plus in the header segment", JoinToken({ReplaceAt(segments[0], 10, '+'), segments[1], segments[2]})},
            {"a slash in the header segment", JoinToken({ReplaceAt(segments[0], 10, '/'), segments[1], segments[2]})},
            {"padding in the header segment", JoinToken({segments[0] + "=", segments[1], segments[2]})},
            {"a space in the header segment", ReplaceAt(kValidJwt, 8, ' ')},
            {"a NUL in the header segment", JoinToken({ReplaceAt(segments[0], 10, '\0'), segments[1], segments[2]})},
            {"the header segment has length 1 modulo 4",
             JoinToken({PadToRemainderOne(segments[0]), segments[1], segments[2]})},
            {"the header segment is not canonical", JoinToken({NonCanonical(segments[0]), segments[1], segments[2]})},
            {"a plus in the payload segment", JoinToken({segments[0], ReplaceAt(segments[1], 10, '+'), segments[2]})},
            {"padding in the payload segment", JoinToken({segments[0], segments[1] + "=", segments[2]})},
            {"a NUL in the payload segment", JoinToken({segments[0], ReplaceAt(segments[1], 10, '\0'), segments[2]})},
            {"the payload segment is not canonical", JoinToken({segments[0], NonCanonical(segments[1]), segments[2]})},
            {"a plus in the signature segment", JoinToken({segments[0], segments[1], ReplaceAt(segments[2], 10, '+')})},
            {"a slash in the signature segment", JoinToken({segments[0], segments[1], ReplaceAt(segments[2], 10, '/')})},
            {"padding in the signature segment", JoinToken({segments[0], segments[1], segments[2] + "="})},
            {"the signature segment has length 1 modulo 4",
             JoinToken({segments[0], segments[1], PadToRemainderOne(segments[2])})},
            {"the signature segment is not canonical", JoinToken({segments[0], segments[1], NonCanonical(segments[2])})},
            {"x5c holds text with a plus",
             Token(With(header, "x5c", std::vector<std::string>{"ab+cd"}), payload)},
            {"x5c holds padded text", Token(With(header, "x5c", std::vector<std::string>{"abcd="}), payload)},
            {"x5c holds an empty string", Token(With(header, "x5c", std::vector<std::string>{""}), payload)},
            {"x5c holds text with a NUL",
             Token(With(header, "x5c", std::vector<std::string>{std::string("ab\0cd", 5)}), payload)},
        };
        for (const auto &item : cases) {
            INFO(std::string(item.first));
            INFO(item.second);
            ExpectLoadRule(item.second, 2);
        }
    }

    TEST_CASE("Load reports R2 for a certificate that is not valid DER") {
        const json header = ValidHeader();
        const json payload = ValidPayload();
        const auto withCertificate = [&](const std::vector<uint8_t> &der) {
            return Token(With(header, "x5c", std::vector<std::string>{LibraryEncode(
                                              std::string(der.begin(), der.end()))}),
                         payload);
        };
        const std::vector<uint8_t> valid = ValidCert();
        ExpectLoadRule(withCertificate(std::vector<uint8_t>(valid.begin(), valid.begin() + 200)), 2);
        // The certificates that the generator cannot print, spliced here (plan07 9.4).
        std::vector<uint8_t> signatureOctets = ElementContentOf(OuterField(kValidCert, 2));
        REQUIRE(signatureOctets.size() == 115);
        signatureOctets.erase(signatureOctets.begin());
        const std::vector<uint8_t> unusedBitsSig = WithOuterField(
            kValidCert, 2, BitStringWithUnusedBits(0x01, signatureOctets));
        ExpectLoadRule(withCertificate(unusedBitsSig), 2);
        const std::vector<uint8_t> unusedBitsKey = WithTbsField(
            kValidCert, 6, Seq({Ed448Algorithm(),
                                BitStringWithUnusedBits(0x01, ToVector(kValidCertPublicKey,
                                                                      sizeof(kValidCertPublicKey)))}));
        ExpectLoadRule(withCertificate(unusedBitsKey), 2);
        std::vector<uint8_t> longer = ToVector(kValidCertPublicKey, sizeof(kValidCertPublicKey));
        longer.push_back(0x00);
        const std::vector<uint8_t> longKey = WithTbsField(
            kValidCert, 6, Seq({Ed448Algorithm(), BitString(longer)}));
        ExpectLoadRule(withCertificate(longKey), 2);
        const std::vector<uint8_t> nullParams = WithTbsField(kValidCert, 2, Ed448WithNull());
        ExpectLoadRule(withCertificate(nullParams), 3);
    }

    TEST_CASE("Load reports R3 for a certificate of another key algorithm") {
        // A real Ed25519 certificate in x5c (plan07 9.5): well-formed DER, but the
        // certificate is not one of this token's algorithm.
        const json header = ValidHeader();
        const json payload = ValidPayload();
        const auto token = Token(With(header, "x5c", std::vector<std::string>{LibraryEncode(
                                                       std::string(cross::kValidCert,
                                                                   cross::kValidCert
                                                                       + sizeof(cross::kValidCert)))}),
                                 payload);
        ExpectLoadRule(token, 3);
    }

    TEST_CASE("Load reports R6 for a signature that is not 114 valid octets") {
        const std::vector<std::string> segments = SplitToken(kValidJwt);
        const std::vector<std::pair<const char *, std::string> > cases = {
            {"an empty signature", JoinToken({segments[0], segments[1], ""})},
            {"a signature of 113 octets", JoinToken({segments[0], segments[1], LibraryEncode(std::string(113, 'x'))})},
            {"a signature of 115 octets", JoinToken({segments[0], segments[1], LibraryEncode(std::string(115, 'x'))})},
            {"a signature of 57 octets", JoinToken({segments[0], segments[1], LibraryEncode(std::string(57, 'x'))})},
            {"a signature of 64 octets, the Ed25519 size",
             JoinToken({segments[0], segments[1], LibraryEncode(std::string(64, 'x'))})},
            {"a signature of 114 zero octets",
             JoinToken({segments[0], segments[1], LibraryEncode(std::string(114, '\0'))})},
            {"the signature segment is one character short",
             // 152 characters minus one is still canonical base64url; it decodes to
             // 113 octets, which is a question for R6 and not for R2 (the Ed25519
             // segment, one character shorter, was still long enough to be R2).
             JoinToken({segments[0], segments[1], segments[2].substr(0, segments[2].size() - 1)})},
            {"the signature of a token that another key signed",
             JoinToken({segments[0], segments[1], SplitToken(kWrongKeyJwt)[2]})},
            {"the signature of another token",
             JoinToken({segments[0], segments[1], SplitToken(kExpiredJwt)[2]})},
            {"a signature with one character changed", JoinToken({segments[0], segments[1], FlipAt(segments[2], 20)})},
            {"a signature with another character changed", JoinToken({segments[0], segments[1], FlipAt(segments[2], 60)})},
        };
        for (const auto &item : cases) {
            INFO(std::string(item.first));
            INFO(item.second);
            ExpectLoadRule(item.second, 6);
        }
    }

    TEST_CASE("Load rejects every third character of the valid token being changed") {
        const std::string token = kValidJwt;
        size_t tested = 0;
        PolicyConfig config;
        for (size_t position = 0; position < token.size(); position += 3) {
            const auto loaded = cpl::config448::Jwt::Load(FlipAt(token, position), AsKey(kRootPublicKey),
                                                          Options(kFixedNow), config);
            CHECK_MESSAGE(!loaded.has_value(), "position " << position);
            ++tested;
        }
        CHECK(tested > 300);
    }

    // ---- Save ------------------------------------------------------------------------------

    TEST_CASE("Save builds a token that Load accepts, and both directions agree") {
        const TokenCa ca;
        const std::string token = OwnToken(ca, kValidPayloadJson, ca.chain, ca.Sign());
        PolicyConfig config;
        REQUIRE(Must(cpl::config448::Jwt::Load(token, AsKey(ca.rootKey.PublicKey().data()),
                                               Options(kFixedNow), config)) == 0);
        CHECK(config.group == "default");
        CHECK(config.serial == kValidSerial);
        // The payload is the one that was handed out, extended by iat and exp; the member
        // order is the one of the json library, so the comparison goes through the parser.
        const json reloaded = ParseJson(config.payload);
        CHECK(reloaded == ParseJson(kValidPayloadJson));
        CHECK(reloaded["iat"] == ca.Sign().issuedAt);
        CHECK(reloaded["exp"] == ca.Sign().expiresAt);

        // The header carries the chain, the algorithm and the key id.
        const json header = ParseJson(LibraryDecode(SplitToken(token)[0]));
        CHECK(header["alg"] == "Ed448");
        CHECK(header["typ"] == "JWT");
        CHECK(header["kid"] == "cpl-test-own-ca-1");
        CHECK(header["x5c"].size() == 1);
        const auto certificate = Must(cpl::base64::DecodeUrl(header["x5c"][0].get<std::string>()));
        CHECK(certificate == ca.chain.Leaf().Der());

        // A chain of two certificates lands in x5c whole and verifies.
        const std::string pairToken = OwnToken(ca, kValidPayloadJson, ca.pair, ca.Sign());
        const json pairHeader = ParseJson(LibraryDecode(SplitToken(pairToken)[0]));
        CHECK(pairHeader["x5c"].size() == 2);
        PolicyConfig pairConfig;
        REQUIRE(Must(cpl::config448::Jwt::Load(pairToken, AsKey(ca.rootKey.PublicKey().data()),
                                               Options(kFixedNow), pairConfig)) == 0);
        CHECK(pairConfig.serial == kValidSerial);

        // Without a key id and without a type the members are left out.
        RawConfig raw;
        raw.toGive = kValidPayloadJson;
        cpl::config448::SignOptions options = ca.Sign();
        options.keyId.clear();
        options.type.clear();
        const std::string bare = Must(cpl::config448::Jwt::Save(raw, options, ca.chain, ca.interKey));
        const json bareHeader = ParseJson(LibraryDecode(SplitToken(bare)[0]));
        CHECK(bareHeader.find("kid") == bareHeader.end());
        CHECK(bareHeader.find("typ") == bareHeader.end());
    }

    TEST_CASE("Save refuses what it cannot sign") {
        const TokenCa ca;

        // A signer that does not hold the key of the leaf.
        cpl::naion448::ESD strangerSeed{};
        for (size_t i = 0; i < strangerSeed.size(); i++) {
            strangerSeed[i] = static_cast<uint8_t>(i + 101);
        }
        const auto stranger = Must(cpl::cert448::PrivateKey::FromSeed(strangerSeed));
        RawConfig raw;
        raw.toGive = kValidPayloadJson;
        const auto mismatch = cpl::config448::Jwt::Save(raw, ca.Sign(), ca.chain, stranger);
        REQUIRE_FALSE(mismatch.has_value());
        CHECK(mismatch.error().Code.i64 == cpl::cert448::KeyMismatch);

        // A payload that is not a JSON object.
        RawConfig notJson;
        notJson.toGive = "42";
        const auto rejected = cpl::config448::Jwt::Save(notJson, ca.Sign(), ca.chain, ca.interKey);
        REQUIRE_FALSE(rejected.has_value());
        CHECK(rejected.error().Code.i64 == static_cast<int64_t>(cpl::Error::InvalidArgument));

        // A window that is empty or reversed.
        cpl::config448::SignOptions empty = ca.Sign();
        empty.expiresAt = empty.issuedAt;
        const auto emptyWindow = cpl::config448::Jwt::Save(raw, empty, ca.chain, ca.interKey);
        REQUIRE_FALSE(emptyWindow.has_value());
        CHECK(emptyWindow.error().Code.i64 == static_cast<int64_t>(cpl::Error::InvalidArgument));
        cpl::config448::SignOptions reversed = ca.Sign();
        reversed.expiresAt = reversed.issuedAt - 1;
        CHECK_FALSE(cpl::config448::Jwt::Save(raw, reversed, ca.chain, ca.interKey).has_value());

        // Nothing is checked about the payload: a token whose payload is a broken
        // configuration can be built on purpose, and Load rejects it through the config.
        RawConfig broken;
        broken.toGive = "{\"group\":7}";
        const std::string token = Must(cpl::config448::Jwt::Save(broken, ca.Sign(), ca.chain,
                                                                 ca.interKey));
        PolicyConfig config;
        const auto loaded = cpl::config448::Jwt::Load(token, AsKey(ca.rootKey.PublicKey().data()),
                                                      Options(kFixedNow), config);
        REQUIRE_FALSE(loaded.has_value());
        CHECK(loaded.error().Code.i64 == static_cast<int64_t>(cpl::Error::InvalidArgument));

        // A token that Save signed with a time window in the past is refused by R8, and one
        // whose window has not begun by R8 as well.
        const std::string past = OwnToken(ca, kValidPayloadJson, ca.chain,
                                          ca.Sign(kFixedNow - 30 * 86400, kFixedNow - 86400));
        ExpectLoadRuleAt(past, 8, kFixedNow, ca.rootKey.PublicKey().data());
        const std::string future = OwnToken(ca, kValidPayloadJson, ca.chain,
                                            ca.Sign(kFixedNow + 2 * 86400, kFixedNow + 9 * 86400));
        ExpectLoadRuleAt(future, 8, kFixedNow, ca.rootKey.PublicKey().data());
    }
}
