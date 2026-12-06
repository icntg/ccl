/*
 * cert_demo.cpp
 * The certificate and configuration flow of cpl, end to end on the command line.
 * The flow is one function template; it runs twice, over Ed25519 and over Ed448,
 * which is the demo of the two interface layers sharing one core:
 *
 *   1. the root key: load root.key (root448.key for Ed448, PEM) when it exists,
 *      generate it otherwise;
 *   2. the self-signed root certificate (CA, keyCertSign, ten years) -> root.crt;
 *   3. the intermediate key, generated fresh every run -> intermediate.key;
 *   4. the intermediate certificate, issued by the root (CA pathLen 0,
 *      digitalSignature, two years) -> intermediate.crt;
 *   5. the chain [intermediate, root] -> chain.crt, read back and verified;
 *   6. a device asks the CA for a certificate: a fresh key and a certificate
 *      request (PKCS#10) -> device.csr, the CA checks the request and issues
 *      device.crt, which chains to the root;
 *   7. a configuration token signed by the intermediate -> config.jwt;
 *   8. the token verified with the public key of the root, payload printed;
 *   9. three rejected tokens: a changed signature, a stranger root, a time after exp.
 *
 * The files of the Ed448 run carry the suffix 448 (root448.crt, config448.jwt and
 * so on). Every file goes into the working directory, so a second run of the demo
 * loads the roots of the first run again (the PEM path) and renews everything
 * below them. The exit status is 0 when every step of both flows passes.
 *
 * Build: the cert_demo target of cpl (and of the Windows client). Run it in an
 * empty directory to start over.
 */

#include <array>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "../base.hpp"
#include "../naion/naion.hpp"
#include "../naion/cert.hpp"
#include "../utility/config.hpp"
#include "../naion/naion448.hpp"
#include "../naion/cert448.hpp"
#include "../utility/config448.hpp"

namespace {

    // Prints the step and its failure reason. Every call of the demo goes through it.
    template <typename T>
    bool Step(const char *name, const cpl::Result<T> &result) {
        if (!result.has_value()) {
            std::printf("[!] %s: %s\n", name, result.error().Reason.c_str());
            return false;
        }
        std::printf("[+] %s\n", name);
        return true;
    }

    bool WriteFile(const char *path, const std::string &text) {
        std::FILE *file = std::fopen(path, "wb");
        if (file == nullptr) {
            std::printf("[!] cannot write %s\n", path);
            return false;
        }
        const size_t written = std::fwrite(text.data(), 1, text.size(), file);
        std::fclose(file);
        if (written != text.size()) {
            std::printf("[!] cannot write %s completely\n", path);
            return false;
        }
        std::printf("    -> %s (%lu characters)\n", path, static_cast<unsigned long>(text.size()));
        return true;
    }

    bool ReadFile(const char *path, std::string *text) {
        std::FILE *file = std::fopen(path, "rb");
        if (file == nullptr) {
            return false;
        }
        char buffer[4096];
        size_t got = 0;
        while ((got = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
            text->append(buffer, got);
        }
        std::fclose(file);
        return true;
    }

    bool FileExists(const char *path) {
        std::FILE *file = std::fopen(path, "rb");
        if (file == nullptr) {
            return false;
        }
        std::fclose(file);
        return true;
    }

    int64_t Now() {
        return static_cast<int64_t>(std::time(nullptr));
    }

    template <size_t N>
    void PrintKey(const char *name, const std::array<uint8_t, N> &key) {
        std::printf("    %s: ", name);
        for (size_t i = 0; i < key.size(); i++) {
            std::printf("%02x", key[i]);
        }
        std::printf("\n");
    }

    // The configuration the demo publishes: the payload of the token without iat and
    // exp, which the token itself adds.
    const char *kPayloadJson =
            "{\"config\":{\"heartbeat_interval\":900,\"server\":\"udp://192.0.2.10:53\","
            "\"version\":\"1.0.0.0\"},\"group\":\"default\",\"serial\":1}";

    // The one flow, once per algorithm: the types of the interface layer and the
    // names of its output files. Everything below the two structures is shared.
    struct Ed25519Flow {
        using PrivateKey = cpl::cert::PrivateKey;
        using Certificate = cpl::cert::Certificate;
        using CertificateChain = cpl::cert::CertificateChain;
        using CertificateRequest = cpl::cert::CertificateRequest;
        using CertificateTemplate = cpl::cert::CertificateTemplate;
        using Jwt = cpl::config::Jwt;

        static const char *Title() { return "Ed25519"; }
        static const char *FileSuffix() { return ""; }
        static cpl::Stream CommonName(const char *cn) {
            return cpl::cert::NameFromCommonName(cn);
        }
    };

    struct Ed448Flow {
        using PrivateKey = cpl::cert448::PrivateKey;
        using Certificate = cpl::cert448::Certificate;
        using CertificateChain = cpl::cert448::CertificateChain;
        using CertificateRequest = cpl::cert448::CertificateRequest;
        using CertificateTemplate = cpl::cert448::CertificateTemplate;
        using Jwt = cpl::config448::Jwt;

        static const char *Title() { return "Ed448"; }
        static const char *FileSuffix() { return "448"; }
        static cpl::Stream CommonName(const char *cn) {
            return cpl::cert448::NameFromCommonName(cn);
        }
    };

    template <class Flow>
    int RunFlow() {
        std::printf("== the %s flow ==\n", Flow::Title());

        // Every file of the flow: root<suffix>.key, root<suffix>..crt and so on.
        const std::string rootKeyFile = std::string("root") + Flow::FileSuffix() + ".key";
        const std::string rootCertFile = std::string("root") + Flow::FileSuffix() + ".crt";
        const std::string interKeyFile = std::string("intermediate") + Flow::FileSuffix() + ".key";
        const std::string interCertFile = std::string("intermediate") + Flow::FileSuffix() + ".crt";
        const std::string chainFile = std::string("chain") + Flow::FileSuffix() + ".crt";
        const std::string csrFile = std::string("device") + Flow::FileSuffix() + ".csr";
        const std::string deviceCertFile = std::string("device") + Flow::FileSuffix() + ".crt";
        const std::string tokenFile = std::string("config") + Flow::FileSuffix() + ".jwt";
        // The names inside the certificates tell the two flows apart as well.
        const std::string rootName = std::string("cert-demo-root-") + Flow::Title();
        const std::string interName = std::string("cert-demo-intermediate-") + Flow::Title();
        const std::string deviceName = std::string("cert-demo-device-") + Flow::Title();

        // -- 1. the root key ---------------------------------------------------------
        typename Flow::PrivateKey rootKey;
        if (FileExists(rootKeyFile.c_str())) {
            std::string text;
            if (!ReadFile(rootKeyFile.c_str(), &text)) {
                std::printf("[!] cannot read %s\n", rootKeyFile.c_str());
                return 1;
            }
            const auto loaded = Flow::PrivateKey::FromPem(text);
            if (!Step("load the root key from the PEM file", loaded)) {
                return 1;
            }
            rootKey = loaded.value();
        } else {
            const auto generated = Flow::PrivateKey::Generate();
            if (!Step("generate the root key", generated)) {
                return 1;
            }
            rootKey = generated.value();
            if (!WriteFile(rootKeyFile.c_str(), rootKey.ToPem())) {
                return 1;
            }
        }
        PrintKey("root public key", rootKey.PublicKey());

        // -- 2. the self-signed root certificate ------------------------------------
        typename Flow::Certificate rootCert;
        if (FileExists(rootCertFile.c_str())) {
            std::string text;
            if (!ReadFile(rootCertFile.c_str(), &text)) {
                std::printf("[!] cannot read %s\n", rootCertFile.c_str());
                return 1;
            }
            const auto loaded = Flow::Certificate::FromPem(text);
            if (!Step("load the root certificate from the PEM file", loaded)) {
                return 1;
            }
            rootCert = loaded.value();
            const auto signedOk = rootCert.VerifySignature(rootKey.PublicKey());
            if (!Step("the loaded root certificate is signed by the loaded root key", signedOk)) {
                return 1;
            }
        } else {
            typename Flow::CertificateTemplate template_;
            template_.serial = 1;
            template_.issuer = Flow::CommonName(rootName.c_str());
            template_.subject = template_.issuer;
            template_.notBefore = Now() - 3600;
            template_.notAfter = Now() + 3650 * 86400LL;
            template_.publicKey = rootKey.PublicKey();
            template_.extensions.push_back(cpl::cert::Extension::BasicConstraints(true));
            template_.extensions.push_back(
                cpl::cert::Extension::KeyUsage(cpl::cert::kKeyCertSign | cpl::cert::kCrlSign));
            const auto issued = Flow::Certificate::Issue(template_, rootKey);
            if (!Step("issue the self-signed root certificate", issued)) {
                return 1;
            }
            rootCert = issued.value();
            if (!WriteFile(rootCertFile.c_str(), rootCert.ToPem())) {
                return 1;
            }
        }
        {
            const auto signedOk = rootCert.VerifySignature(rootKey.PublicKey());
            if (!Step("verify the self-signature of the root", signedOk)) {
                return 1;
            }
            const auto valid = rootCert.CheckValidity(Now());
            if (!Step("the root is inside its validity window", valid)) {
                return 1;
            }
        }

        // -- 3 and 4. the intermediate, issued by the root ---------------------------
        typename Flow::PrivateKey interKey;
        {
            const auto generated = Flow::PrivateKey::Generate();
            if (!Step("generate the intermediate key", generated)) {
                return 1;
            }
            interKey = generated.value();
            if (!WriteFile(interKeyFile.c_str(), interKey.ToPem())) {
                return 1;
            }
            PrintKey("intermediate public key", interKey.PublicKey());

            typename Flow::CertificateTemplate template_;
            template_.serial = 2;
            template_.issuer = rootCert.Subject();
            template_.subject = Flow::CommonName(interName.c_str());
            template_.notBefore = Now() - 3600;
            template_.notAfter = Now() + 730 * 86400LL;
            template_.publicKey = interKey.PublicKey();
            cpl::cert::Extension basicConstraints = cpl::cert::Extension::BasicConstraints(true, 0);
            basicConstraints.critical = true;
            template_.extensions.push_back(basicConstraints);
            cpl::cert::Extension keyUsage = cpl::cert::Extension::KeyUsage(
                cpl::cert::kDigitalSignature | cpl::cert::kKeyCertSign);
            keyUsage.critical = true;
            template_.extensions.push_back(keyUsage);
            const auto issued = Flow::Certificate::Issue(template_, rootKey);
            if (!Step("issue the intermediate certificate from the root", issued)) {
                return 1;
            }
            if (!WriteFile(interCertFile.c_str(), issued.value().ToPem())) {
                return 1;
            }
            const auto signedOk = issued.value().VerifySignature(rootKey.PublicKey());
            if (!Step("verify the signature of the root on the intermediate", signedOk)) {
                return 1;
            }
            if (!issued.value().Matches(interKey)) {
                std::printf("[!] the intermediate certificate does not name the intermediate key\n");
                return 1;
            }
        }

        // -- 5. the chain, as DER and as PEM, read back ------------------------------
        typename Flow::Certificate intermediate;
        typename Flow::CertificateChain chain;
        {
            std::string text;
            if (!ReadFile(interCertFile.c_str(), &text)) {
                std::printf("[!] cannot read %s\n", interCertFile.c_str());
                return 1;
            }
            const auto leaf = Flow::Certificate::FromPem(text);
            if (!Step("parse the intermediate certificate", leaf)) {
                return 1;
            }
            intermediate = leaf.value();
            const auto built = Flow::CertificateChain::FromCertificates(
                std::vector<typename Flow::Certificate>{intermediate, rootCert});
            if (!Step("build the chain [intermediate, root]", built)) {
                return 1;
            }
            chain = built.value();
            if (!WriteFile(chainFile.c_str(), chain.ToPem())) {
                return 1;
            }
            // The DER of the chain is a SEQUENCE OF Certificate; parsing it again must
            // reproduce the same octets.
            const cpl::Stream der = chain.Der();
            const auto back = Flow::CertificateChain::FromDer(der.data(), der.size());
            if (!Step("parse the DER of the chain again", back)) {
                return 1;
            }
            if (back.value().Der() != der) {
                std::printf("[!] the DER of the chain changed on its way through the parser\n");
                return 1;
            }
            const auto signatures = chain.VerifySignatures(rootKey.PublicKey());
            if (!Step("verify the chain under the root", signatures)) {
                return 1;
            }
            const auto valid = chain.CheckValidity(Now());
            if (!Step("every certificate of the chain is valid now", valid)) {
                return 1;
            }
        }

        // -- 6. a device asks the CA for a certificate ------------------------------
        {
            // The client side: a fresh key and a certificate request for it. The request
            // carries the name and the public key of the device, its wish for keyUsage,
            // and the signature that proves the possession of the key.
            const auto deviceKey = Flow::PrivateKey::Generate();
            if (!Step("generate the device key", deviceKey)) {
                return 1;
            }
            std::vector<cpl::cert::Extension> wished;
            wished.push_back(cpl::cert::Extension::KeyUsage(cpl::cert::kDigitalSignature));
            const auto created = Flow::CertificateRequest::Create(
                Flow::CommonName(deviceName.c_str()), deviceKey.value(), wished);
            if (!Step("create the certificate request of the device", created)) {
                return 1;
            }
            if (!WriteFile(csrFile.c_str(), created.value().ToPem())) {
                return 1;
            }

            // The CA side: read the request again, check the proof of possession, complete
            // the template of the request and issue. The wish is copied and the CA adds
            // what it wants itself.
            std::string csrText;
            if (!ReadFile(csrFile.c_str(), &csrText)) {
                std::printf("[!] cannot read %s\n", csrFile.c_str());
                return 1;
            }
            const auto read = Flow::CertificateRequest::FromPem(csrText);
            if (!Step("read the certificate request back", read)) {
                return 1;
            }
            const auto proof = read.value().Verify();
            if (!Step("the request proves the possession of the device key", proof)) {
                return 1;
            }
            typename Flow::CertificateTemplate template_ = read.value().Template();
            template_.serial = 3;
            template_.issuer = intermediate.Subject();
            template_.notBefore = Now() - 3600;
            template_.notAfter = Now() + 365 * 86400LL;
            template_.extensions.push_back(cpl::cert::Extension::BasicConstraints(false));
            const auto issued = Flow::Certificate::Issue(template_, interKey);
            if (!Step("issue the certificate of the device from the request", issued)) {
                return 1;
            }
            if (!WriteFile(deviceCertFile.c_str(), issued.value().ToPem())) {
                return 1;
            }
            const auto signedOk = issued.value().VerifySignature(interKey.PublicKey());
            if (!Step("verify the signature of the intermediate on the device certificate", signedOk)) {
                return 1;
            }
            if (!issued.value().Matches(deviceKey.value())) {
                std::printf("[!] the device certificate does not name the device key\n");
                return 1;
            }
            const auto deviceChain = Flow::CertificateChain::FromCertificates(
                std::vector<typename Flow::Certificate>{issued.value(), intermediate, rootCert});
            if (!Step("build the chain [device, intermediate, root]", deviceChain)) {
                return 1;
            }
            const auto signatures = deviceChain.value().VerifySignatures(rootKey.PublicKey());
            if (!Step("verify the device chain under the root", signatures)) {
                return 1;
            }
        }

        // -- 7. the configuration token, signed by the intermediate -----------------
        std::string token;
        {
            // The production form: x5c carries the leaf alone, the trust anchor is the
            // root key that the verifier embeds.
            const auto leafChain = Flow::CertificateChain::FromCertificates(
                std::vector<typename Flow::Certificate>{intermediate});
            if (!Step("build the leaf chain of the token", leafChain)) {
                return 1;
            }
            // JsonConfig keeps the text that FromPayload gave it, so the demo fills its
            // payload through the interface with a fixed configuration.
            class FixedConfig final : public cpl::config::IConfig {
            public:
                cpl::Int32Result FromPayload(const std::string &text) override {
                    this->text = text;
                    return 0;
                }

                cpl::Result<std::string> ToPayload() const override {
                    return this->text;
                }

                std::string text;
            } fixed;
            fixed.text = kPayloadJson;

            cpl::config::SignOptions options;
            options.issuedAt = Now() - 60;
            options.expiresAt = Now() + 30 * 86400LL;
            options.keyId = interName;
            const auto saved = Flow::Jwt::Save(fixed, options, leafChain.value(), interKey);
            if (!Step("sign the configuration token with the intermediate", saved)) {
                return 1;
            }
            token = saved.value();
            if (!WriteFile(tokenFile.c_str(), token + "\n")) {
                return 1;
            }
        }

        // -- 8. the token verified with the root -------------------------------------
        {
            cpl::config::JsonConfig config;
            cpl::config::VerifyOptions options;
            options.nowUnix = Now();
            options.graceSeconds = 86400;
            options.enforceTime = true;
            const auto loaded = Flow::Jwt::Load(token, rootKey.PublicKey(), options, config);
            if (!Step("verify the configuration token with the root", loaded)) {
                return 1;
            }
            std::printf("    payload: %s\n", config.Payload().c_str());
        }

        // -- 9. three tokens the verifier refuses -----------------------------------
        {
            cpl::config::JsonConfig config;
            cpl::config::VerifyOptions options;
            options.nowUnix = Now();
            options.graceSeconds = 86400;
            options.enforceTime = true;

            // A changed character in the signature segment: rule 6.
            std::string broken = token;
            const size_t lastDot = broken.rfind('.');
            if (lastDot == std::string::npos || lastDot + 1 >= broken.size()) {
                std::printf("[!] the token has no signature segment\n");
                return 1;
            }
            broken[lastDot + 1] = broken[lastDot + 1] == 'A' ? 'B' : 'A';
            const auto refused = Flow::Jwt::Load(broken, rootKey.PublicKey(), options, config);
            if (!refused.has_value()
                    && refused.error().Code.i64 == cpl::config::RuleViolatedBase + 6) {
                std::printf("[+] refuse the changed signature with rule 6: %s\n",
                            refused.error().Reason.c_str());
            } else {
                std::printf("[!] the changed signature was not refused with rule 6\n");
                return 1;
            }

            // A root the chain does not lead to: rule 4.
            const auto stranger = Flow::PrivateKey::Generate();
            if (!Step("generate a stranger root", stranger)) {
                return 1;
            }
            const auto refusedStranger = Flow::Jwt::Load(token, stranger.value().PublicKey(),
                                                         options, config);
            if (!refusedStranger.has_value()
                    && refusedStranger.error().Code.i64 == cpl::config::RuleViolatedBase + 4) {
                std::printf("[+] refuse the stranger root with rule 4: %s\n",
                            refusedStranger.error().Reason.c_str());
            } else {
                std::printf("[!] the stranger root was not refused with rule 4\n");
                return 1;
            }

            // A moment after exp: rule 8.
            cpl::config::VerifyOptions late = options;
            late.nowUnix = Now() + 31 * 86400LL;
            const auto refusedLate = Flow::Jwt::Load(token, rootKey.PublicKey(), late, config);
            if (!refusedLate.has_value()
                    && refusedLate.error().Code.i64 == cpl::config::RuleViolatedBase + 8) {
                std::printf("[+] refuse the token after its expiry with rule 8: %s\n",
                            refusedLate.error().Reason.c_str());
            } else {
                std::printf("[!] the expired token was not refused with rule 8\n");
                return 1;
            }
        }
        return 0;
    }
}

int main() {
    std::printf("cert_demo: the certificate and configuration flow of cpl\n\n");
    if (RunFlow<Ed25519Flow>() != 0) {
        return 1;
    }
    std::printf("\n");
    if (RunFlow<Ed448Flow>() != 0) {
        return 1;
    }
    std::printf("\ncert_demo: every step of both flows passed\n");
    return 0;
}
