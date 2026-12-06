#include "../vendor/doctest/doctest.hpp"
#include "../naion/naion448.hpp"

#include <cstring>

using namespace cpl;
using namespace cpl::naion448;

namespace {

bool SameBytes(const void *a, const void *b, size_t n) {
    return memcmp(a, b, n) == 0;
}

ESD FixedSeed(unsigned i) {
    ESD seed{};
    for (size_t j = 0; j < seed.size(); j++) {
        seed[j] = static_cast<uint8_t>(i * 31U + j);
    }
    return seed;
}

} // namespace

TEST_CASE("KeypairFromSeed and KeypairFromSecretKey agree") {
    for (unsigned i = 0; i < 8; i++) {
        const ESD seed = FixedSeed(i);

        auto fromSeed = KeypairFromSeed(seed);
        REQUIRE(fromSeed.has_value());
        const naion448_keypair &kp1 = fromSeed.value();

        ESK secretKey{};
        std::memcpy(secretKey.data(), kp1.secret_key, secretKey.size());

        auto fromSecret = KeypairFromSecretKey(secretKey);
        REQUIRE(fromSecret.has_value());
        const naion448_keypair &kp2 = fromSecret.value();

        REQUIRE(SameBytes(kp1.secret_key, kp2.secret_key, sizeof(kp1.secret_key)));
        REQUIRE(SameBytes(kp1.public_key, kp2.public_key, sizeof(kp1.public_key)));
    }
}

TEST_CASE("Utility::Sign / Verify round trip") {
    const ESD seed = FixedSeed(100);
    auto key = KeypairFromSeed(seed);
    REQUIRE(key.has_value());

    ESK secretKey{};
    std::memcpy(secretKey.data(), key.value().secret_key, secretKey.size());
    EPK publicKey{};
    std::memcpy(publicKey.data(), key.value().public_key, publicKey.size());

    Stream message;
    for (unsigned i = 0; i < 64; i++) {
        message.push_back(static_cast<uint8_t>(i * 7U));
    }

    auto signature = Utility::Sign(message, secretKey);
    REQUIRE(signature.has_value());
    REQUIRE(signature.value().size() == naion448_sign_BYTES);

    auto ok = Utility::Verify(signature.value(), message, publicKey);
    REQUIRE(ok.has_value());
    REQUIRE(ok.value() == true);

    // A tampered payload must not verify.
    Stream tampered = message;
    tampered[0] ^= 0x80;
    auto bad = Utility::Verify(signature.value(), tampered, publicKey);
    REQUIRE(bad.has_value());
    REQUIRE(bad.value() == false);
}

TEST_CASE("Utility::Verify rejects a wrong signature length") {
    const ESD seed = FixedSeed(101);
    auto key = KeypairFromSeed(seed);
    REQUIRE(key.has_value());

    EPK publicKey{};
    std::memcpy(publicKey.data(), key.value().public_key, publicKey.size());

    Stream message{1, 2, 3};
    Stream wrongSize(naion448_sign_BYTES - 1, 0);

    auto r = Utility::Verify(wrongSize, message, publicKey);
    REQUIRE_FALSE(r.has_value());
    REQUIRE(r.error().Code.i64 == cpl::Error::InvalidArgument);
}

TEST_CASE("The error codes of naion448 sit on their own base") {
    // 1 strings, 2 crypto, 4 naion, 5 identity, 6 posix are taken, so
    // naion448 uses 7 (plan07 suggested 5 before identity was found).
    // static_assert keeps this a compile-time read: a runtime comparison
    // would ODR-use the static constexpr members (see base.hpp).
    static_assert(cpl::naion448::Errors::Sign.i64 ==
                  ((static_cast<int64_t>(7) << 32) | 1), "base 7");
    static_assert(cpl::naion448::Errors::Verify.i64 ==
                  ((static_cast<int64_t>(7) << 32) | 2), "base 7");
    static_assert(cpl::naion448::Errors::KeypairFromSeed.i64 ==
                  ((static_cast<int64_t>(7) << 32) | 3), "base 7");
    static_assert(cpl::naion448::Errors::KeypairFromSecretKey.i64 ==
                  ((static_cast<int64_t>(7) << 32) | 4), "base 7");
    REQUIRE(true);
}
