#ifndef CPL_CRYPTO_PURPLE_HORIZON_STARRY_FORTUNE_JOURNEY_BRAVE_MIRROR_LANDSCAPE
#define CPL_CRYPTO_PURPLE_HORIZON_STARRY_FORTUNE_JOURNEY_BRAVE_MIRROR_LANDSCAPE

#include <string>
#include <vector>
#include <thread>
#include <cstdlib>
#include <array>
#include <memory>
#include <cstring>
#include <ctime>

#include "strings.hpp"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif
#include "base.hpp"

// The primitives are implemented once, in the C layer; the classes below keep the C++ interface on top of it.
#include "../../c/vendor/hash/hmac.h"
#include "../../c/vendor/crypto/rc4/rc4.h"

#ifdef _MSC_VER
#   pragma warning(push)
#   pragma warning(disable: 4996) // rand() is deprecated, but required for compatibility
#endif

namespace cpl {
    namespace crypto {
        class Errors final {
        public:
            // C++11 note: ODR-safe via scoped enum (see Error::NullPointer note).
            // Used as plain values: Err(Errors::SHA256_, "...").
            // base = 2<<32 = 0x100000000; enumerator initializers must be
            // constant expressions, so we inline the base value directly.
            enum : int64_t {
                base = static_cast<int64_t>(2) << 32,
                SHA256_ = base | 1,
                HMAC256_ = base | 2,
                LENGTH_ENCODE_ = base | 3,
                CREATE_RC4_ = base | 0x20,
            };
        };

        class IRandom {
        public:
            virtual ~IRandom() = default;

            virtual Int32Result Rand(_Inout_ void *buffer, _In_ size_t size) = 0;
        };

        class IHash {
        public:
            virtual ~IHash() = default;

            virtual Int32Result Update(_In_ const void *buffer, _In_ size_t size) = 0;

            virtual Int32Result Summary(_Out_ void *buffer, _Out_ size_t &size) = 0;
        };

        class ISync {
        public:
            virtual ~ISync() = default;

            virtual Int32Result Encrypt(
                _Out_ void *outBuffer, _Out_ size_t &outSize,
                _In_ const void *inBuffer, _In_ size_t inSize) = 0;

            virtual Int32Result Decrypt(
                _Out_ void *outBuffer, _Out_ size_t &outSize,
                _In_ const void *inBuffer, _In_ size_t inSize) = 0;
        };

        class IAsync : public ISync {
        public:
            ~IAsync() override = default;

            virtual Int32Result Sign(
                _Out_ void *outBuffer, _Out_ size_t &outSize,
                _In_ void *inBuffer, _In_ size_t inSize) = 0;

            virtual cpl::Result<bool> Verify(
                _In_ void *inBuffer,
                _In_ size_t inSize,
                _In_ void *expected,
                _In_ size_t expSize
            ) = 0;
        };

        namespace impl {
            class UnsafeRandom final : public cpl::crypto::IRandom {
                using B32 = union {
                    uint8_t array[4];
                    uint32_t value;
                };

                using B64 = union {
                    uint8_t array[8];
                    uint64_t value;
                };

                // Random derivation function: derive a uint32_t value from a uint64_t seed.
                /**
                 *
                 * @param seed
                 * @return
                 */
                static uint32_t randDerive(const uint64_t seed) {
                    B32 b32{};
                    B64 b64{};
                    b64.value = seed;
                    for (int i = 0; i < sizeof(uint32_t); i++) {
                        const auto j = sizeof(uint64_t) - i - 1;
                        b32.array[i] = b64.array[i] ^ b64.array[j];
                    }
                    srand(b32.value);
                    uint32_t rn{};
                    for (int i = 0; i < sizeof(uint32_t); i++) {
                        // NOLINTNEXTLINE(cert-msc50-cpp, readability-identifier-naming)
                        rn = (rn << 8) | static_cast<uint32_t>(rand() & 0xff);
                    }
                    return rn;
                }

            public:
                Int32Result Rand(_Inout_ void *buffer, _In_ const size_t size) override {
                    if (!buffer || size <= 0) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    // unsafe random generator.
                    // params from
                    // 1. TIME
                    // 2. counter
                    // 3. Global Address
                    // 4. Stack Address
                    // 5. Heap Address ^ Heap Unknown Value (8bytes)
                    // 6. ProcessID
                    // 7. ThreadID
                    // 8. Buffer Unknown Value (1bytes) ^ Size
                    {
                        uint32_t timeParam{};
                        // time
                        {
                            const auto t = time(nullptr);
                            timeParam = randDerive(t);
                        }
                        uint32_t counterParam{};
                        // counter
                        {
                            static uint32_t counter{};
                            counterParam = randDerive(counter);
                            counter += 1;
                        }
                        uint32_t globalParam{};
                        // global address
                        {
                            static uint32_t global{};
                            const auto p = *reinterpret_cast<uint64_t *>(&global);
                            globalParam = randDerive(p);
                        }
                        uint32_t stackParam{};
                        // stack address
                        {
                            uint32_t stack{};
                            const auto p = *reinterpret_cast<uint64_t *>(&stack);
                            stackParam = randDerive(p);
                        }
                        uint32_t heapParam{};
                        // heap
                        {
                            void *heapPointer{};
                            const auto defer = cpl::base::MakeDefer([&]() {
                                if (heapPointer) {
                                    free(heapPointer);
                                    heapPointer = nullptr;
                                }
                            });
                            heapPointer = malloc(sizeof(uint64_t));
                            if (nullptr == heapPointer) {
                                return cpl::Err(cpl::Error(cpl::Error::OutOfMemory, CPL_FILE_AND_LINE));
                            }
                            uint64_t heapAddress{};
                            uint64_t heapValue{};
                            memcpy(&heapAddress, &heapPointer, sizeof(void *));
                            memcpy(&heapValue, heapPointer, sizeof(uint64_t));
                            heapParam = randDerive(heapAddress) ^ randDerive(heapValue);
                        }
                        uint32_t processIdParam{};
                        // processId
                        {
#ifdef _WIN32
                            const auto pid = static_cast<uint64_t>(_getpid());
#else
                            const auto pid = static_cast<uint64_t>(getpid());
#endif
                            processIdParam = randDerive(pid);
                        }
                        uint32_t threadIdParam{};
                        // threadId
                        {
                            const auto id = std::this_thread::get_id();
                            uint32_t tid{};
                            memcpy(&tid, &id, sizeof(uint32_t));
                            threadIdParam = randDerive(tid);
                        }
                        uint32_t bufferParam{};
                        // buffer
                        {
                            const auto b0 = *reinterpret_cast<uint8_t *>(&bufferParam);
                            bufferParam = randDerive(b0) ^ randDerive(size);
                        }
                        const auto seed = timeParam ^ counterParam
                                          ^ globalParam ^ stackParam ^ heapParam
                                          ^ processIdParam ^ threadIdParam
                                          ^ bufferParam;
                        srand(seed);
                    }
                    auto *p = static_cast<uint8_t *>(buffer);
                    for (size_t i = 0; i < size; i++) {
                        // NOLINTNEXTLINE(cert-msc50-cpp, readability-identifier-naming)
                        const auto r = rand();
                        *(p + i) = static_cast<uint8_t>(r & 0xff);
                    }
                    return {};
                }
            };

            inline UnsafeRandom &GetUnsafeRandomProvider() {
                static UnsafeRandom v;
                return v;
            }

            // auto UnsafeRandomProvider = UnsafeRandom();

            class RC4 final : public cpl::crypto::ISync {
            protected:
                uint8_t sBox[256]{};
                bool initialized{false};

            public:
                RC4() = default;

                static Result<RC4> Create(_In_ void *key, const _In_ size_t size) {
                    if (nullptr == key || size == 0) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    auto instance = RC4();
                    if (0 != RC4$$$Init(key, size, instance.sBox)) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "RC4$$$Init failed" CPL_FILE_AND_LINE));
                    }
                    instance.initialized = true;
                    return instance;
                }

                Int32Result Encrypt(
                    _Out_ void *outBuffer, _Out_ size_t &outSize,
                    _In_ const void *inBuffer, const _In_ size_t inSize
                ) override {
                    if (!outBuffer || !inBuffer || inSize == 0) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    if (!initialized) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "RC4 not initialized"));
                    }
                    outSize = inSize;
                    if (0 != RC4$$$Crypto(sBox, inBuffer, inSize, outBuffer)) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "RC4$$$Crypto failed" CPL_FILE_AND_LINE));
                    }
                    return {};
                }

                Int32Result Decrypt(
                    _Out_ void *outBuffer, _Out_ size_t &outSize,
                    _In_ const void *inBuffer, const _In_ size_t inSize
                ) override {
                    return this->Encrypt(outBuffer, outSize, inBuffer, inSize);
                }
            };

            // test passed
            class SHA256 final : public cpl::crypto::IHash {
            public:
                static constexpr int SHA256_BYTES = 32;

            private:
                SHA256_Context mContext{};

            public:
                SHA256() {
                    Reset();
                }

                void Reset() {
                    SHA256$$$Init(&mContext);
                }

                Int32Result Update(_In_ const void *buffer, const _In_ size_t size) override {
                    if (!buffer || size == 0) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, CPL_FILE_AND_LINE));
                    }
                    if (0 != SHA256$$$Update(&mContext, buffer, size)) {
                        return cpl::Err(cpl::Error(Errors::SHA256_, CPL_FILE_AND_LINE));
                    }
                    return {};
                }

                Int32Result Summary(_Out_ void *buffer, _Inout_ size_t &size) override {
                    if (nullptr == buffer) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    if (size < SHA256_BYTES) {
                        size = SHA256_BYTES;
                        return cpl::Err(cpl::Error(cpl::Error::OutOfRange, "Output buffer too small"));
                    }
                    if (0 != SHA256$$$Final(&mContext, static_cast<uint8_t *>(buffer))) {
                        return cpl::Err(cpl::Error(Errors::SHA256_, CPL_FILE_AND_LINE));
                    }
                    this->Reset();
                    size = SHA256_BYTES;
                    return 0;
                }
            };

            inline Int32Result sha256(
                _Out_ void *out,
                _Inout_ size_t &outSize,
                _In_ const void *in,
                _In_ const size_t inSize
            ) {
                auto instance = SHA256();
                auto r = instance.Update(in, inSize);
                if (!r) {
                    return r;
                }
                return instance.Summary(out, outSize);
            }

            // test passed
            class SHA256_HMAC final : public cpl::crypto::IHash {
            public:
                static constexpr int BLOCK_LEN = 64;

            private:
                HMAC256_Context mContext{};
                bool initialized{false};
                bool updated{false};
                cpl::Error initError{};

            public:
                explicit SHA256_HMAC(const void *key, const size_t keyLen) {
                    if (key == nullptr || keyLen == 0) {
                        initError = cpl::Error(cpl::Error::InvalidArgument, "Invalid HMAC key");
                        return;
                    }
                    if (0 != HMAC256$$$Init(&mContext, key, keyLen)) {
                        initError = cpl::Error(Errors::SHA256_, CPL_FILE_AND_LINE);
                        return;
                    }
                    initialized = true;
                }

                Int32Result Update(_In_ const void *buffer, const _In_ size_t size) override {
                    if (!initialized) {
                        return cpl::Err(initError);
                    }
                    if (!buffer || size == 0) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, CPL_FILE_AND_LINE));
                    }
                    if (0 != HMAC256$$$Update(&mContext, buffer, size)) {
                        return cpl::Err(cpl::Error(Errors::HMAC256_, CPL_FILE_AND_LINE));
                    }
                    updated = true;
                    return {};
                }

                Int32Result Summary(_Out_ void *buffer, _Out_ size_t &size) override {
                    if (!initialized) {
                        return cpl::Err(initError);
                    }
                    if (!buffer) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    if (!updated) {
                        return cpl::Err(cpl::Error(cpl::Error::NoData, CPL_FILE_AND_LINE));
                    }
                    if (size < SHA256::SHA256_BYTES) {
                        size = SHA256::SHA256_BYTES;
                        return cpl::Err(cpl::Error(cpl::Error::OutOfRange, "Output buffer too small"));
                    }
                    if (0 != HMAC256$$$Final(&mContext, static_cast<uint8_t *>(buffer))) {
                        return cpl::Err(cpl::Error(Errors::HMAC256_, CPL_FILE_AND_LINE));
                    }
                    updated = false;
                    size = SHA256::SHA256_BYTES;
                    return {};
                }
            };

            inline Int32Result hmac256(
                void *out, size_t &outSize,
                const void *key, const size_t keyLen,
                const void *data, const size_t dataLen
            ) {
                auto instance = SHA256_HMAC(key, keyLen);
                auto r = instance.Update(data, dataLen);
                if (!r) {
                    return r;
                }
                return instance.Summary(out, outSize);
            }

            // Not tested yet.
            // Uses RC4 and HMAC-SHA256.
            class Crypto_RC4_HMAC256 final : public cpl::crypto::ISync {
            protected:
                IRandom *randomProvider{};
                Stream key;

            public:
                static constexpr int NONCE_BYTES_LENGTH = 8;
                static constexpr int SIGN_L_BYTES_LENGTH = 8;
                static constexpr int SIGN_E_BYTES_LENGTH = 8;

                explicit Crypto_RC4_HMAC256(const Stream &key, IRandom *randomProvider = nullptr) : key(key) {
                    if (nullptr == randomProvider) {
                        this->randomProvider = &GetUnsafeRandomProvider();
                    } else {
                        this->randomProvider = randomProvider;
                    }
                    this->key = key;
                }

                Int32Result Encrypt(
                    _Out_ void *outBuffer, _Out_ size_t &outSize,
                    _In_ const void *inBuffer, const _In_ size_t inSize
                ) override {
                    if (nullptr == inBuffer || nullptr == outBuffer) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    // struct: signE, signL, nonce, length, encrypted
                    Stream encKey{}, signKey{};
                    Stream signL{}; // hmac from nonce to length
                    Stream signE{}; // hmac from signL to end
                    Stream nonce{};
                    Stream length{};
                    Stream encrypted{};
                    // make nonce
                    {
                        nonce.resize(NONCE_BYTES_LENGTH);
                        const auto r = this->randomProvider->Rand(nonce.data(), nonce.size());
                        if (!r) {
                            return r;
                        }
                    }
                    // make keys
                    {
                        size_t size = SHA256::SHA256_BYTES;
                        encKey.resize(size);
                        signKey.resize(size);
                        const auto r00 = cpl::crypto::impl::hmac256(
                            encKey.data(), size,
                            nonce.data(), nonce.size(),
                            key.data(), key.size());
                        if (!r00) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                        }
                        encKey.resize(size);
                        size = SHA256::SHA256_BYTES;
                        const auto r01 = cpl::crypto::impl::hmac256(
                            signKey.data(), size,
                            key.data(), key.size(),
                            nonce.data(), nonce.size()
                        );
                        if (!r01) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                        }
                        signKey.resize(size);
                    }
                    // calc length
                    {
                        const auto r00 = cpl::codec::Length::Encode(static_cast<int64_t>(inSize));
                        if (!r00) {
                            return cpl::Err(cpl::Error(crypto::Errors::LENGTH_ENCODE_, CPL_FILE_AND_LINE));
                        }
                        length = r00.value();
                    }
                    // calc signL
                    {
                        auto instance = SHA256_HMAC(signKey.data(), signKey.size());
                        size_t size{SHA256::SHA256_BYTES};
                        signL.resize(size); {
                            const auto r = instance.Update(nonce.data(), nonce.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = instance.Update(length.data(), length.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = instance.Summary(signL.data(), size);
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        }
                        if (size != SHA256::SHA256_BYTES) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, "Unexpected HMAC output size"));
                        }
                        // Truncate to the on-wire signature length (matches Decrypt).
                        signL.resize(SIGN_L_BYTES_LENGTH);
                    }
                    // crypt
                    {
                        auto _rc4 = RC4::Create(encKey.data(), encKey.size());
                        if (!_rc4) {
                            return Err(Errors::CREATE_RC4_, CPL_FILE_AND_LINE);
                        }
                        auto rc4 = _rc4.value();
                        size_t size{};
                        encrypted.resize(inSize); {
                            const auto r = rc4.Encrypt(encrypted.data(), size, inBuffer, inSize);
                            if (!r) {
                                return r;
                            }
                        }
                        encrypted.resize(size);
                    }
                    // calc signE
                    {
                        auto h = SHA256_HMAC(signKey.data(), signKey.size());
                        size_t size{SHA256::SHA256_BYTES};
                        signE.resize(SHA256::SHA256_BYTES); {
                            const auto r = h.Update(signL.data(), signL.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Update(nonce.data(), nonce.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Update(length.data(), length.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Update(encrypted.data(), encrypted.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Summary(signE.data(), size);
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        }
                        if (size != SHA256::SHA256_BYTES) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, "Unexpected HMAC output size"));
                        }
                        // Truncate to the on-wire signature length (matches Decrypt).
                        signE.resize(SIGN_E_BYTES_LENGTH);
                    }
                    // output
                    {
                        auto p = static_cast<uint8_t *>(outBuffer);
                        size_t idx{};
                        for (const auto b: signE) {
                            p[idx] = b;
                            idx += 1;
                        }
                        for (const auto b: signL) {
                            p[idx] = b;
                            idx += 1;
                        }
                        for (const auto b: nonce) {
                            p[idx] = b;
                            idx += 1;
                        }
                        for (const auto b: length) {
                            p[idx] = b;
                            idx += 1;
                        }
                        for (const auto b: encrypted) {
                            p[idx] = b;
                            idx += 1;
                        }
                        outSize = idx;
                    }
                    return {};
                }

                // Stream Encrypt(const Stream &in) {
                //     Stream out{};
                //     size_t s{};
                //     out.resize(
                //         (in.size() + NONCE_BYTES_LENGTH + SIGN_L_BYTES_LENGTH + SIGN_E_BYTES_LENGTH + 8) * 2);
                //     Encrypt(out.data(), s, in.data(), in.size());
                //     out.resize(s);
                //     return out;
                // }

                Int32Result Decrypt(
                    _Out_ void *outBuffer, _Out_ size_t &outSize,
                    _In_ const void *inBuffer, const _In_ size_t inSize) override {
                    // 1. Validate arguments
                    if (nullptr == inBuffer || nullptr == outBuffer) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }

                    // Check minimum input size
                    constexpr size_t minInputSize = SIGN_E_BYTES_LENGTH + SIGN_L_BYTES_LENGTH +
                                                    NONCE_BYTES_LENGTH;
                    if (inSize < minInputSize) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "Input data too short"));
                    }

                    // 2. Split input fields
                    const auto *p = static_cast<const uint8_t *>(inBuffer);
                    size_t idx = 0;

                    // Extract signE
                    Stream signE(p + idx, p + idx + SIGN_E_BYTES_LENGTH);
                    idx += SIGN_E_BYTES_LENGTH;

                    // Extract signL
                    Stream signL(p + idx, p + idx + SIGN_L_BYTES_LENGTH);
                    idx += SIGN_L_BYTES_LENGTH;

                    // Extract nonce
                    Stream nonce(p + idx, p + idx + NONCE_BYTES_LENGTH);
                    idx += NONCE_BYTES_LENGTH;

                    // 3. Decode length
                    Stream length;
                    uint64_t decodedLen{};
                    size_t nBytes{};
                    const auto r00 = cpl::codec::Length::Decode(Stream(p + idx, p + idx + inSize - idx));
                    if (!r00) {
                        return cpl::Err(cpl::Error(crypto::Errors::LENGTH_ENCODE_, CPL_FILE_AND_LINE));
                    }
                    decodedLen = static_cast<uint64_t>(std::get<0>(r00.value()));
                    nBytes = std::get<1>(r00.value());
                    if (idx + nBytes > inSize) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "Invalid length encoding"));
                    }
                    length.assign(p + idx, p + idx + nBytes);
                    idx += nBytes;

                    // Validate decoded size
                    if (decodedLen > inSize) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "Invalid data size"));
                    }

                    // 4. Validate output buffer size
                    if (outSize < decodedLen) {
                        outSize = static_cast<size_t>(decodedLen);
                        return cpl::Err(cpl::Error(cpl::Error::OutOfRange, "Output buffer too small"));
                    }

                    // Extract encrypted payload
                    size_t encryptedSize = inSize - idx;
                    Stream encrypted(p + idx, p + idx + encryptedSize);

                    // 5. Derive keys
                    Stream encKey{};
                    Stream signKey{}; {
                        size_t size = SHA256::SHA256_BYTES;
                        encKey.resize(size);
                        signKey.resize(size);
                        const auto r01 = cpl::crypto::impl::hmac256(
                            encKey.data(), size,
                            nonce.data(), nonce.size(),
                            key.data(), key.size());
                        if (!r01) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                        }
                        encKey.resize(size);
                        size = SHA256::SHA256_BYTES;
                        const auto r02 = cpl::crypto::impl::hmac256(
                            signKey.data(), size,
                            key.data(), key.size(),
                            nonce.data(), nonce.size()
                        );
                        if (!r02) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                        }
                        signKey.resize(size);
                    }

                    // 6. Verify signL (HMAC of nonce + length)
                    {
                        auto instance = SHA256_HMAC(signKey.data(), signKey.size());
                        size_t size{SHA256::SHA256_BYTES};
                        Stream computedSignL;
                        computedSignL.resize(size); {
                            const auto r = instance.Update(nonce.data(), nonce.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = instance.Update(length.data(), length.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = instance.Summary(computedSignL.data(), size);
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        }
                        if (size != SHA256::SHA256_BYTES) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, "Unexpected HMAC output size"));
                        }
                        computedSignL.resize(SIGN_L_BYTES_LENGTH);

                        // Compare signatures
                        if (computedSignL != signL) {
                            return cpl::Err(cpl::Error(cpl::Error::InvalidArgument,
                                                       "Signature verification failed (signL)"));
                        }
                    }

                    // 7. Verify signE (HMAC of signL + nonce + length + encrypted)
                    {
                        auto h = SHA256_HMAC(signKey.data(), signKey.size());
                        size_t size{SHA256::SHA256_BYTES};
                        Stream computedSignE;
                        computedSignE.resize(SHA256::SHA256_BYTES); {
                            const auto r = h.Update(signL.data(), signL.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Update(nonce.data(), nonce.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Update(length.data(), length.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Update(encrypted.data(), encrypted.size());
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        } {
                            const auto r = h.Summary(computedSignE.data(), size);
                            if (!r) {
                                return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                            }
                        }
                        if (size != SHA256::SHA256_BYTES) {
                            return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, "Unexpected HMAC output size"));
                        }
                        computedSignE.resize(SIGN_E_BYTES_LENGTH);

                        // Compare signatures
                        if (computedSignE != signE) {
                            return cpl::Err(cpl::Error(cpl::Error::InvalidArgument,
                                                       "Signature verification failed (signE)"));
                        }
                    }

                    // 8. Decrypt payload
                    {
                        auto _rc4 = RC4::Create(encKey.data(), encKey.size());
                        if (!_rc4) {
                            return Err(Errors::CREATE_RC4_, CPL_FILE_AND_LINE);
                        }
                        auto rc4 = _rc4.value();
                        size_t decryptedSize{};
                        const auto r = rc4.Decrypt(outBuffer, decryptedSize, encrypted.data(), encrypted.size());
                        if (!r) {
                            return r;
                        }
                    }

                    outSize = static_cast<size_t>(decodedLen);
                    return {};
                }
            };
        }

        namespace stl {
            class IRandom {
            public:
                virtual ~IRandom() = default;

                virtual Result<Stream> Rand(_In_ size_t size) = 0;

                virtual cpl::crypto::IRandom *GetInnerRandomProvider() = 0;
            };

            class IHash {
            public:
                virtual ~IHash() = default;

                virtual Int32Result Update(_In_ const Stream &buffer) = 0;

                virtual Result<Stream> Summary() = 0;
            };

            class ISync {
            public:
                virtual ~ISync() = default;

                virtual Result<Stream> Encrypt(_In_ const Stream &buffer) = 0;

                virtual Result<Stream> Decrypt(_In_ const Stream &buffer) = 0;
            };

            class IAsync : public ISync {
            public:
                ~IAsync() override = default;

                virtual Result<Stream> Sign(_In_ const Stream &buffer) = 0;

                virtual Result<bool> Verify(
                    _In_ const Stream &buffer,
                    _In_ const Stream &expected
                ) = 0;
            };

            namespace impl {
                static cpl::Result<Stream> sha256(const Stream &data) {
                    Stream buffer{};
                    size_t size = 32;
                    buffer.resize(size);
                    const auto r00 = crypto::impl::sha256(buffer.data(), size, data.data(), data.size());
                    if (!r00 || size != 32) {
                        return cpl::Err(cpl::Error(crypto::Errors::SHA256_, CPL_FILE_AND_LINE));
                    }
                    buffer.resize(size);
                    return buffer;
                }

                static cpl::Result<Stream> hmac256(const Stream &key, const Stream &data) {
                    Stream buffer{};
                    size_t size = 32;
                    buffer.resize(size);
                    const auto r00 = crypto::impl::hmac256(buffer.data(), size, key.data(), key.size(), data.data(),
                                                           data.size());
                    if (!r00 || size != 32) {
                        return cpl::Err(cpl::Error(crypto::Errors::HMAC256_, CPL_FILE_AND_LINE));
                    }
                    buffer.resize(size);
                    return buffer;
                }

                class STLRandomWrapper final : public cpl::crypto::stl::IRandom {
                    cpl::crypto::IRandom *randomProvider = nullptr;

                public:
                    explicit STLRandomWrapper(cpl::crypto::IRandom *randomProvider) : randomProvider(randomProvider) {
                        if (nullptr == this->randomProvider) {
                            this->randomProvider = &cpl::crypto::impl::GetUnsafeRandomProvider();
                        }
                    }

                    ~STLRandomWrapper() override = default;

                    Result<Stream> Rand(size_t size) override {
                        Stream buffer{};
                        buffer.resize(size); {
                            auto *provider = &cpl::crypto::impl::GetUnsafeRandomProvider();
                            const auto r = provider->Rand(buffer.data(), size).transform_error([](const cpl::Error &e) {
                                // e.Reason += CPL_FILE_AND_LINE;
                                return cpl::Error{
                                    e.Code,
                                    (e.Reason + CPL_FILE_AND_LINE).c_str()
                                };
                            });

                            if (!r) {
                                return Result<Stream>(r);
                            }
                        }
                        return buffer;
                    }

                    cpl::crypto::IRandom *GetInnerRandomProvider() override {
                        return this->randomProvider;
                    }
                };

                class Crypto_RC4_HMAC256 final : public cpl::crypto::stl::ISync {
                    std::unique_ptr<cpl::crypto::impl::Crypto_RC4_HMAC256> crypto{};

                public:
                    explicit Crypto_RC4_HMAC256(const Stream &key, cpl::crypto::IRandom *randomProvider = nullptr) {
                        this->crypto.reset(new cpl::crypto::impl::Crypto_RC4_HMAC256(key, randomProvider));
                    }

                    ~Crypto_RC4_HMAC256() override = default;

                    Result<Stream> Encrypt(const Stream &in) override {
                        Stream buffer{};
                        buffer.resize(
                            in.size()
                            + cpl::crypto::impl::Crypto_RC4_HMAC256::NONCE_BYTES_LENGTH
                            + cpl::crypto::impl::Crypto_RC4_HMAC256::SIGN_L_BYTES_LENGTH
                            + cpl::crypto::impl::Crypto_RC4_HMAC256::SIGN_E_BYTES_LENGTH + 8
                        );
                        size_t outSize{}; {
                            const auto r = crypto->Encrypt(buffer.data(), outSize, in.data(), in.size()).
                                    transform_error([](const cpl::Error &e) {
                                        return cpl::Error{
                                            e.Code,
                                            (e.Reason + CPL_FILE_AND_LINE).c_str()
                                        };
                                    });
                            if (!r) {
                                return Result<Stream>(r);
                            }
                        }
                        buffer.resize(outSize);
                        return buffer;
                    }

                    Result<Stream> Decrypt(const Stream &in) override {
                        Stream buffer{};
                        buffer.resize(in.size());
                        size_t outSize = buffer.size(); {
                            const auto r = crypto->Decrypt(buffer.data(), outSize, in.data(), in.size()).
                                    transform_error([](const cpl::Error &e) {
                                        return cpl::Error{
                                            e.Code,
                                            (e.Reason + CPL_FILE_AND_LINE).c_str()
                                        };
                                    });
                            if (!r) {
                                return Result<Stream>(r);
                            }
                        }
                        buffer.resize(outSize);
                        return buffer;
                    }
                };
            }
        }
    }
}

#endif // CPL_CRYPTO_PURPLE_HORIZON_STARRY_FORTUNE_JOURNEY_BRAVE_MIRROR_LANDSCAPE
