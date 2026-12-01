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
#include "../../c/utility/crypto/crypto.h"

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

            // Uses RC4 and HMAC-SHA256. The packet and the keys are those of the C implementation
            // (Crypto$$$Encrypt / Crypto$$$Decrypt): signE, signL, nonce, length, encrypted.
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
                    if (inSize == 0) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    // struct: signE, signL, nonce, length, encrypted
                    constexpr size_t headerSize = SIGN_E_BYTES_LENGTH + SIGN_L_BYTES_LENGTH + NONCE_BYTES_LENGTH;
                    Stream nonce{};
                    nonce.resize(NONCE_BYTES_LENGTH);
                    {
                        const auto r = this->randomProvider->Rand(nonce.data(), nonce.size());
                        if (!r) {
                            return r;
                        }
                    }
                    // The C implementation writes the two signatures, then the length with the
                    // ciphertext, as two separate parts; the nonce goes in between.
                    auto *p = static_cast<uint8_t *>(outBuffer);
                    size_t encryptedSize = 0;
                    const int32_t r00 = Crypto$$$Encrypt(
                        this->key.data(), this->key.size(), nonce.data(),
                        inBuffer, inSize,
                        p, p + headerSize, &encryptedSize);
                    if (0 != r00) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "[X] Crypto$$$Encrypt failed" CPL_FILE_AND_LINE));
                    }
                    memmove(p + SIGN_E_BYTES_LENGTH + SIGN_L_BYTES_LENGTH, nonce.data(), nonce.size());
                    outSize = headerSize + encryptedSize;
                    return {};
                }

                Int32Result Decrypt(
                    _Out_ void *outBuffer, _Out_ size_t &outSize,
                    _In_ const void *inBuffer, const _In_ size_t inSize
                ) override {
                    // 1. Validate arguments
                    if (nullptr == inBuffer || nullptr == outBuffer) {
                        return cpl::Err(cpl::Error(cpl::Error::NullPointer, CPL_FILE_AND_LINE));
                    }
                    // Check minimum input size
                    constexpr size_t headerSize = SIGN_E_BYTES_LENGTH + SIGN_L_BYTES_LENGTH + NONCE_BYTES_LENGTH;
                    if (inSize < headerSize) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "Input data too short"));
                    }
                    const auto *p = static_cast<const uint8_t *>(inBuffer);
                    // 2. Decode the length field. The C decoder takes no size, so the stream is bounded here first.
                    const auto r00 = cpl::codec::Length::Decode(Stream(p + headerSize, p + inSize));
                    if (!r00) {
                        return cpl::Err(cpl::Error(crypto::Errors::LENGTH_ENCODE_, CPL_FILE_AND_LINE));
                    }
                    const auto decodedLen = static_cast<size_t>(std::get<0>(r00.value()));
                    const auto nBytes = static_cast<size_t>(std::get<1>(r00.value()));
                    // 3. Validate the sizes: the length field and the ciphertext take the whole rest of the packet
                    if (nBytes + decodedLen != inSize - headerSize) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument, "Invalid data size"));
                    }
                    // 4. Validate output buffer size
                    if (outSize < decodedLen) {
                        outSize = decodedLen;
                        return cpl::Err(cpl::Error(cpl::Error::OutOfRange, "Output buffer too small"));
                    }
                    // 5. Verify signL and signE, then decrypt. The C implementation verifies both
                    // signatures before it decrypts anything.
                    const int32_t r01 = Crypto$$$Decrypt(
                        this->key.data(), this->key.size(),
                        p, p + SIGN_E_BYTES_LENGTH + SIGN_L_BYTES_LENGTH, p + headerSize,
                        outBuffer, &outSize);
                    if (0 != r01) {
                        return cpl::Err(cpl::Error(cpl::Error::InvalidArgument,
                                                   "Signature verification failed" CPL_FILE_AND_LINE));
                    }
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
