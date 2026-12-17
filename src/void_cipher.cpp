#include <iostream>
#include <algorithm>
#include <array>
#include <vector>
#include <string>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <stdexcept>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <limits>
#include <memory>
#include <sstream>
#include <climits>
#include <condition_variable>
#include <deque>
#include <future>
#include <mutex>
#include <thread>
#include <set>

#if defined(VOID_CIPHER_HAS_MLKEM)
#include <openssl/err.h>
#include <openssl/evp.h>
#endif

// ============================================================================
// 1. OS-LEVEL SECURE RANDOMNESS (CSPRNG)
// ============================================================================
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <psapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif
inline bool secure_random(uint8_t* buf, size_t len) {
    return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}
#else
#include <openssl/err.h>
#include <openssl/evp.h>
#include <sys/random.h>
inline bool secure_random(uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom(buf + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        got += (size_t)r;
    }
    return true;
}
#endif

// ============================================================================
// 2. SECURE MEMORY WIPING
// ============================================================================
// CWE-323/329: every randomly generated AES-GCM nonce is recorded; a repeat is fatal (guards
// against a stuck/duplicated RNG). Capped to bound memory; 96-bit random collisions are negligible.
inline void register_fresh_nonce(const uint8_t* nonce, size_t len) {
    static std::mutex m;
    static std::set<std::string> seen;
    std::lock_guard<std::mutex> lock(m);
    if (seen.size() >= (1u << 20)) seen.clear();
    if (!seen.insert(std::string(reinterpret_cast<const char*>(nonce), len)).second)
        throw std::runtime_error("AES-GCM nonce reuse detected; refusing to encrypt.");
}

inline void secure_clear(std::vector<uint8_t>& v) {
    if (!v.empty()) {
        #if defined(_WIN32)
        SecureZeroMemory(v.data(), v.size());
        #else
        std::memset(v.data(), 0, v.size());
        std::atomic_signal_fence(std::memory_order_seq_cst);
        #endif
    }
}

inline void secure_clear(void* p, size_t n) {
    if (!p || n == 0) return;
    #if defined(_WIN32)
    SecureZeroMemory(p, n);
    #else
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    while (n--) *vp++ = 0;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    #endif
}

struct ShamirShare {
    uint8_t x;
    std::vector<uint8_t> y;
};

using ShareSetRef = std::vector<ShamirShare>;

struct WipeSharesOnExit {
    ShareSetRef& shares;
    ~WipeSharesOnExit()
    {
        for (ShamirShare& share : shares)
            secure_clear(share.y);
    }
};

template <size_t N>
struct WipeShareArrayOnExit {
    std::array<ShamirShare, N>& shares;
    ~WipeShareArrayOnExit()
    {
        for (ShamirShare& share : shares)
            secure_clear(share.y);
    }
};

// ============================================================================
// 3. CORRECTED SHA-256 IMPLEMENTATION
// ============================================================================
class SHA256 {
private:
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    uint32_t datalen;

    static uint32_t rotr(uint32_t a, uint32_t b) { return (a >> b) | (a << (32 - b)); }

    void transform() {
        static const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        };
        uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];
        
        for (i = 0, j = 0; i < 16; ++i, j += 4)
            m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) | ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
            
        for (; i < 64; ++i)
            m[i] = (rotr(m[i - 2], 17) ^ rotr(m[i - 2], 19) ^ (m[i - 2] >> 10)) + m[i - 7] +
                   (rotr(m[i - 15], 7) ^ rotr(m[i - 15], 18) ^ (m[i - 15] >> 3)) + m[i - 16];
                   
        a = state[0]; b = state[1]; c = state[2]; d = state[3];
        e = state[4]; f = state[5]; g = state[6]; h = state[7];
        
        for (i = 0; i < 64; ++i) {
            t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + m[i];
            t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

public:
    SHA256() { init(); }
    ~SHA256() {
        secure_clear(state, sizeof(state));
        secure_clear(data, sizeof(data));
        secure_clear(&bitlen, sizeof(bitlen));
        datalen = 0;
    }
    void init() {
        datalen = 0; bitlen = 0;
        state[0] = 0x6a09e667; state[1] = 0xbb67ae85; state[2] = 0x3c6ef372; state[3] = 0xa54ff53a;
        state[4] = 0x510e527f; state[5] = 0x9b05688c; state[6] = 0x1f83d9ab; state[7] = 0x5be0cd19;
    }
    void update(const uint8_t* data_in, size_t len) {
        while (len > 0) {
            const size_t available = sizeof(data) - datalen;
            const size_t chunk = std::min(available, len);
            std::memcpy(data + datalen, data_in, chunk);
            datalen += static_cast<uint32_t>(chunk);
            data_in += chunk;
            len -= chunk;

            if (datalen == sizeof(data)) {
                transform();
                bitlen += 512;
                datalen = 0;
            }
        }
    }
    void final(uint8_t* hash) {
        uint32_t i = datalen;
        if (datalen < 56) {
            data[i++] = 0x80;
            while (i < 56) data[i++] = 0x00;
        } else {
            data[i++] = 0x80;
            while (i < 64) data[i++] = 0x00;
            transform();
            memset(data, 0, 56);
        }
        bitlen += datalen * 8;
        for (i = 0; i < 8; ++i) data[63 - i] = (bitlen >> (i * 8)) & 0xff;
        transform();
        
        for (i = 0; i < 8; ++i) {
            hash[i * 4 + 0] = (state[i] >> 24) & 0xff;
            hash[i * 4 + 1] = (state[i] >> 16) & 0xff;
            hash[i * 4 + 2] = (state[i] >> 8)  & 0xff;
            hash[i * 4 + 3] = (state[i])       & 0xff;
        }
        init(); 
    }
};

// ============================================================================
// 4. HMAC-SHA256 CONTEXT
// ============================================================================
class HmacSha256Ctx {
private:
    SHA256 inner;
    SHA256 outer;

    void finalize_inner(SHA256& current_inner, uint8_t* output) const {
        uint8_t inner_hash[32];
        current_inner.final(inner_hash);

        SHA256 current_outer = outer;
        current_outer.update(inner_hash, sizeof(inner_hash));
        current_outer.final(output);
        secure_clear(inner_hash, sizeof(inner_hash));
    }

public:
    HmacSha256Ctx(const std::vector<uint8_t>& key) {
        uint8_t k[64] = {0};
        uint8_t ipad[64];
        uint8_t opad[64];
        if (key.size() > 64) {
            SHA256 s; s.update(key.data(), key.size()); s.final(k);
        } else if (!key.empty()) {
            memcpy(k, key.data(), key.size());
        }

        for (int i = 0; i < 64; ++i) {
            ipad[i] = 0x36 ^ k[i];
            opad[i] = 0x5c ^ k[i];
        }
        
        inner.update(ipad, 64);
        outer.update(opad, 64);
        secure_clear(k, sizeof(k));
        secure_clear(ipad, sizeof(ipad));
        secure_clear(opad, sizeof(opad));
    }

    void update(const uint8_t* data, size_t length) {
        inner.update(data, length);
    }

    void finalize(uint8_t* output) const {
        SHA256 current_inner = inner;
        finalize_inner(current_inner, output);
    }

    void finalize(const uint8_t* data, size_t length, uint8_t* output) const {
        SHA256 current_inner = inner;
        current_inner.update(data, length);
        finalize_inner(current_inner, output);
    }

    std::vector<uint8_t> finalize(const std::vector<uint8_t>& data) const {
        std::vector<uint8_t> result(32);
        finalize(data.data(), data.size(), result.data());
        return result;
    }
};

// ============================================================================
// 5. VOID CIPHER v6 (AES-256-GCM with v5 decryption compatibility)
// ============================================================================
bool constant_time_compare(const uint8_t* a, const uint8_t* b, size_t length) {
    uint8_t diff = 0;
    for (size_t i = 0; i < length; ++i) diff |= a[i] ^ b[i];
    std::atomic_signal_fence(std::memory_order_seq_cst);
    return diff == 0;
}

std::vector<uint8_t> standard_aead_encrypt(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& master_key,
    const std::vector<uint8_t>& aad);
std::vector<uint8_t> standard_aead_decrypt(
    const std::vector<uint8_t>& encrypted_data,
    const std::vector<uint8_t>& master_key,
    const std::vector<uint8_t>& aad);

class VoidCipher {
public:
    static std::vector<uint8_t> encrypt_v7(
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {});
    static std::vector<uint8_t> decrypt_v7(
        const std::vector<uint8_t>& ciphertext,
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {});
    static std::pair<
        std::vector<uint8_t>,
        std::vector<ShamirShare>> encrypt_v7_threshold(
            const std::vector<uint8_t>& plaintext,
            const std::vector<uint8_t>& masterKey,
            const std::vector<uint8_t>& aad = {});
    static std::vector<uint8_t> decrypt_v7_threshold(
        const std::vector<uint8_t>& ciphertext,
        const ShareSetRef& shares,
        const std::vector<uint8_t>& aad = {});

    static void store_u64_be(uint8_t out[8], uint64_t value) {
        for (int b = 7; b >= 0; --b) {
            out[7 - b] = static_cast<uint8_t>((value >> (b * 8)) & 0xff);
        }
    }

    static std::vector<uint8_t> encrypt(
        const std::vector<uint8_t>& plaintext, 
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {}) 
    {
        if (masterKey.size() != 32)
            throw std::runtime_error("AES-256-GCM requires a 32-byte key.");
        return standard_aead_encrypt(plaintext, masterKey, aad);
    }

    static std::vector<uint8_t> decrypt(
        const std::vector<uint8_t>& encrypted_data,
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {})
    {
        if (encrypted_data.empty()) throw std::runtime_error("Data too short.");
        if (encrypted_data[0] == 0x06)
            return standard_aead_decrypt(encrypted_data, masterKey, aad);
        if (encrypted_data[0] == 0x05)
            return decrypt_legacy(encrypted_data, masterKey, aad);
        throw std::runtime_error("Unsupported version.");
    }

    static std::vector<uint8_t> encrypt_legacy(
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {})
    {
        if (masterKey.size() < 32) throw std::runtime_error("Key must be >= 32 bytes.");
        if (plaintext.size() > (1ULL << 36)) throw std::runtime_error("Message > 64 GiB not supported.");

        std::array<uint8_t, 16> nonce{};
        if (!secure_random(nonce.data(), nonce.size())) throw std::runtime_error("CSPRNG failed.");

        std::vector<uint8_t> info_enc = {'e', 'n', 'c'};
        std::vector<uint8_t> info_mac = {'m', 'a', 'c'};
        
        std::vector<uint8_t> enc_input = info_enc; enc_input.insert(enc_input.end(), nonce.begin(), nonce.end());
        std::vector<uint8_t> mac_input = info_mac; mac_input.insert(mac_input.end(), nonce.begin(), nonce.end());

        std::vector<uint8_t> K_enc = HmacSha256Ctx(masterKey).finalize(enc_input);
        std::vector<uint8_t> K_mac = HmacSha256Ctx(masterKey).finalize(mac_input);

        HmacSha256Ctx enc_ctx(K_enc);

        std::vector<uint8_t> final_output(plaintext.size() + 49);
        final_output[0] = 0x05;
        std::memcpy(final_output.data() + 1, nonce.data(), nonce.size());
        uint8_t* ciphertext = final_output.data() + 17;
        for (size_t i = 0; i < plaintext.size(); i += 32) {
            uint8_t counter_msg[24];
            std::memcpy(counter_msg, nonce.data(), nonce.size());
            uint64_t counter = i / 32;
            for (int b = 7; b >= 0; --b)
                counter_msg[16 + (7 - b)] = static_cast<uint8_t>((counter >> (b * 8)) & 0xff);

            uint8_t keystream[32];
            enc_ctx.finalize(counter_msg, sizeof(counter_msg), keystream);
            for (size_t j = 0; j < 32 && i + j < plaintext.size(); ++j) {
                ciphertext[i + j] = plaintext[i + j] ^ keystream[j];
            }
            secure_clear(counter_msg, sizeof(counter_msg));
            secure_clear(keystream, sizeof(keystream));
        }

        uint8_t aad_length[8];
        uint8_t ciphertext_length[8];
        store_u64_be(aad_length, static_cast<uint64_t>(aad.size()));
        store_u64_be(ciphertext_length, static_cast<uint64_t>(plaintext.size()));
        HmacSha256Ctx mac_ctx(K_mac);
        mac_ctx.update(aad.data(), aad.size());
        mac_ctx.update(aad_length, sizeof(aad_length));
        mac_ctx.update(nonce.data(), nonce.size());
        mac_ctx.update(ciphertext, plaintext.size());
        mac_ctx.update(ciphertext_length, sizeof(ciphertext_length));
        mac_ctx.finalize(final_output.data() + 17 + plaintext.size());

        secure_clear(K_enc);
        secure_clear(K_mac);
        secure_clear(aad_length, sizeof(aad_length));
        secure_clear(ciphertext_length, sizeof(ciphertext_length));
        
        return final_output;
    }

    static std::vector<uint8_t> decrypt_legacy(
        const std::vector<uint8_t>& encrypted_data, 
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {}) 
    {
        if (masterKey.size() < 32) throw std::runtime_error("Key must be >= 32 bytes.");
        if (encrypted_data.size() < 49) throw std::runtime_error("Data too short.");
        if (encrypted_data[0] != 0x05) throw std::runtime_error("Unsupported version.");

        constexpr size_t nonce_size = 16;
        constexpr size_t tag_size = 32;
        const size_t ciphertext_size = encrypted_data.size() - 1 - nonce_size - tag_size;
        const uint8_t* nonce = encrypted_data.data() + 1;
        const uint8_t* ciphertext = encrypted_data.data() + 1 + nonce_size;
        const uint8_t* received_mac = ciphertext + ciphertext_size;

        std::array<uint8_t, 19> enc_input{};
        std::array<uint8_t, 19> mac_input{};
        std::memcpy(enc_input.data(), "enc", 3);
        std::memcpy(mac_input.data(), "mac", 3);
        std::memcpy(enc_input.data() + 3, nonce, nonce_size);
        std::memcpy(mac_input.data() + 3, nonce, nonce_size);

        std::vector<uint8_t> K_enc(32);
        std::vector<uint8_t> K_mac(32);
        HmacSha256Ctx(masterKey).finalize(enc_input.data(), enc_input.size(), K_enc.data());
        HmacSha256Ctx(masterKey).finalize(mac_input.data(), mac_input.size(), K_mac.data());
        secure_clear(enc_input.data(), enc_input.size());
        secure_clear(mac_input.data(), mac_input.size());

        uint8_t aad_length[8];
        uint8_t ciphertext_length[8];
        uint8_t expected_mac[32];
        store_u64_be(aad_length, static_cast<uint64_t>(aad.size()));
        store_u64_be(ciphertext_length, static_cast<uint64_t>(ciphertext_size));
        HmacSha256Ctx mac_ctx(K_mac);
        mac_ctx.update(aad.data(), aad.size());
        mac_ctx.update(aad_length, sizeof(aad_length));
        mac_ctx.update(nonce, nonce_size);
        mac_ctx.update(ciphertext, ciphertext_size);
        mac_ctx.update(ciphertext_length, sizeof(ciphertext_length));
        mac_ctx.finalize(expected_mac);

        if (!constant_time_compare(received_mac, expected_mac, sizeof(expected_mac))) {
            secure_clear(K_enc);
            secure_clear(K_mac);
            secure_clear(expected_mac, sizeof(expected_mac));
            secure_clear(aad_length, sizeof(aad_length));
            secure_clear(ciphertext_length, sizeof(ciphertext_length));
            throw std::runtime_error("INTEGRITY FAILURE.");
        }

        HmacSha256Ctx enc_ctx(K_enc);
        std::vector<uint8_t> plaintext(ciphertext_size);
        for (size_t i = 0; i < ciphertext_size; i += 32) {
            uint8_t counter_msg[24];
            std::memcpy(counter_msg, nonce, nonce_size);
            uint64_t counter = i / 32;
            for (int b = 7; b >= 0; --b)
                counter_msg[16 + (7 - b)] = static_cast<uint8_t>((counter >> (b * 8)) & 0xff);

            uint8_t keystream[32];
            enc_ctx.finalize(counter_msg, sizeof(counter_msg), keystream);
            for (size_t j = 0; j < 32 && i + j < ciphertext_size; ++j) {
                plaintext[i + j] = ciphertext[i + j] ^ keystream[j];
            }
            secure_clear(counter_msg, sizeof(counter_msg));
            secure_clear(keystream, sizeof(keystream));
        }

        secure_clear(K_enc);
        secure_clear(K_mac);
        secure_clear(expected_mac, sizeof(expected_mac));
        secure_clear(aad_length, sizeof(aad_length));
        secure_clear(ciphertext_length, sizeof(ciphertext_length));

        return plaintext;
    }
};

#if defined(_WIN32)
void check_ntstatus(NTSTATUS status, const char* operation) {
    if (status < 0) {
        std::ostringstream message;
        message << operation << " failed (NTSTATUS 0x" << std::hex
                << static_cast<unsigned long>(status) << ").";
        throw std::runtime_error(message.str());
    }
}

class CngAead {
private:
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
    std::vector<uint8_t> key_object_;

    void cleanup() {
        if (key_) {
            BCryptDestroyKey(key_);
            key_ = nullptr;
        }
        if (algorithm_) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
            algorithm_ = nullptr;
        }
        secure_clear(key_object_);
    }

public:
    CngAead(const wchar_t* algorithm_name, bool use_gcm, const std::vector<uint8_t>& key) {
        try {
            if (key.size() != 32)
                throw std::runtime_error("CNG authenticated encryption requires a 256-bit key.");
            check_ntstatus(BCryptOpenAlgorithmProvider(&algorithm_, algorithm_name, nullptr, 0),
                           "BCryptOpenAlgorithmProvider");
            if (use_gcm) {
                check_ntstatus(BCryptSetProperty(
                    algorithm_, BCRYPT_CHAINING_MODE,
                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                    static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0),
                    "BCryptSetProperty(BCRYPT_CHAIN_MODE_GCM)");
            }

            ULONG object_length = 0;
            ULONG result_length = 0;
            check_ntstatus(BCryptGetProperty(
                algorithm_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_length),
                sizeof(object_length), &result_length, 0),
                "BCryptGetProperty(BCRYPT_OBJECT_LENGTH)");
            if (object_length == 0) throw std::runtime_error("CNG returned an empty key-object size.");
            key_object_.resize(object_length);

            check_ntstatus(BCryptGenerateSymmetricKey(
                algorithm_, &key_, key_object_.data(), object_length,
                const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0),
                "BCryptGenerateSymmetricKey");
        } catch (...) {
            cleanup();
            throw;
        }
    }

    CngAead(const CngAead&) = delete;
    CngAead& operator=(const CngAead&) = delete;

    ~CngAead() {
        cleanup();
    }

    std::vector<uint8_t> encrypt(
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& aad) const
    {
        std::array<uint8_t, 12> nonce{};
        if (!secure_random(nonce.data(), nonce.size()))
            throw std::runtime_error("CSPRNG failed while generating a 96-bit nonce.");
        register_fresh_nonce(nonce.data(), nonce.size());
        return encrypt_with_nonce(plaintext, aad, nonce.data());
    }

    std::vector<uint8_t> encrypt_with_nonce(
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& aad,
        const uint8_t* nonce) const
    {
        if (plaintext.size() > std::numeric_limits<ULONG>::max() ||
            aad.size() > std::numeric_limits<ULONG>::max())
            throw std::runtime_error("CNG AEAD input exceeds ULONG_MAX.");

        std::vector<uint8_t> ciphertext(plaintext.size());
        std::array<uint8_t, 16> tag{};
        uint8_t empty_buffer = 0;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
        BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
        auth_info.pbNonce = const_cast<PUCHAR>(nonce);
        auth_info.cbNonce = 12;
        auth_info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
        auth_info.cbAuthData = static_cast<ULONG>(aad.size());
        auth_info.pbTag = tag.data();
        auth_info.cbTag = static_cast<ULONG>(tag.size());

        ULONG written = 0;
        check_ntstatus(BCryptEncrypt(
            key_, plaintext.empty() ? &empty_buffer : const_cast<PUCHAR>(plaintext.data()),
            static_cast<ULONG>(plaintext.size()), &auth_info, nullptr, 0,
            ciphertext.empty() ? &empty_buffer : ciphertext.data(),
            static_cast<ULONG>(ciphertext.size()), &written, 0), "BCryptEncrypt(AES-GCM)");
        if (written != plaintext.size())
            throw std::runtime_error("CNG encrypted output length mismatch.");

        std::vector<uint8_t> output;
        output.reserve(12 + ciphertext.size() + tag.size());
        output.insert(output.end(), nonce, nonce + 12);
        output.insert(output.end(), ciphertext.begin(), ciphertext.end());
        output.insert(output.end(), tag.begin(), tag.end());
        return output;
    }

    std::vector<uint8_t> decrypt(
        const std::vector<uint8_t>& encrypted_data,
        const std::vector<uint8_t>& aad) const
    {
        return decrypt(encrypted_data.data(), encrypted_data.size(), aad);
    }

    std::vector<uint8_t> decrypt(
        const uint8_t* encrypted_data,
        size_t encrypted_size,
        const std::vector<uint8_t>& aad) const
    {
        constexpr size_t nonce_size = 12;
        constexpr size_t tag_size = 16;
        if (encrypted_size < nonce_size + tag_size)
            throw std::runtime_error("AES-GCM ciphertext is too short.");
        if (aad.size() > std::numeric_limits<ULONG>::max())
            throw std::runtime_error("AES-GCM AAD exceeds ULONG_MAX.");

        const size_t ciphertext_size = encrypted_size - nonce_size - tag_size;
        if (ciphertext_size > std::numeric_limits<ULONG>::max())
            throw std::runtime_error("AES-GCM ciphertext exceeds ULONG_MAX.");

        std::vector<uint8_t> plaintext(ciphertext_size);
        uint8_t empty_buffer = 0;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
        BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
        auth_info.pbNonce = const_cast<PUCHAR>(encrypted_data);
        auth_info.cbNonce = static_cast<ULONG>(nonce_size);
        auth_info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
        auth_info.cbAuthData = static_cast<ULONG>(aad.size());
        auth_info.pbTag = const_cast<PUCHAR>(encrypted_data + nonce_size + ciphertext_size);
        auth_info.cbTag = static_cast<ULONG>(tag_size);

        ULONG written = 0;
        const NTSTATUS status = BCryptDecrypt(
            key_, const_cast<PUCHAR>(encrypted_data + nonce_size),
            static_cast<ULONG>(ciphertext_size), &auth_info, nullptr, 0,
            plaintext.empty() ? &empty_buffer : plaintext.data(),
            static_cast<ULONG>(plaintext.size()), &written, 0);
        if (status < 0) secure_clear(plaintext);
        check_ntstatus(status, "BCryptDecrypt(AES-GCM)");
        if (written != plaintext.size()) {
            secure_clear(plaintext);
            throw std::runtime_error("CNG decrypted output length mismatch.");
        }
        return plaintext;
    }
};

#else
[[noreturn]] void throw_openssl_error(const char* operation)
{
    const unsigned long error_code = ERR_get_error();
    char details[256] = {};
    if (error_code != 0)
        ERR_error_string_n(error_code, details, sizeof(details));
    std::ostringstream message;
    message << operation << " failed";
    if (error_code != 0) message << ": " << details;
    throw std::runtime_error(message.str());
}

void openssl_check(int result, const char* operation)
{
    if (result != 1) throw_openssl_error(operation);
}

void openssl_update_aad(
    EVP_CIPHER_CTX* context,
    const std::vector<uint8_t>& aad,
    bool encrypt)
{
    size_t offset = 0;
    while (offset < aad.size()) {
        const int chunk = static_cast<int>(std::min(
            aad.size() - offset, static_cast<size_t>(INT_MAX)));
        int written = 0;
        const int result = encrypt
            ? EVP_EncryptUpdate(context, nullptr, &written, aad.data() + offset, chunk)
            : EVP_DecryptUpdate(context, nullptr, &written, aad.data() + offset, chunk);
        openssl_check(result, "AES-GCM AAD processing");
        offset += static_cast<size_t>(chunk);
    }
}

std::vector<uint8_t> openssl_aes_gcm_encrypt_raw(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad,
    const uint8_t* fixed_nonce)
{
    if (key.size() != 32) throw std::runtime_error("AES-256-GCM requires a 32-byte key.");
    if (plaintext.size() > static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - 16)
        throw std::runtime_error("AES-GCM plaintext exceeds the supported record size.");
    ERR_clear_error();

    std::array<uint8_t, 12> nonce{};
    if (fixed_nonce) {
        std::memcpy(nonce.data(), fixed_nonce, nonce.size());
    } else if (!secure_random(nonce.data(), nonce.size())) {
        throw std::runtime_error("CSPRNG failed while generating an AES-GCM nonce.");
    } else {
        register_fresh_nonce(nonce.data(), nonce.size());
    }

    struct ContextDeleter {
        void operator()(EVP_CIPHER_CTX* context) const { EVP_CIPHER_CTX_free(context); }
    };
    std::unique_ptr<EVP_CIPHER_CTX, ContextDeleter> context(EVP_CIPHER_CTX_new());
    if (!context) throw_openssl_error("EVP_CIPHER_CTX_new");
    openssl_check(EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr),
                  "EVP_EncryptInit_ex");
    openssl_check(EVP_CIPHER_CTX_ctrl(
                      context.get(), EVP_CTRL_GCM_SET_IVLEN,
                      static_cast<int>(nonce.size()), nullptr),
                  "EVP_CTRL_GCM_SET_IVLEN");
    openssl_check(EVP_EncryptInit_ex(
                      context.get(), nullptr, nullptr, key.data(), nonce.data()),
                  "EVP_EncryptInit_ex(key/nonce)");
    openssl_update_aad(context.get(), aad, true);

    std::vector<uint8_t> ciphertext(plaintext.size() + 16);
    size_t output_size = 0;
    size_t input_offset = 0;
    while (input_offset < plaintext.size()) {
        const int chunk = static_cast<int>(std::min(
            plaintext.size() - input_offset, static_cast<size_t>(INT_MAX)));
        int written = 0;
        openssl_check(EVP_EncryptUpdate(
                          context.get(), ciphertext.data() + output_size, &written,
                          plaintext.data() + input_offset, chunk),
                      "EVP_EncryptUpdate");
        if (written < 0 || static_cast<size_t>(written) > ciphertext.size() - output_size)
            throw std::runtime_error("OpenSSL returned an invalid AES-GCM output length.");
        output_size += static_cast<size_t>(written);
        input_offset += static_cast<size_t>(chunk);
    }

    int final_written = 0;
    openssl_check(EVP_EncryptFinal_ex(
                      context.get(), ciphertext.data() + output_size, &final_written),
                  "EVP_EncryptFinal_ex");
    if (final_written < 0 || static_cast<size_t>(final_written) > ciphertext.size() - output_size)
        throw std::runtime_error("OpenSSL returned an invalid AES-GCM final length.");
    output_size += static_cast<size_t>(final_written);
    ciphertext.resize(output_size);

    std::array<uint8_t, 16> tag{};
    openssl_check(EVP_CIPHER_CTX_ctrl(
                      context.get(), EVP_CTRL_GCM_GET_TAG,
                      static_cast<int>(tag.size()), tag.data()),
                  "EVP_CTRL_GCM_GET_TAG");
    std::vector<uint8_t> output;
    output.reserve(nonce.size() + ciphertext.size() + tag.size());
    output.insert(output.end(), nonce.begin(), nonce.end());
    output.insert(output.end(), ciphertext.begin(), ciphertext.end());
    output.insert(output.end(), tag.begin(), tag.end());
    secure_clear(ciphertext);
    return output;
}

std::vector<uint8_t> openssl_aes_gcm_decrypt_raw(
    const uint8_t* encrypted_data,
    size_t encrypted_size,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad)
{
    constexpr size_t nonce_size = 12;
    constexpr size_t tag_size = 16;
    if (key.size() != 32) throw std::runtime_error("AES-256-GCM requires a 32-byte key.");
    if (encrypted_size < nonce_size + tag_size)
        throw std::runtime_error("AES-GCM ciphertext is too short.");
    const size_t ciphertext_size = encrypted_size - nonce_size - tag_size;
    if (ciphertext_size > static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - 16)
        throw std::runtime_error("AES-GCM ciphertext exceeds the supported record size.");
    ERR_clear_error();

    struct ContextDeleter {
        void operator()(EVP_CIPHER_CTX* context) const { EVP_CIPHER_CTX_free(context); }
    };
    std::unique_ptr<EVP_CIPHER_CTX, ContextDeleter> context(EVP_CIPHER_CTX_new());
    if (!context) throw_openssl_error("EVP_CIPHER_CTX_new");
    openssl_check(EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr),
                  "EVP_DecryptInit_ex");
    openssl_check(EVP_CIPHER_CTX_ctrl(
                      context.get(), EVP_CTRL_GCM_SET_IVLEN,
                      static_cast<int>(nonce_size), nullptr),
                  "EVP_CTRL_GCM_SET_IVLEN");
    openssl_check(EVP_DecryptInit_ex(
                      context.get(), nullptr, nullptr, key.data(), encrypted_data),
                  "EVP_DecryptInit_ex(key/nonce)");
    openssl_update_aad(context.get(), aad, false);

    std::vector<uint8_t> plaintext(ciphertext_size + 16);
    try {
        size_t output_size = 0;
        size_t input_offset = 0;
        while (input_offset < ciphertext_size) {
            const int chunk = static_cast<int>(std::min(
                ciphertext_size - input_offset, static_cast<size_t>(INT_MAX)));
            int written = 0;
            openssl_check(EVP_DecryptUpdate(
                              context.get(), plaintext.data() + output_size, &written,
                              encrypted_data + nonce_size + input_offset, chunk),
                          "EVP_DecryptUpdate");
            if (written < 0 || static_cast<size_t>(written) > plaintext.size() - output_size)
                throw std::runtime_error("OpenSSL returned an invalid AES-GCM plaintext length.");
            output_size += static_cast<size_t>(written);
            input_offset += static_cast<size_t>(chunk);
        }

        openssl_check(EVP_CIPHER_CTX_ctrl(
                          context.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag_size),
                          const_cast<uint8_t*>(encrypted_data + nonce_size + ciphertext_size)),
                      "EVP_CTRL_GCM_SET_TAG");
        int final_written = 0;
        const int authenticated = EVP_DecryptFinal_ex(
            context.get(), plaintext.data() + output_size, &final_written);
        if (authenticated != 1) {
            ERR_clear_error();
            throw std::runtime_error("INTEGRITY FAILURE.");
        }
        if (final_written < 0 ||
            static_cast<size_t>(final_written) > plaintext.size() - output_size)
            throw std::runtime_error("OpenSSL returned an invalid AES-GCM final length.");
        output_size += static_cast<size_t>(final_written);
        plaintext.resize(output_size);
    } catch (...) {
        secure_clear(plaintext);
        throw;
    }
    return plaintext;
}
#endif

std::vector<uint8_t> aes_gcm_encrypt_raw(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad,
    const uint8_t* fixed_nonce)
{
#if defined(_WIN32)
    CngAead aes(BCRYPT_AES_ALGORITHM, true, key);
    if (fixed_nonce) return aes.encrypt_with_nonce(plaintext, aad, fixed_nonce);
    return aes.encrypt(plaintext, aad);
#else
    return openssl_aes_gcm_encrypt_raw(plaintext, key, aad, fixed_nonce);
#endif
}

std::vector<uint8_t> aes_gcm_decrypt_raw(
    const uint8_t* encrypted_data,
    size_t encrypted_size,
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& aad)
{
#if defined(_WIN32)
    CngAead aes(BCRYPT_AES_ALGORITHM, true, key);
    return aes.decrypt(encrypted_data, encrypted_size, aad);
#else
    return openssl_aes_gcm_decrypt_raw(encrypted_data, encrypted_size, key, aad);
#endif
}

std::vector<uint8_t> standard_aead_encrypt(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& master_key,
    const std::vector<uint8_t>& aad)
{
    constexpr size_t version_size = 1;
    constexpr size_t nonce_size = 12;
    constexpr size_t tag_size = 16;
    constexpr size_t overhead = version_size + nonce_size + tag_size;
    if (master_key.size() != 32) throw std::runtime_error("AES-256-GCM requires a 32-byte key.");
    if (plaintext.size() > static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - overhead ||
        aad.size() >= std::numeric_limits<uint32_t>::max())
        throw std::runtime_error("AES-GCM input exceeds the supported record size.");

    std::vector<uint8_t> authenticated_aad;
    authenticated_aad.reserve(aad.size() + 1);
    authenticated_aad.push_back(0x06);
    authenticated_aad.insert(authenticated_aad.end(), aad.begin(), aad.end());
    std::vector<uint8_t> raw =
        aes_gcm_encrypt_raw(plaintext, master_key, authenticated_aad, nullptr);
    std::vector<uint8_t> output;
    output.reserve(raw.size() + 1);
    output.push_back(0x06);
    output.insert(output.end(), raw.begin(), raw.end());
    secure_clear(raw);
    return output;
}

std::vector<uint8_t> standard_aead_decrypt(
    const std::vector<uint8_t>& encrypted_data,
    const std::vector<uint8_t>& master_key,
    const std::vector<uint8_t>& aad)
{
    constexpr size_t overhead = 1 + 12 + 16;
    if (master_key.size() != 32) throw std::runtime_error("AES-256-GCM requires a 32-byte key.");
    if (encrypted_data.size() < overhead || encrypted_data[0] != 0x06)
        throw std::runtime_error("Invalid AES-GCM record.");
    if (aad.size() >= std::numeric_limits<uint32_t>::max())
        throw std::runtime_error("AES-GCM AAD exceeds the supported record size.");
    std::vector<uint8_t> authenticated_aad;
    authenticated_aad.reserve(aad.size() + 1);
    authenticated_aad.push_back(encrypted_data[0]);
    authenticated_aad.insert(authenticated_aad.end(), aad.begin(), aad.end());
    return aes_gcm_decrypt_raw(
        encrypted_data.data() + 1, encrypted_data.size() - 1, master_key, authenticated_aad);
}

void run_aes_gcm_known_answer_test()
{
    const std::vector<uint8_t> key(32, 0);
    const std::vector<uint8_t> empty;
    const std::array<uint8_t, 12> nonce{};
    const std::array<uint8_t, 16> expected_empty_tag = {
        0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
        0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b
    };
    std::vector<uint8_t> empty_encrypted =
        aes_gcm_encrypt_raw(empty, key, empty, nonce.data());
    if (empty_encrypted.size() != 28 ||
        !constant_time_compare(
            empty_encrypted.data() + 12, expected_empty_tag.data(), expected_empty_tag.size()))
        throw std::runtime_error("AES-256-GCM known-answer test failed.");
    if (!aes_gcm_decrypt_raw(empty_encrypted.data(), empty_encrypted.size(), key, empty).empty())
        throw std::runtime_error("AES-256-GCM empty-message test failed.");

    const std::vector<uint8_t> plaintext(16, 0);
    const std::array<uint8_t, 16> expected_ciphertext = {
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
        0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18
    };
    const std::array<uint8_t, 16> expected_tag = {
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
        0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19
    };
    std::vector<uint8_t> encrypted =
        aes_gcm_encrypt_raw(plaintext, key, empty, nonce.data());
    if (encrypted.size() != 44 ||
        std::memcmp(encrypted.data() + 12, expected_ciphertext.data(), expected_ciphertext.size()) != 0 ||
        !constant_time_compare(encrypted.data() + 28, expected_tag.data(), expected_tag.size()))
        throw std::runtime_error("AES-256-GCM non-empty known-answer test failed.");
    if (aes_gcm_decrypt_raw(encrypted.data(), encrypted.size(), key, empty) != plaintext)
        throw std::runtime_error("AES-256-GCM known-answer decryption failed.");

    encrypted.back() ^= 1;
    bool tampering_rejected = false;
    try {
        aes_gcm_decrypt_raw(encrypted.data(), encrypted.size(), key, empty);
    } catch (const std::runtime_error&) {
        tampering_rejected = true;
    }
    if (!tampering_rejected)
        throw std::runtime_error("AES-256-GCM accepted a modified authentication tag.");
    secure_clear(encrypted);
    secure_clear(empty_encrypted);
}

#if defined(_WIN32)
struct BenchmarkCase {
    size_t message_size;
    size_t iterations_per_sample;
};

template <typename Encrypt, typename Decrypt>
void benchmark_case(
    const std::string& name,
    const BenchmarkCase& test,
    SIZE_T baseline_peak_working_set,
    const Encrypt& encrypt,
    const Decrypt& decrypt)
{
    constexpr size_t sample_count = 3;
    std::vector<uint8_t> plaintext(test.message_size, 0xa5);
    std::vector<uint8_t> output = encrypt(plaintext);
    std::vector<uint8_t> recovered = decrypt(output);
    if (recovered != plaintext) throw std::runtime_error(name + " round-trip check failed.");
    secure_clear(recovered);

    std::array<double, sample_count> throughput_samples{};
    for (size_t sample = 0; sample < sample_count; ++sample) {
        const auto start = std::chrono::steady_clock::now();
        for (size_t i = 0; i < test.iterations_per_sample; ++i) {
            output = encrypt(plaintext);
        }
        const double seconds = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start).count();
        throughput_samples[sample] =
            (static_cast<double>(test.message_size) * test.iterations_per_sample) /
            seconds / (1024.0 * 1024.0);
    }

    std::vector<uint8_t> recovered_after_benchmark = decrypt(output);
    if (recovered_after_benchmark != plaintext)
        throw std::runtime_error(name + " benchmark output failed authentication.");

    PROCESS_MEMORY_COUNTERS memory_counters{};
    memory_counters.cb = sizeof(memory_counters);
    if (!GetProcessMemoryInfo(
            GetCurrentProcess(), &memory_counters, sizeof(memory_counters)))
        throw std::runtime_error("GetProcessMemoryInfo failed during benchmark.");
    const SIZE_T peak_working_set_delta =
        memory_counters.PeakWorkingSetSize > baseline_peak_working_set
            ? memory_counters.PeakWorkingSetSize - baseline_peak_working_set
            : 0;

    std::sort(throughput_samples.begin(), throughput_samples.end());
    std::cout << std::left << std::setw(27) << name
              << std::right << std::setw(10) << test.message_size
              << std::setw(12) << test.iterations_per_sample
              << std::setw(14) << std::fixed << std::setprecision(2) << throughput_samples[1]
              << std::setw(14) << output.size()
              << std::setw(18) << (peak_working_set_delta / 1024) << "\n";

    secure_clear(plaintext);
    secure_clear(output);
    secure_clear(recovered_after_benchmark);
}

SIZE_T get_peak_working_set()
{
    PROCESS_MEMORY_COUNTERS counters{};
    counters.cb = sizeof(counters);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
        throw std::runtime_error("GetProcessMemoryInfo failed.");
    return counters.PeakWorkingSetSize;
}

void run_benchmark_worker(unsigned algorithm_id, size_t message_size, size_t iterations)
{
    std::vector<uint8_t> master_key(32);
    if (!secure_random(master_key.data(), master_key.size()))
        throw std::runtime_error("CSPRNG failed while generating a benchmark key.");
    const std::vector<uint8_t> aad = {'V', 'O', 'I', 'D', '_', 'B', 'E', 'N', 'C', 'H'};
    const BenchmarkCase test{message_size, iterations};

    if (algorithm_id == 0) {
        const SIZE_T baseline = get_peak_working_set();
        benchmark_case(
            "Void Cipher v5 (legacy)", test, baseline,
            [&](const std::vector<uint8_t>& plaintext) {
                return VoidCipher::encrypt_legacy(plaintext, master_key, aad);
            },
            [&](const std::vector<uint8_t>& ciphertext) {
                return VoidCipher::decrypt(ciphertext, master_key, aad);
            });
    } else if (algorithm_id == 1) {
        CngAead aes_gcm(BCRYPT_AES_ALGORITHM, true, master_key);
        const SIZE_T baseline = get_peak_working_set();
        benchmark_case(
            "AES-256-GCM (CNG)", test, baseline,
            [&](const std::vector<uint8_t>& plaintext) {
                return aes_gcm.encrypt(plaintext, aad);
            },
            [&](const std::vector<uint8_t>& ciphertext) {
                return aes_gcm.decrypt(ciphertext, aad);
            });
    } else if (algorithm_id == 2) {
        CngAead chacha20_poly1305(L"CHACHA20_POLY1305", false, master_key);
        const SIZE_T baseline = get_peak_working_set();
        benchmark_case(
            "ChaCha20-Poly1305 (CNG)", test, baseline,
            [&](const std::vector<uint8_t>& plaintext) {
                return chacha20_poly1305.encrypt(plaintext, aad);
            },
            [&](const std::vector<uint8_t>& ciphertext) {
                return chacha20_poly1305.decrypt(ciphertext, aad);
            });
    } else {
        throw std::runtime_error("Unknown benchmark algorithm.");
    }

    secure_clear(master_key);
}

void run_benchmark_process(unsigned algorithm_id, const BenchmarkCase& test)
{
    wchar_t executable_path[MAX_PATH] = {};
    const DWORD path_length = GetModuleFileNameW(nullptr, executable_path, MAX_PATH);
    if (path_length == 0 || path_length >= MAX_PATH)
        throw std::runtime_error("Could not resolve the benchmark executable path.");

    std::wostringstream command_line;
    command_line << L'"' << executable_path << L"\" --benchmark-worker "
                 << algorithm_id << L' ' << test.message_size << L' '
                 << test.iterations_per_sample;
    std::wstring command = command_line.str();
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');

    STARTUPINFOW startup_info{};
    startup_info.cb = sizeof(startup_info);
    PROCESS_INFORMATION process_info{};
    if (!CreateProcessW(
            executable_path, mutable_command.data(), nullptr, nullptr, FALSE, 0,
            nullptr, nullptr, &startup_info, &process_info))
        throw std::runtime_error("Could not start an isolated benchmark worker.");

    const DWORD wait_result = WaitForSingleObject(process_info.hProcess, INFINITE);
    DWORD exit_code = 1;
    const BOOL got_exit_code = GetExitCodeProcess(process_info.hProcess, &exit_code);
    CloseHandle(process_info.hThread);
    CloseHandle(process_info.hProcess);
    if (wait_result != WAIT_OBJECT_0 || !got_exit_code || exit_code != 0)
        throw std::runtime_error("An isolated benchmark worker failed.");
}

void run_aead_comparison()
{
    const std::vector<BenchmarkCase> cases = {
        {1024, 100},
        {64 * 1024, 10},
        {1024 * 1024, 3},
        {4 * 1024 * 1024, 1}
    };

    std::cout << "\n--- AEAD comparison: Windows CNG ---\n"
              << "Median of 3 encrypt-only samples; setup excluded; round-trip checked.\n"
              << "Peak working-set delta includes validation and is page-granular.\n"
              << std::left << std::setw(27) << "Algorithm"
              << std::right << std::setw(10) << "Bytes"
              << std::setw(12) << "Iter/sample"
              << std::setw(14) << "MiB/s"
              << std::setw(14) << "Output bytes"
              << std::setw(18) << "Peak WS delta KiB" << "\n";
    std::cout.flush();

    for (const BenchmarkCase& test : cases) {
        for (unsigned algorithm_id = 0; algorithm_id < 3; ++algorithm_id)
            run_benchmark_process(algorithm_id, test);
    }
    std::cout << "Rates are local measurements, not security evaluations.\n";
}
#endif

// ============================================================================
// 6. MAIN (Testing & Vectors)
// ============================================================================
void run_test_vectors() {
    std::cout << "--- Cryptographic Test Vectors ---\n";
    run_aes_gcm_known_answer_test();
    std::cout << "[PASS] AES-256-GCM known-answer and tag-rejection test\n";
    
    std::string msg = "abc";
    std::vector<uint8_t> pt(msg.begin(), msg.end());
    uint8_t hash[32];
    SHA256 sha; sha.update(pt.data(), pt.size()); sha.final(hash);
    static const uint8_t sha_expected[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    if (std::memcmp(hash, sha_expected, 32) != 0) throw std::runtime_error("SHA-256 vector failed.");
    std::cout << "[PASS] SHA-256('abc')\n";

    std::vector<uint8_t> long_message(1000, static_cast<uint8_t>('a'));
    const std::array<size_t, 6> chunk_sizes = {1, 63, 2, 64, 127, 743};
    SHA256 long_sha;
    size_t offset = 0;
    for (size_t chunk_size : chunk_sizes) {
        long_sha.update(long_message.data() + offset, chunk_size);
        offset += chunk_size;
    }
    uint8_t long_hash[32];
    long_sha.final(long_hash);
    static const uint8_t long_sha_expected[32] = {
        0x41,0xed,0xec,0xe4,0x2d,0x63,0xe8,0xd9,0xbf,0x51,0x5a,0x9b,0xa6,0x93,0x2e,0x1c,
        0x20,0xcb,0xc9,0xf5,0xa5,0xd1,0x34,0x64,0x5a,0xdb,0x5d,0xb1,0xb9,0x73,0x7e,0xa3
    };
    if (std::memcmp(long_hash, long_sha_expected, 32) != 0)
        throw std::runtime_error("Chunked multi-block SHA-256 vector failed.");
    std::cout << "[PASS] Chunked multi-block SHA-256 vector\n";
    secure_clear(long_message);
    secure_clear(long_hash, sizeof(long_hash));

    std::vector<uint8_t> hmac_key(20, 0x0b);
    std::string hmac_msg_str = "Hi There";
    std::vector<uint8_t> hmac_msg(hmac_msg_str.begin(), hmac_msg_str.end());
    
    HmacSha256Ctx hmac_ctx(hmac_key);
    std::vector<uint8_t> hmac_result = hmac_ctx.finalize(hmac_msg);
    static const uint8_t hmac_expected[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };
    if (hmac_result.size() != 32 || std::memcmp(hmac_result.data(), hmac_expected, 32) != 0)
        throw std::runtime_error("HMAC-SHA256 vector failed.");
    std::cout << "[PASS] HMAC-SHA256 RFC 4231 test vector\n\n";

    HmacSha256Ctx streaming_hmac(hmac_key);
    streaming_hmac.update(hmac_msg.data(), 3);
    streaming_hmac.update(hmac_msg.data() + 3, hmac_msg.size() - 3);
    uint8_t streaming_hmac_result[32];
    streaming_hmac.finalize(streaming_hmac_result);
    if (std::memcmp(streaming_hmac_result, hmac_expected, 32) != 0)
        throw std::runtime_error("Streaming HMAC-SHA256 vector failed.");
    std::cout << "[PASS] Streaming HMAC-SHA256 vector\n\n";
    secure_clear(streaming_hmac_result, sizeof(streaming_hmac_result));

    secure_clear(hmac_key);
    secure_clear(hmac_msg);
    secure_clear(hmac_result);
}

namespace void_cipher {
namespace v7 {

using Bytes = std::vector<uint8_t>;
using ::ShamirShare;
using ::ShareSetRef;
using SessionId = std::array<uint8_t, 16>;

struct PartyId {
    uint8_t value;
};

struct CipherRecord {
    uint8_t format_version;
    uint32_t suite_id;
    uint64_t policy_epoch;
    uint64_t key_epoch;
    Bytes nonce;
    Bytes ciphertext;
    Bytes tag;
};

struct SignedSuitePolicy {
    uint64_t policy_epoch;
    uint64_t minimum_record_policy_epoch;
    uint64_t minimum_key_epoch;
    std::vector<uint32_t> allowed_suites;
    Bytes signed_encoding;
    Bytes signature;
};

struct AuthorizedRecipient {
    Bytes identity;
};

struct SealedPlaintext {
    // The MPC result is sealed to the authorized recipient, not returned as plaintext.
    Bytes recipient_ciphertext;
};

struct MpcMessage {
    PartyId sender;
    Bytes authenticated_payload;
};

constexpr uint8_t kV7FormatVersion = 0x07;

inline uint8_t parse_v7_header(const Bytes& record) {
    if (record.empty())
        throw std::runtime_error("Missing record header.");
    if (record[0] != kV7FormatVersion)
        throw std::runtime_error("Unsupported or obsolete record version.");
    return record[0];
}

inline Bytes build_v7_authenticated_aad(const Bytes& caller_aad) {
    // A real v7 AEAD backend must authenticate this entire value as AAD.
    if (caller_aad.size() == caller_aad.max_size())
        throw std::length_error("Associated data is too large.");
    Bytes result;
    result.reserve(caller_aad.size() + 1);
    result.push_back(kV7FormatVersion);
    result.insert(result.end(), caller_aad.begin(), caller_aad.end());
    return result;
}

struct WipeBytesOnExit {
    Bytes& bytes;
    ~WipeBytesOnExit() { secure_clear(bytes); }
};

inline uint8_t gf256_multiply(uint8_t a, uint8_t b) {
    uint8_t result = 0;
    for (unsigned bit = 0; bit < 8; ++bit) {
        const uint8_t b_mask = static_cast<uint8_t>(0U - (b & 1U));
        result ^= static_cast<uint8_t>(a & b_mask);
        const uint8_t high_bit_mask =
            static_cast<uint8_t>(0U - (a >> 7U));
        a = static_cast<uint8_t>(
            static_cast<uint8_t>(a << 1U) ^ (0x1bU & high_bit_mask));
        b = static_cast<uint8_t>(b >> 1U);
    }
    return result;
}

inline uint8_t gf256_power(uint8_t base, uint8_t exponent) {
    uint8_t result = 1;
    for (unsigned bit = 0; bit < 8; ++bit) {
        if ((exponent & 1U) != 0)
            result = gf256_multiply(result, base);
        base = gf256_multiply(base, base);
        exponent = static_cast<uint8_t>(exponent >> 1U);
    }
    return result;
}

inline uint8_t gf256_inverse(uint8_t value) {
    if (value == 0)
        throw std::invalid_argument("Zero has no GF(2^8) inverse.");
    return gf256_power(value, 254);
}

inline std::array<ShamirShare, 5> shamir_split_3_of_5(
    const Bytes& secret)
{
    if (secret.empty())
        throw std::invalid_argument("Cannot split an empty secret.");
    if (secret.size() > std::numeric_limits<size_t>::max() / 2)
        throw std::length_error("Secret is too large.");

    Bytes coefficients(secret.size() * 2);
    const WipeBytesOnExit wipe_coefficients{coefficients};
    std::array<ShamirShare, 5> shares{};
    if (!secure_random(coefficients.data(), coefficients.size()))
        throw std::runtime_error("OS secure random generator failed.");

    for (uint8_t x = 1; x <= shares.size(); ++x) {
        shares[x - 1].x = x;
        shares[x - 1].y.resize(secret.size());
        for (size_t i = 0; i < secret.size(); ++i) {
            const uint8_t a1 = coefficients[2 * i];
            const uint8_t a2 = coefficients[2 * i + 1];
            const uint8_t x_squared = gf256_multiply(x, x);
            shares[x - 1].y[i] = static_cast<uint8_t>(
                secret[i] ^
                gf256_multiply(a1, x) ^
                gf256_multiply(a2, x_squared));
        }
    }
    return shares;
}

inline Bytes shamir_reconstruct_3_of_5(
    const std::array<ShamirShare, 3>& shares)
{
    const size_t secret_size = shares[0].y.size();
    if (secret_size == 0)
        throw std::invalid_argument("Shares contain an empty secret.");
    for (size_t i = 0; i < shares.size(); ++i) {
        if (shares[i].x == 0 || shares[i].x > 5 ||
            shares[i].y.size() != secret_size)
            throw std::invalid_argument("Invalid Shamir share.");
        for (size_t j = 0; j < i; ++j) {
            if (shares[i].x == shares[j].x)
                throw std::invalid_argument("Duplicate Shamir share index.");
        }
    }

    Bytes secret(secret_size, 0);
    for (size_t i = 0; i < shares.size(); ++i) {
        uint8_t numerator = 1;
        uint8_t denominator = 1;
        for (size_t j = 0; j < shares.size(); ++j) {
            if (i == j)
                continue;
            numerator = gf256_multiply(numerator, shares[j].x);
            denominator = gf256_multiply(
                denominator,
                static_cast<uint8_t>(shares[i].x ^ shares[j].x));
        }
        const uint8_t lambda = gf256_multiply(
            numerator, gf256_inverse(denominator));
        for (size_t byte = 0; byte < secret_size; ++byte)
            secret[byte] ^= gf256_multiply(shares[i].y[byte], lambda);
    }
    return secret;
}

inline int run_shamir_demo() {
    if (gf256_multiply(0x57, 0x83) != 0xc1)
        throw std::runtime_error("GF(2^8) multiplication vector failed.");

    Bytes demo_secret(32);
    for (size_t i = 0; i < demo_secret.size(); ++i)
        demo_secret[i] = static_cast<uint8_t>(i);
    const std::array<ShamirShare, 5> all_shares =
        shamir_split_3_of_5(demo_secret);

    for (size_t a = 0; a < all_shares.size(); ++a) {
        for (size_t b = a + 1; b < all_shares.size(); ++b) {
            for (size_t c = b + 1; c < all_shares.size(); ++c) {
                const std::array<ShamirShare, 3> quorum = {
                    all_shares[a], all_shares[b], all_shares[c]
                };
                Bytes reconstructed = shamir_reconstruct_3_of_5(quorum);
                if (reconstructed != demo_secret)
                    throw std::runtime_error("Shamir 3-of-5 reconstruction failed.");
                secure_clear(reconstructed);
            }
        }
    }

    std::array<ShamirShare, 3> duplicate_quorum = {
        all_shares[0], all_shares[1], all_shares[2]
    };
    duplicate_quorum[2].x = duplicate_quorum[1].x;
    bool duplicate_rejected = false;
    try {
        Bytes ignored = shamir_reconstruct_3_of_5(duplicate_quorum);
        secure_clear(ignored);
    } catch (const std::invalid_argument&) {
        duplicate_rejected = true;
    }
    if (!duplicate_rejected)
        throw std::runtime_error("Duplicate Shamir shares were accepted.");

    const auto require_invalid_shares_rejected =
        [](const std::array<ShamirShare, 3>& invalid_shares) {
            bool rejected = false;
            try {
                Bytes ignored = shamir_reconstruct_3_of_5(invalid_shares);
                secure_clear(ignored);
            } catch (const std::invalid_argument&) {
                rejected = true;
            }
            if (!rejected)
                throw std::runtime_error("Malformed Shamir shares were accepted.");
        };

    std::array<ShamirShare, 3> zero_index_quorum = {
        all_shares[0], all_shares[1], all_shares[2]
    };
    zero_index_quorum[0].x = 0;
    require_invalid_shares_rejected(zero_index_quorum);

    std::array<ShamirShare, 3> out_of_range_quorum = {
        all_shares[0], all_shares[1], all_shares[2]
    };
    out_of_range_quorum[0].x = 6;
    require_invalid_shares_rejected(out_of_range_quorum);

    std::array<ShamirShare, 3> mismatched_length_quorum = {
        all_shares[0], all_shares[1], all_shares[2]
    };
    mismatched_length_quorum[0].y.pop_back();
    require_invalid_shares_rejected(mismatched_length_quorum);

    bool empty_secret_rejected = false;
    try {
        shamir_split_3_of_5({});
    } catch (const std::invalid_argument&) {
        empty_secret_rejected = true;
    }
    if (!empty_secret_rejected)
        throw std::runtime_error("Empty Shamir secret was accepted.");

    const Bytes v7_header = {kV7FormatVersion};
    if (parse_v7_header(v7_header) != kV7FormatVersion)
        throw std::runtime_error("v7 header parsing failed.");
    const Bytes v6_header = {0x06};
    bool downgrade_rejected = false;
    try {
        parse_v7_header(v6_header);
    } catch (const std::runtime_error&) {
        downgrade_rejected = true;
    }
    if (!downgrade_rejected)
        throw std::runtime_error("Obsolete record version was accepted.");
    if (build_v7_authenticated_aad({0x41}).front() != kV7FormatVersion)
        throw std::runtime_error("v7 version was not included in AEAD AAD.");

    secure_clear(demo_secret);
    std::cout
        << "[PASS] v7 GF(2^8) Shamir 3-of-5 arithmetic and strict-version demo "
        << "(not an MPC or threshold-AEAD implementation)\n";
    return 0;
}

} // namespace v7
} // namespace void_cipher

std::vector<uint8_t> VoidCipher::encrypt_v7(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& masterKey,
    const std::vector<uint8_t>& aad)
{
    if (masterKey.size() != 32)
        throw std::runtime_error("v7 AES-256-GCM requires a 32-byte key.");

    const std::vector<uint8_t> authenticated_aad =
        void_cipher::v7::build_v7_authenticated_aad(aad);
    std::vector<uint8_t> raw = aes_gcm_encrypt_raw(
        plaintext, masterKey, authenticated_aad, nullptr);

    std::vector<uint8_t> ciphertext;
    ciphertext.reserve(raw.size() + 1);
    ciphertext.push_back(void_cipher::v7::kV7FormatVersion);
    ciphertext.insert(ciphertext.end(), raw.begin(), raw.end());
    secure_clear(raw);
    return ciphertext;
}

std::vector<uint8_t> VoidCipher::decrypt_v7(
    const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& masterKey,
    const std::vector<uint8_t>& aad)
{
    if (masterKey.size() != 32)
        throw std::runtime_error("v7 AES-256-GCM requires a 32-byte key.");
    if (ciphertext.empty())
        throw std::runtime_error("Missing v7 record header.");
    if (ciphertext[0] != void_cipher::v7::kV7FormatVersion)
        throw std::runtime_error("Unsupported or obsolete record version.");

    const std::vector<uint8_t> authenticated_aad =
        void_cipher::v7::build_v7_authenticated_aad(aad);
    return aes_gcm_decrypt_raw(
        ciphertext.data() + 1,
        ciphertext.size() - 1,
        masterKey,
        authenticated_aad);
}

namespace void_cipher {
namespace v7 {

class PolicyVerifier {
public:
    virtual bool verify(const SignedSuitePolicy& policy) const = 0;
    virtual ~PolicyVerifier() = default;
};

class RollbackResistantAnchor {
public:
    virtual uint64_t minimum_policy_epoch() const = 0;
    virtual uint64_t minimum_key_epoch() const = 0;
    virtual ~RollbackResistantAnchor() = default;
};

inline bool suite_is_allowed(
    const SignedSuitePolicy& policy,
    uint32_t suite_id)
{
    return std::find(
        policy.allowed_suites.begin(),
        policy.allowed_suites.end(),
        suite_id) != policy.allowed_suites.end();
}

inline void validate_record_policy(
    const CipherRecord& record,
    const SignedSuitePolicy& policy,
    const PolicyVerifier& verifier,
    const RollbackResistantAnchor& anchor)
{
    if (record.format_version != kV7FormatVersion)
        throw std::runtime_error("Unsupported or obsolete record version.");
    if (!verifier.verify(policy))
        throw std::runtime_error("Invalid suite policy signature.");

    if (policy.policy_epoch < anchor.minimum_policy_epoch())
        throw std::runtime_error("Signed policy rollback rejected.");

    if (record.policy_epoch < anchor.minimum_policy_epoch() ||
        record.policy_epoch < policy.minimum_record_policy_epoch ||
        record.policy_epoch > policy.policy_epoch)
        throw std::runtime_error("Record policy epoch is not accepted.");

    if (record.key_epoch < anchor.minimum_key_epoch() ||
        record.key_epoch < policy.minimum_key_epoch)
        throw std::runtime_error("Record key epoch rollback rejected.");

    if (!suite_is_allowed(policy, record.suite_id))
        throw std::runtime_error("Cipher suite is not allowed by policy.");
}

class MpcTransport {
public:
    // A concrete implementation must authenticate, session-bind, and protect
    // messages. The coordinator must not receive raw shares.
    virtual void broadcast(const SessionId& session, const MpcMessage& message) = 0;
    virtual MpcMessage receive(
        const SessionId& session,
        PartyId expected_sender) = 0;
    virtual ~MpcTransport() = default;
};

class DistributedKeyGeneration {
public:
    // The protocol distributes shares without giving the complete key to a
    // coordinator. A concrete DKG and its corruption threshold are unspecified.
    virtual void run_3_of_5(
        const SessionId& session,
        MpcTransport& transport) = 0;
    virtual ~DistributedKeyGeneration() = default;
};

class ThresholdStore {
public:
    // This directory stores no shares itself; shares remain with their parties.
    virtual void initialize_with_dkg(
        DistributedKeyGeneration& dkg,
        MpcTransport& transport) = 0;
    virtual bool is_registered(PartyId party) const = 0;
    virtual ~ThresholdStore() = default;
};

#if defined(VOID_CIPHER_PRODUCTION_BUILD)
#error "The unimplemented v7 MPC backend must not be used in a production build."
#endif

class IThresholdMPC {
public:
    // Contract: parties keep shares local; the coordinator never receives a
    // full key or raw shares. The concrete protocol must define its corruption
    // threshold, authenticate the record before output, and bind output to the
    // recipient. This interface itself enforces none of those guarantees.
    virtual SealedPlaintext evaluate_decrypt(
        const SessionId& session,
        const CipherRecord& record,
        const AuthorizedRecipient& recipient,
        const std::array<PartyId, 3>& quorum,
        MpcTransport& transport) = 0;
    virtual Bytes decrypt_to_authorized_recipient(
        const Bytes& ciphertext,
        const ShareSetRef& shares,
        const Bytes& aad) = 0;
    virtual ~IThresholdMPC() = default;
};

// This is an explicit fail-closed stub, not an MPC implementation.
class UnimplementedThresholdMPC final : public IThresholdMPC {
public:
    SealedPlaintext evaluate_decrypt(
        const SessionId&,
        const CipherRecord&,
        const AuthorizedRecipient&,
        const std::array<PartyId, 3>&,
        MpcTransport&) override
    {
        throw std::logic_error(
            "No verified threshold-AEAD backend is configured; refusing decryption.");
    }

    Bytes decrypt_to_authorized_recipient(
        const Bytes&,
        const ShareSetRef&,
        const Bytes&) override
    {
        throw std::logic_error(
            "No verified threshold-AEAD backend is configured; refusing decryption.");
    }
};

class LocalMPCSimulator final : public IThresholdMPC {
public:
    SealedPlaintext evaluate_decrypt(
        const SessionId&,
        const CipherRecord&,
        const AuthorizedRecipient&,
        const std::array<PartyId, 3>&,
        MpcTransport&) override
    {
        throw std::logic_error(
            "LocalMPCSimulator requires ciphertext, shares, and AAD for this local pipeline.");
    }

    Bytes decrypt_to_authorized_recipient(
        const Bytes& ciphertext,
        const ShareSetRef& shares,
        const Bytes& aad) override
    {
        if (shares.size() != 3)
            throw std::invalid_argument(
                "LocalMPCSimulator requires exactly 3 shares.");

        std::array<ShamirShare, 3> quorum = {
            shares[0], shares[1], shares[2]
        };
        const WipeShareArrayOnExit<3> wipe_quorum{quorum};
        Bytes reconstructed_key =
            shamir_reconstruct_3_of_5(quorum);

        Bytes plaintext;
        try {
            plaintext = ::VoidCipher::decrypt_v7(
                ciphertext, reconstructed_key, aad);
        } catch (...) {
            secure_clear(reconstructed_key);
            throw;
        }
        secure_clear(reconstructed_key);
        return plaintext;
    }
};

} // namespace v7
} // namespace void_cipher

std::pair<std::vector<uint8_t>, std::vector<ShamirShare>>
VoidCipher::encrypt_v7_threshold(
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& masterKey,
    const std::vector<uint8_t>& aad)
{
    std::array<ShamirShare, 5> split =
        void_cipher::v7::shamir_split_3_of_5(masterKey);
    const WipeShareArrayOnExit<5> wipe_split{split};

    std::vector<ShamirShare> shares(split.begin(), split.end());
    const WipeSharesOnExit wipe_shares{shares};
    std::vector<uint8_t> ciphertext =
        VoidCipher::encrypt_v7(plaintext, masterKey, aad);
    return {std::move(ciphertext), std::move(shares)};
}

std::vector<uint8_t> VoidCipher::decrypt_v7_threshold(
    const std::vector<uint8_t>& ciphertext,
    const ShareSetRef& shares,
    const std::vector<uint8_t>& aad)
{
    void_cipher::v7::LocalMPCSimulator simulator;
    return simulator.decrypt_to_authorized_recipient(
        ciphertext, shares, aad);
}

inline int run_threshold_mpc_demo()
{
    if (void_cipher::v7::gf256_multiply(0x57, 0x83) != 0xc1)
        throw std::runtime_error("GF(2^8) multiplication vector failed.");

    std::vector<uint8_t> master_key(32);
    if (!secure_random(master_key.data(), master_key.size()))
        throw std::runtime_error("CSPRNG failed while generating the master key.");

    const std::string message = "Void Cipher v7 End-to-End Test";
    const std::vector<uint8_t> plaintext(message.begin(), message.end());
    const std::vector<uint8_t> aad = {'V', '7', '-', 'M', 'P', 'C'};

    auto threshold_result =
        VoidCipher::encrypt_v7_threshold(
            plaintext, master_key, aad);
    std::vector<uint8_t> ciphertext = std::move(threshold_result.first);
    ShareSetRef all_shares = std::move(threshold_result.second);

    secure_clear(master_key);

    ShareSetRef quorum_1_3_5 = {
        all_shares[0], all_shares[2], all_shares[4]
    };
    std::vector<uint8_t> decrypted =
        VoidCipher::decrypt_v7_threshold(
            ciphertext, quorum_1_3_5, aad);
    if (decrypted != plaintext)
        throw std::runtime_error("3-of-5 threshold round trip mismatch.");

    std::cout << "Decrypted: "
              << std::string(decrypted.begin(), decrypted.end()) << "\n";
    std::cout << "[PASS] 3-of-5 threshold encryption/decryption round trip\n";

    ShareSetRef insufficient = {
        all_shares[0], all_shares[1]
    };
    try {
        std::vector<uint8_t> rejected =
            VoidCipher::decrypt_v7_threshold(
                ciphertext, insufficient, aad);
        secure_clear(rejected);
        throw std::runtime_error(
            "Insufficient shares unexpectedly decrypted the record.");
    } catch (const std::invalid_argument&) {
        std::cout
            << "[PASS] System correctly rejected decryption with insufficient shares.\n";
    }

    secure_clear(ciphertext);
    secure_clear(decrypted);
    for (ShamirShare& share : all_shares)
        secure_clear(share.y);
    for (ShamirShare& share : quorum_1_3_5)
        secure_clear(share.y);
    for (ShamirShare& share : insufficient)
        secure_clear(share.y);
    return 0;
}

#if defined(VOID_CIPHER_HAS_MLKEM)
namespace {

std::mutex network_log_mutex;

void network_log(const std::string& message)
{
    std::lock_guard<std::mutex> lock(network_log_mutex);
    std::cout << message << "\n";
}

[[noreturn]] void throw_mlkem_error(const char* operation)
{
    const unsigned long error = ERR_get_error();
    char details[256] = {};
    if (error != 0)
        ERR_error_string_n(error, details, sizeof(details));
    std::string message(operation);
    if (error != 0) {
        message += ": ";
        message += details;
    }
    throw std::runtime_error(message);
}

class MlKemKey {
public:
    MlKemKey() = default;
    explicit MlKemKey(EVP_PKEY* key) : key_(key) {}
    MlKemKey(const MlKemKey&) = delete;
    MlKemKey& operator=(const MlKemKey&) = delete;
    MlKemKey(MlKemKey&& other) noexcept : key_(other.key_)
    {
        other.key_ = nullptr;
    }
    MlKemKey& operator=(MlKemKey&& other) noexcept
    {
        if (this != &other) {
            EVP_PKEY_free(key_);
            key_ = other.key_;
            other.key_ = nullptr;
        }
        return *this;
    }
    ~MlKemKey() { EVP_PKEY_free(key_); }

    EVP_PKEY* get() const { return key_; }

private:
    EVP_PKEY* key_ = nullptr;
};

using MlKemContext =
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

MlKemKey generate_mlkem_key()
{
    ERR_clear_error();
    MlKemContext context(
        EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr),
        EVP_PKEY_CTX_free);
    if (!context ||
        EVP_PKEY_keygen_init(context.get()) <= 0)
        throw_mlkem_error("ML-KEM-768 key-generation setup failed");

    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_generate(context.get(), &key) <= 0)
        throw_mlkem_error("ML-KEM-768 key generation failed");
    return MlKemKey(key);
}

struct KemEncapsulation {
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> shared_secret;
};

KemEncapsulation mlkem_encapsulate(EVP_PKEY* recipient_key)
{
    ERR_clear_error();
    MlKemContext context(
        EVP_PKEY_CTX_new_from_pkey(nullptr, recipient_key, nullptr),
        EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_encapsulate_init(context.get(), nullptr) <= 0)
        throw_mlkem_error("ML-KEM-768 encapsulation setup failed");

    size_t ciphertext_size = 0;
    size_t secret_size = 0;
    if (EVP_PKEY_encapsulate(
            context.get(), nullptr, &ciphertext_size, nullptr, &secret_size) <= 0)
        throw_mlkem_error("ML-KEM-768 encapsulation sizing failed");

    KemEncapsulation result;
    result.ciphertext.resize(ciphertext_size);
    result.shared_secret.resize(secret_size);
    if (EVP_PKEY_encapsulate(
            context.get(),
            result.ciphertext.data(),
            &ciphertext_size,
            result.shared_secret.data(),
            &secret_size) <= 0) {
        secure_clear(result.shared_secret);
        throw_mlkem_error("ML-KEM-768 encapsulation failed");
    }
    result.ciphertext.resize(ciphertext_size);
    result.shared_secret.resize(secret_size);
    return result;
}

std::vector<uint8_t> mlkem_decapsulate(
    EVP_PKEY* recipient_key,
    const std::vector<uint8_t>& kem_ciphertext)
{
    ERR_clear_error();
    MlKemContext context(
        EVP_PKEY_CTX_new_from_pkey(nullptr, recipient_key, nullptr),
        EVP_PKEY_CTX_free);
    if (!context || EVP_PKEY_decapsulate_init(context.get(), nullptr) <= 0)
        throw_mlkem_error("ML-KEM-768 decapsulation setup failed");

    size_t secret_size = 0;
    if (EVP_PKEY_decapsulate(
            context.get(),
            nullptr,
            &secret_size,
            kem_ciphertext.data(),
            kem_ciphertext.size()) <= 0)
        throw_mlkem_error("ML-KEM-768 decapsulation sizing failed");

    std::vector<uint8_t> shared_secret(secret_size);
    if (EVP_PKEY_decapsulate(
            context.get(),
            shared_secret.data(),
            &secret_size,
            kem_ciphertext.data(),
            kem_ciphertext.size()) <= 0) {
        secure_clear(shared_secret);
        throw_mlkem_error("ML-KEM-768 decapsulation failed");
    }
    shared_secret.resize(secret_size);
    return shared_secret;
}

struct ShareEnvelope {
    uint64_t session_id;
    uint8_t sender;
    uint8_t recipient;
    uint8_t share_index;
    std::vector<uint8_t> kem_ciphertext;
    std::vector<uint8_t> encrypted_share;
};

std::vector<uint8_t> make_share_aad(const ShareEnvelope& envelope)
{
    std::vector<uint8_t> aad(11);
    for (unsigned i = 0; i < 8; ++i)
        aad[i] = static_cast<uint8_t>(
            envelope.session_id >> ((7U - i) * 8U));
    aad[8] = envelope.sender;
    aad[9] = envelope.recipient;
    aad[10] = envelope.share_index;
    return aad;
}

class SimulatedNetwork {
public:
    void send(ShareEnvelope envelope)
    {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(2 + envelope.recipient));
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (cancelled_)
                throw std::runtime_error("Simulated network was cancelled.");
            inboxes_[envelope.recipient].push_back(std::move(envelope));
        }
        condition_.notify_all();
    }

    ShareEnvelope receive(uint8_t recipient)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        condition_.wait(lock, [this, recipient] {
            return cancelled_ || !inboxes_[recipient].empty();
        });
        if (cancelled_)
            throw std::runtime_error("Simulated network was cancelled.");
        ShareEnvelope envelope = std::move(inboxes_[recipient].front());
        inboxes_[recipient].pop_front();
        return envelope;
    }

    void cancel()
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            cancelled_ = true;
        }
        condition_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable condition_;
    std::array<std::deque<ShareEnvelope>, 5> inboxes_;
    bool cancelled_ = false;
};

struct NetworkJob {
    uint64_t session_id;
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> aad;
    std::shared_ptr<std::promise<std::vector<uint8_t>>> result;
};

struct NodeCommand {
    std::shared_ptr<NetworkJob> job;
};

struct NodeCommandQueue {
    std::mutex mutex;
    std::condition_variable condition;
    std::deque<NodeCommand> commands;
    bool stopped = false;
};

class NetworkedMpcSimulation {
public:
    explicit NetworkedMpcSimulation(ShareSetRef shares)
        : shares_(std::move(shares))
    {
        if (shares_.size() != 5)
            throw std::invalid_argument("Network simulation requires 5 shares.");
        try {
            for (size_t i = 0; i < shares_.size(); ++i)
                node_keys_[i] = generate_mlkem_key();
            for (uint8_t node = 0; node < node_threads_.size(); ++node)
                node_threads_[node] =
                    std::thread(&NetworkedMpcSimulation::node_loop, this, node);
        } catch (...) {
            stop_threads();
            for (ShamirShare& share : shares_)
                secure_clear(share.y);
            throw;
        }
    }

    NetworkedMpcSimulation(const NetworkedMpcSimulation&) = delete;
    NetworkedMpcSimulation& operator=(const NetworkedMpcSimulation&) = delete;

    ~NetworkedMpcSimulation()
    {
        stop_threads();
        network_.cancel();
        for (ShamirShare& share : shares_)
            secure_clear(share.y);
    }

    std::vector<uint8_t> decrypt(
        const std::vector<uint8_t>& ciphertext,
        const std::vector<uint8_t>& aad)
    {
        const std::array<uint8_t, 3> quorum = {0, 2, 4};
        const uint64_t session_id = 1;
        auto result =
            std::make_shared<std::promise<std::vector<uint8_t>>>();
        std::future<std::vector<uint8_t>> result_future =
            result->get_future();
        auto job = std::make_shared<NetworkJob>(
            NetworkJob{session_id, ciphertext, aad, result});

        std::array<std::shared_ptr<std::promise<void>>, 3> completions;
        std::array<std::future<void>, 3> completion_futures;
        for (size_t i = 0; i < completions.size(); ++i) {
            completions[i] = std::make_shared<std::promise<void>>();
            completion_futures[i] = completions[i]->get_future();
        }
        {
            std::lock_guard<std::mutex> lock(completion_mutex_);
            for (size_t i = 0; i < quorum.size(); ++i)
                completions_by_node_[quorum[i]] = completions[i];
        }

        network_log(
            "[CLIENT] Dispatching ciphertext and AAD to exactly Nodes 1, 3, and 5.");
        for (uint8_t node : quorum) {
            NodeCommandQueue& queue = command_queues_[node];
            {
                std::lock_guard<std::mutex> lock(queue.mutex);
                queue.commands.push_back(NodeCommand{job});
            }
            queue.condition.notify_one();
        }

        std::exception_ptr failure;
        for (std::future<void>& completion : completion_futures) {
            try {
                completion.get();
            } catch (...) {
                if (!failure)
                    failure = std::current_exception();
            }
        }
        if (failure)
            std::rethrow_exception(failure);

        std::vector<uint8_t> plaintext = result_future.get();
        network_log(
            "[CLIENT] Received plaintext from Node 1; no master key was sent to or returned to the client.");
        return plaintext;
    }

private:
    void stop_threads() noexcept
    {
        for (NodeCommandQueue& queue : command_queues_) {
            {
                std::lock_guard<std::mutex> lock(queue.mutex);
                queue.stopped = true;
            }
            queue.condition.notify_one();
        }
        for (std::thread& node : node_threads_) {
            if (node.joinable())
                node.join();
        }
    }

    void node_loop(uint8_t node)
    {
        network_log(
            "[NODE " + std::to_string(node + 1) +
            "] Online; private ML-KEM-768 key remains local.");
        NodeCommandQueue& queue = command_queues_[node];
        for (;;) {
            NodeCommand command;
            {
                std::unique_lock<std::mutex> lock(queue.mutex);
                queue.condition.wait(lock, [&queue] {
                    return queue.stopped || !queue.commands.empty();
                });
                if (queue.stopped && queue.commands.empty())
                    return;
                command = std::move(queue.commands.front());
                queue.commands.pop_front();
            }
            try {
                process_job(node, *command.job);
                std::shared_ptr<std::promise<void>> completion;
                {
                    std::lock_guard<std::mutex> lock(completion_mutex_);
                    completion = completions_by_node_[node];
                    completions_by_node_[node].reset();
                }
                if (completion)
                    completion->set_value();
            } catch (...) {
                std::shared_ptr<std::promise<void>> completion;
                {
                    std::lock_guard<std::mutex> lock(completion_mutex_);
                    completion = completions_by_node_[node];
                    completions_by_node_[node].reset();
                }
                if (completion)
                    completion->set_exception(std::current_exception());
                network_.cancel();
                return;
            }
        }
    }

    bool is_quorum_node(uint8_t node) const
    {
        return node == 0 || node == 2 || node == 4;
    }

    void process_job(uint8_t node, const NetworkJob& job)
    {
        if (!is_quorum_node(node))
            throw std::runtime_error("Ciphertext was routed to a non-quorum node.");

        const std::array<uint8_t, 3> quorum = {0, 2, 4};
        const uint8_t sender_id = static_cast<uint8_t>(node + 1);
        for (uint8_t peer : quorum) {
            if (peer == node)
                continue;

            ShareEnvelope envelope{
                job.session_id,
                sender_id,
                static_cast<uint8_t>(peer + 1),
                shares_[node].x,
                {},
                {}
            };
            KemEncapsulation encapsulation =
                mlkem_encapsulate(node_keys_[peer].get());
            const void_cipher::v7::WipeBytesOnExit wipe_secret{
                encapsulation.shared_secret
            };
            envelope.kem_ciphertext =
                std::move(encapsulation.ciphertext);
            std::vector<uint8_t> channel_aad = make_share_aad(envelope);
            envelope.encrypted_share = aes_gcm_encrypt_raw(
                shares_[node].y,
                encapsulation.shared_secret,
                channel_aad,
                nullptr);
            // A passive recorder gets only a KEM ciphertext and an AEAD-wrapped
            // share. Store-now/decrypt-later protection assumes the recipient's
            // ML-KEM public key is authenticated by the deployed identity layer.
            network_.send(std::move(envelope));
            network_log(
                "[NODE " + std::to_string(node + 1) + " -> NODE " +
                std::to_string(peer + 1) +
                "] ML-KEM-768 encapsulation completed; share encrypted with AES-256-GCM.");
        }

        std::vector<ShamirShare> received_shares;
        const WipeSharesOnExit wipe_received{received_shares};
        received_shares.push_back(shares_[node]);
        std::array<bool, 5> seen = {};
        seen[node] = true;
        for (size_t i = 0; i < quorum.size() - 1; ++i) {
            ShareEnvelope envelope = network_.receive(node);
            if (envelope.session_id != job.session_id ||
                envelope.recipient != sender_id ||
                !is_quorum_node(static_cast<uint8_t>(envelope.sender - 1)) ||
                envelope.share_index != envelope.sender ||
                envelope.sender == sender_id ||
                seen[envelope.sender - 1])
                throw std::runtime_error("Invalid or duplicate network share envelope.");

            std::vector<uint8_t> shared_secret =
                mlkem_decapsulate(
                    node_keys_[node].get(), envelope.kem_ciphertext);
            const void_cipher::v7::WipeBytesOnExit wipe_secret{shared_secret};
            std::vector<uint8_t> channel_aad = make_share_aad(envelope);
            std::vector<uint8_t> share_bytes = aes_gcm_decrypt_raw(
                envelope.encrypted_share,
                shared_secret,
                channel_aad);
            if (share_bytes.size() != shares_[node].y.size()) {
                secure_clear(share_bytes);
                throw std::runtime_error("Received share has an invalid length.");
            }
            received_shares.push_back(
                ShamirShare{envelope.share_index, std::move(share_bytes)});
            seen[envelope.sender - 1] = true;
            network_log(
                "[NODE " + std::to_string(node + 1) + " <- NODE " +
                std::to_string(envelope.sender) +
                "] ML-KEM-768 decapsulation and AES-256-GCM share authentication passed.");
        }

        if (node == 0) {
            if (received_shares.size() != 3)
                throw std::runtime_error("Node 1 did not receive a 3-share quorum.");
            std::array<ShamirShare, 3> quorum_shares = {
                received_shares[0], received_shares[1], received_shares[2]
            };
            const WipeShareArrayOnExit<3> wipe_quorum{quorum_shares};
            std::vector<uint8_t> reconstructed_key =
                void_cipher::v7::shamir_reconstruct_3_of_5(quorum_shares);
            const void_cipher::v7::WipeBytesOnExit wipe_key{
                reconstructed_key
            };
            std::vector<uint8_t> plaintext =
                VoidCipher::decrypt_v7(
                    job.ciphertext, reconstructed_key, job.aad);
            job.result->set_value(std::move(plaintext));
            network_log(
                "[NODE 1] Reconstructed the key in local memory, decrypted the record, and wiped the reconstructed key.");
        }

    }

    ShareSetRef shares_;
    std::array<MlKemKey, 5> node_keys_;
    SimulatedNetwork network_;
    std::array<NodeCommandQueue, 5> command_queues_;
    std::array<std::shared_ptr<std::promise<void>>, 5> completions_by_node_;
    std::mutex completion_mutex_;
    std::array<std::thread, 5> node_threads_;
};

} // namespace
#endif

inline int run_networked_mpc_demo()
{
#if !defined(VOID_CIPHER_HAS_MLKEM)
    std::cerr
        << "[UNAVAILABLE] The networked demo requires OpenSSL 3.5+ with ML-KEM-768. "
        << "No non-PQC fallback is used.\n";
    return 2;
#else
    const std::string message = "Void Cipher v7 Networked MPC Test";
    const std::vector<uint8_t> plaintext(message.begin(), message.end());
    const std::vector<uint8_t> aad = {'V', '7', '-', 'N', 'E', 'T'};
    std::vector<uint8_t> master_key(32);
    const void_cipher::v7::WipeBytesOnExit wipe_master{master_key};
    if (!secure_random(master_key.data(), master_key.size()))
        throw std::runtime_error("CSPRNG failed while generating the master key.");

    auto encrypted = VoidCipher::encrypt_v7_threshold(
        plaintext, master_key, aad);
    std::vector<uint8_t> ciphertext = std::move(encrypted.first);
    ShareSetRef shares = std::move(encrypted.second);
    secure_clear(master_key);
    network_log("[CLIENT] Original master-key buffer wiped; only ciphertext and shares are dispatched.");

    NetworkedMpcSimulation network(std::move(shares));
    std::vector<uint8_t> decrypted = network.decrypt(ciphertext, aad);
    if (decrypted != plaintext) {
        secure_clear(ciphertext);
        secure_clear(decrypted);
        throw std::runtime_error("Networked 3-of-5 threshold round trip mismatch.");
    }
    std::cout << "[PASS] Networked 3-of-5 threshold decryption with ML-KEM-768.\n";
    secure_clear(ciphertext);
    secure_clear(decrypted);
    return 0;
#endif
}

namespace void_cipher {
namespace v7 {

class ThresholdAeadMpc {
public:
    ThresholdAeadMpc(
        ThresholdStore& store,
        IThresholdMPC& backend,
        MpcTransport& transport,
        const PolicyVerifier& verifier,
        const RollbackResistantAnchor& anchor)
        : store_(store),
          backend_(backend),
          transport_(transport),
          verifier_(verifier),
          anchor_(anchor) {}

    SealedPlaintext decrypt(
        const SessionId& session,
        const CipherRecord& record,
        const SignedSuitePolicy& policy,
        const AuthorizedRecipient& recipient,
        const std::array<PartyId, 3>& quorum)
    {
        validate_record_policy(record, policy, verifier_, anchor_);

        for (size_t i = 0; i < quorum.size(); ++i) {
            if (quorum[i].value < 1 || quorum[i].value > 5 ||
                !store_.is_registered(quorum[i]))
                throw std::runtime_error("Invalid MPC participant.");

            for (size_t j = 0; j < i; ++j) {
                if (quorum[i].value == quorum[j].value)
                    throw std::runtime_error("Duplicate MPC participant.");
            }
        }

        // No key or share is returned to this coordinator.
        return backend_.evaluate_decrypt(
            session, record, recipient, quorum, transport_);
    }

private:
    ThresholdStore& store_;
    IThresholdMPC& backend_;
    MpcTransport& transport_;
    const PolicyVerifier& verifier_;
    const RollbackResistantAnchor& anchor_;
};

// Shamir sharing is implemented over GF(2^8), independently for each byte.
// The demo's single-process reconstruction validates the math only; it is not MPC.
// Production use still requires authenticated share transport, robust DKG,
// side-channel review, and a verified threshold-AEAD protocol.
//
// SGX/TrustZone, PUF, QKD, and SecureBuffer integrations are not implemented.
// Enclaves can reduce some exposure but do not eliminate endpoint or hardware risk.

} // namespace v7
} // namespace void_cipher

// --network-mode: switch from the in-process LocalMPCSimulator (unchanged) to the real
// networked path by delegating to void_client (ZeroMQ + ML-KEM-768 + MP-SPDZ).
#if defined(_WIN32)
static int run_network_mode(int, char**) {
    std::cerr << "[NETWORK MODE FAIL-CLOSED] void_client is POSIX-only; run it in Docker/WSL2.\n"
                 "HUMAN ACTION REQUIRED: docker build -f Dockerfile.v8 -t void-v8 .\n";
    return 1;
}
#else
#include <filesystem>
#include <unistd.h>
static int run_network_mode(int argc, char** argv) {
    std::error_code ec;
    const std::filesystem::path client =
        std::filesystem::read_symlink("/proc/self/exe", ec).parent_path() / "void_client";
    if (ec || !std::filesystem::exists(client)) {
        std::cerr << "[NETWORK MODE FAIL-CLOSED] void_client not found next to void_cipher.\n"
                     "HUMAN ACTION REQUIRED: cmake -S . -B build -DVOID_BUILD_V8=ON && cmake --build build\n";
        return 1;
    }
    std::vector<std::string> args{client.string()};
    for (int i = 2; i < argc; ++i) args.emplace_back(argv[i]);
    std::vector<char*> cargs;
    for (auto& a : args) cargs.push_back(a.data());
    cargs.push_back(nullptr);
    execv(client.c_str(), cargs.data());
    std::cerr << "[NETWORK MODE FAIL-CLOSED] cannot execute void_client: " << std::strerror(errno) << "\n";
    return 1;
}
#endif

int main(int argc, char* argv[]) {
    if (argc >= 2 && std::string(argv[1]) == "--network-mode") {
        return run_network_mode(argc, argv);
    }
    if (argc == 2 && std::string(argv[1]) == "--v7-mpc-demo") {
        try {
            return run_threshold_mpc_demo();
        } catch (const std::exception& e) {
            std::cerr << "[V7 MPC DEMO FAIL] " << e.what() << "\n";
            return 1;
        }
    }
    if (argc == 2 && std::string(argv[1]) == "--v7-network-demo") {
        try {
            return run_networked_mpc_demo();
        } catch (const std::exception& e) {
            std::cerr << "[V7 NETWORK DEMO FAIL] " << e.what() << "\n";
            return 1;
        }
    }
    if (argc == 2 && std::string(argv[1]) == "--v7-shamir-demo") {
        try {
            return void_cipher::v7::run_shamir_demo();
        } catch (const std::exception& e) {
            std::cerr << "[V7 DEMO FAIL] " << e.what() << "\n";
            return 1;
        }
    }
#if defined(_WIN32)
    if (argc > 1) {
        try {
            if (argc != 5 || std::string(argv[1]) != "--benchmark-worker")
                throw std::runtime_error("Invalid benchmark worker arguments.");

            const unsigned long algorithm_value = std::stoul(argv[2]);
            const unsigned long long size_value = std::stoull(argv[3]);
            const unsigned long long iterations_value = std::stoull(argv[4]);
            if (algorithm_value > 2 ||
                size_value > std::numeric_limits<size_t>::max() ||
                iterations_value > std::numeric_limits<size_t>::max())
                throw std::runtime_error("Benchmark worker argument is out of range.");

            run_benchmark_worker(
                static_cast<unsigned>(algorithm_value),
                static_cast<size_t>(size_value),
                static_cast<size_t>(iterations_value));
            return 0;
        } catch (const std::exception& e) {
            std::cerr << "[BENCHMARK WORKER FAIL] " << e.what() << "\n";
            return 1;
        }
    }
#else
    (void)argc;
    (void)argv;
#endif

    try {
        run_threshold_mpc_demo();
    } catch (const std::exception& e) {
        std::cerr << "[V7 MPC DEMO FAIL] " << e.what() << "\n";
        return 1;
    }

    std::cout << "=== VOID CIPHER v6 (AES-256-GCM) ===\n\n";
    try {
        run_test_vectors();

        std::vector<uint8_t> masterKey(32);
        if (!secure_random(masterKey.data(), masterKey.size()))
            throw std::runtime_error("CSPRNG failed while generating the master key.");

        std::vector<uint8_t> aad = {'U', 'S', 'E', 'R', '_', 'I', 'D', '_', '1'};
        std::string msg = "Void Cipher: authenticated encryption test.";
        std::vector<uint8_t> plaintext(msg.begin(), msg.end());

        std::vector<uint8_t> encrypted = VoidCipher::encrypt(plaintext, masterKey, aad);
        std::vector<uint8_t> decrypted = VoidCipher::decrypt(encrypted, masterKey, aad);
        if (decrypted != plaintext) throw std::runtime_error("Round-trip mismatch.");
        std::cout << "[PASS] Encrypt/decrypt round trip\n";

        std::vector<uint8_t> legacy_encrypted =
            VoidCipher::encrypt_legacy(plaintext, masterKey, aad);
        std::vector<uint8_t> legacy_decrypted =
            VoidCipher::decrypt(legacy_encrypted, masterKey, aad);
        if (legacy_decrypted != plaintext)
            throw std::runtime_error("Legacy v5 decryption compatibility failed.");
        std::cout << "[PASS] Legacy v5 decryption compatibility\n";

        const std::vector<uint8_t> empty_plaintext;
        const std::vector<uint8_t> empty_aad;
        std::vector<uint8_t> empty_encrypted =
            VoidCipher::encrypt(empty_plaintext, masterKey, empty_aad);
        std::vector<uint8_t> empty_decrypted =
            VoidCipher::decrypt(empty_encrypted, masterKey, empty_aad);
        if (!empty_decrypted.empty() || empty_encrypted.size() != 29 ||
            empty_encrypted[0] != 0x06)
            throw std::runtime_error("Empty-message round trip failed.");
        std::cout << "[PASS] Empty message with empty AAD\n";
        secure_clear(empty_encrypted);

        std::vector<uint8_t> changed_aad = aad;
        changed_aad[0] ^= 0x01;
        bool aad_detected = false;
        try {
            VoidCipher::decrypt(encrypted, masterKey, changed_aad);
        } catch (const std::runtime_error&) {
            aad_detected = true;
        }
        if (!aad_detected) throw std::runtime_error("AAD tampering was not detected.");
        std::cout << "[PASS] AAD tampering detected\n";

        std::vector<size_t> positions = {0, 1, 13, encrypted.size() - 16, encrypted.size() - 1};
        for (size_t pos : positions) {
            std::vector<uint8_t> tampered = encrypted;
            tampered[pos] ^= 0x01;
            bool detected = false;
            try {
                VoidCipher::decrypt(tampered, masterKey, aad);
            } catch (const std::runtime_error&) {
                detected = true;
            }
            if (!detected) throw std::runtime_error("Ciphertext tampering was not detected.");
        }
        std::cout << "[PASS] Version, nonce, ciphertext, and tag tampering detected\n";

        std::vector<uint8_t> wrong_key(32, 0x5a);
        bool wrong_key_rejected = false;
        try {
            VoidCipher::decrypt(encrypted, wrong_key, aad);
        } catch (const std::runtime_error&) {
            wrong_key_rejected = true;
        }
        if (!wrong_key_rejected) throw std::runtime_error("Wrong-key decrypt unexpectedly succeeded.");
        std::cout << "[PASS] Wrong master key rejected\n";

        {   // Phase 4: nonce uniqueness guard (CWE-323/329)
            std::vector<uint8_t> n1 = VoidCipher::encrypt(plaintext, masterKey, aad);
            std::vector<uint8_t> n2 = VoidCipher::encrypt(plaintext, masterKey, aad);
            if (n1.size() < 13 || n2.size() < 13 || std::memcmp(n1.data() + 1, n2.data() + 1, 12) == 0)
                throw std::runtime_error("Two encryptions reused the same AES-GCM nonce.");
            bool reuse_blocked = false;
            try { register_fresh_nonce(n1.data() + 1, 12); } catch (const std::runtime_error&) { reuse_blocked = true; }
            if (!reuse_blocked) throw std::runtime_error("Nonce reuse guard did not fire.");
            std::cout << "[PASS] AES-GCM nonce uniqueness guard\n";
        }

        std::vector<uint8_t> benchmark_plaintext(1024 * 1024, 0xA5);
        auto start = std::chrono::steady_clock::now();
        std::vector<uint8_t> benchmark_encrypted = VoidCipher::encrypt(benchmark_plaintext, masterKey, aad);
        std::vector<uint8_t> benchmark_decrypted = VoidCipher::decrypt(benchmark_encrypted, masterKey, aad);
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (benchmark_decrypted != benchmark_plaintext) throw std::runtime_error("Benchmark round-trip mismatch.");
        std::cout << "[PASS] 1 MiB round trip in " << elapsed << " ms\n";

#if defined(_WIN32)
        run_aead_comparison();
#endif

        secure_clear(masterKey);
        secure_clear(wrong_key);
        secure_clear(aad);
        secure_clear(plaintext);
        secure_clear(encrypted);
        secure_clear(decrypted);
        secure_clear(legacy_encrypted);
        secure_clear(legacy_decrypted);
        secure_clear(benchmark_plaintext);
        secure_clear(benchmark_encrypted);
        secure_clear(benchmark_decrypted);
        std::cout << "\nAll tests passed.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[FAIL] " << e.what() << "\n";
        return 1;
    }
}
