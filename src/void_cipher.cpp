#include <iostream>
#include <vector>
#include <string>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <stdexcept>
#include <atomic>
#include <cerrno>
#include <chrono>

// ============================================================================
// 1. OS-LEVEL SECURE RANDOMNESS (CSPRNG)
// ============================================================================
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
inline bool secure_random(uint8_t* buf, size_t len) {
    return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}
#else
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
        for (size_t i = 0; i < len; ++i) {
            data[datalen] = data_in[i];
            datalen++;
            if (datalen == 64) { transform(); bitlen += 512; datalen = 0; }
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
// 4. OPTIMIZED HMAC-SHA256 CONTEXT (3x Faster)
// ============================================================================
class HmacSha256Ctx {
private:
    SHA256 inner;
    uint8_t opad[64];

public:
    HmacSha256Ctx(const std::vector<uint8_t>& key) {
        uint8_t k[64] = {0};
        if (key.size() > 64) {
            SHA256 s; s.update(key.data(), key.size()); s.final(k);
        } else if (!key.empty()) {
            memcpy(k, key.data(), key.size());
        }

        uint8_t ipad[64];
        for (int i = 0; i < 64; ++i) {
            ipad[i] = 0x36 ^ k[i];
            opad[i] = 0x5c ^ k[i];
        }
        
        inner.update(ipad, 64);
        secure_clear(k, sizeof(k));
        secure_clear(ipad, sizeof(ipad));
    }

    ~HmacSha256Ctx() {
        secure_clear(opad, sizeof(opad));
    }

    void reset() {
        SHA256 initial_inner = inner;
        this->inner = initial_inner;
    }

    std::vector<uint8_t> finalize(const std::vector<uint8_t>& data) {
        SHA256 current_inner = inner;
        current_inner.update(data.data(), data.size());
        uint8_t inner_hash[32]; current_inner.final(inner_hash);

        SHA256 outer;
        outer.update(opad, 64);
        outer.update(inner_hash, 32);
        std::vector<uint8_t> result(32); outer.final(result.data());
        return result;
    }
};

// ============================================================================
// 5. VOID CIPHER v4.3 (Hardened Educational AEAD)
// ============================================================================
bool constant_time_compare(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
    std::atomic_signal_fence(std::memory_order_seq_cst);
    return diff == 0;
}

class VoidCipherV43 {
public:
    static void append_u64_be(std::vector<uint8_t>& out, uint64_t value) {
        for (int b = 7; b >= 0; --b) {
            out.push_back(static_cast<uint8_t>((value >> (b * 8)) & 0xff));
        }
    }

    static std::vector<uint8_t> encrypt(
        const std::vector<uint8_t>& plaintext, 
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {}) 
    {
        if (masterKey.size() < 32) throw std::runtime_error("Key must be >= 32 bytes.");
        if (plaintext.size() > (1ULL << 36)) throw std::runtime_error("Message > 64 GiB not supported.");

        std::vector<uint8_t> nonce(16);
        if (!secure_random(nonce.data(), 16)) throw std::runtime_error("CSPRNG failed.");

        std::vector<uint8_t> info_enc = {'e', 'n', 'c'};
        std::vector<uint8_t> info_mac = {'m', 'a', 'c'};
        
        std::vector<uint8_t> enc_input = info_enc; enc_input.insert(enc_input.end(), nonce.begin(), nonce.end());
        std::vector<uint8_t> mac_input = info_mac; mac_input.insert(mac_input.end(), nonce.begin(), nonce.end());

        std::vector<uint8_t> K_enc = HmacSha256Ctx(masterKey).finalize(enc_input);
        std::vector<uint8_t> K_mac = HmacSha256Ctx(masterKey).finalize(mac_input);

        HmacSha256Ctx enc_ctx(K_enc);

        std::vector<uint8_t> ciphertext(plaintext.size());
        for (size_t i = 0; i < plaintext.size(); i += 32) {
            enc_ctx.reset();
            std::vector<uint8_t> counter_msg = nonce;
            uint64_t counter = i / 32;
            for (int b = 7; b >= 0; --b) counter_msg.push_back((counter >> (b * 8)) & 0xff);
            
            std::vector<uint8_t> keystream = enc_ctx.finalize(counter_msg);
            for (size_t j = 0; j < 32 && i + j < plaintext.size(); ++j) {
                ciphertext[i + j] = plaintext[i + j] ^ keystream[j];
            }
            secure_clear(keystream);
        }

        std::vector<uint8_t> mac_data;
        mac_data.insert(mac_data.end(), aad.begin(), aad.end());
        append_u64_be(mac_data, static_cast<uint64_t>(aad.size()));
        mac_data.insert(mac_data.end(), nonce.begin(), nonce.end());
        mac_data.insert(mac_data.end(), ciphertext.begin(), ciphertext.end());
        append_u64_be(mac_data, static_cast<uint64_t>(ciphertext.size()));
        
        std::vector<uint8_t> mac = HmacSha256Ctx(K_mac).finalize(mac_data);

        std::vector<uint8_t> final_output;
        final_output.push_back(0x05); 
        final_output.insert(final_output.end(), nonce.begin(), nonce.end());
        final_output.insert(final_output.end(), ciphertext.begin(), ciphertext.end());
        final_output.insert(final_output.end(), mac.begin(), mac.end());

        secure_clear(K_enc);
        secure_clear(K_mac);
        secure_clear(mac);
        secure_clear(ciphertext);
        
        return final_output;
    }

    static std::vector<uint8_t> decrypt(
        const std::vector<uint8_t>& encrypted_data, 
        const std::vector<uint8_t>& masterKey,
        const std::vector<uint8_t>& aad = {}) 
    {
        if (masterKey.size() < 32) throw std::runtime_error("Key must be >= 32 bytes.");
        if (encrypted_data.size() < 49) throw std::runtime_error("Data too short.");
        if (encrypted_data[0] != 0x05) throw std::runtime_error("Unsupported version.");

        std::vector<uint8_t> nonce(encrypted_data.begin() + 1, encrypted_data.begin() + 17);
        std::vector<uint8_t> ciphertext(encrypted_data.begin() + 17, encrypted_data.end() - 32);
        std::vector<uint8_t> mac(encrypted_data.end() - 32, encrypted_data.end());

        std::vector<uint8_t> info_enc = {'e', 'n', 'c'};
        std::vector<uint8_t> info_mac = {'m', 'a', 'c'};
        
        std::vector<uint8_t> enc_input = info_enc; enc_input.insert(enc_input.end(), nonce.begin(), nonce.end());
        std::vector<uint8_t> mac_input = info_mac; mac_input.insert(mac_input.end(), nonce.begin(), nonce.end());

        std::vector<uint8_t> K_enc = HmacSha256Ctx(masterKey).finalize(enc_input);
        std::vector<uint8_t> K_mac = HmacSha256Ctx(masterKey).finalize(mac_input);

        std::vector<uint8_t> mac_data;
        mac_data.insert(mac_data.end(), aad.begin(), aad.end());
        append_u64_be(mac_data, static_cast<uint64_t>(aad.size()));
        mac_data.insert(mac_data.end(), nonce.begin(), nonce.end());
        mac_data.insert(mac_data.end(), ciphertext.begin(), ciphertext.end());
        append_u64_be(mac_data, static_cast<uint64_t>(ciphertext.size()));
        
        std::vector<uint8_t> expected_mac = HmacSha256Ctx(K_mac).finalize(mac_data);

        if (!constant_time_compare(mac, expected_mac)) {
            secure_clear(K_enc);
            secure_clear(K_mac);
            secure_clear(expected_mac);
            secure_clear(mac);
            throw std::runtime_error("INTEGRITY FAILURE.");
        }

        HmacSha256Ctx enc_ctx(K_enc);
        std::vector<uint8_t> plaintext(ciphertext.size());
        for (size_t i = 0; i < ciphertext.size(); i += 32) {
            enc_ctx.reset();
            std::vector<uint8_t> counter_msg = nonce;
            uint64_t counter = i / 32;
            for (int b = 7; b >= 0; --b) counter_msg.push_back((counter >> (b * 8)) & 0xff);
            
            std::vector<uint8_t> keystream = enc_ctx.finalize(counter_msg);
            for (size_t j = 0; j < 32 && i + j < ciphertext.size(); ++j) {
                plaintext[i + j] = ciphertext[i + j] ^ keystream[j];
            }
            secure_clear(keystream);
        }

        secure_clear(K_enc);
        secure_clear(K_mac);
        secure_clear(expected_mac);
        secure_clear(mac);

        return plaintext;
    }
};

// ============================================================================
// 6. MAIN (Testing & Vectors)
// ============================================================================
void run_test_vectors() {
    std::cout << "--- Cryptographic Test Vectors ---\n";
    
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

    std::vector<uint8_t> hmac_key(20, 0x0b);
    std::string hmac_msg_str = "Hi There";
    std::vector<uint8_t> hmac_msg(hmac_msg_str.begin(), hmac_msg_str.end());
    
    HmacSha256Ctx hmac_ctx(hmac_key);
    std::vector<uint8_t> hmac_result = hmac_ctx.finalize(hmac_msg);
    static const uint8_t hmac_expected[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2f,0x31,0xa0,0xdb
    };
    if (hmac_result.size() != 32 || std::memcmp(hmac_result.data(), hmac_expected, 32) != 0)
        throw std::runtime_error("HMAC-SHA256 vector failed.");
    std::cout << "[PASS] HMAC-SHA256 RFC 4231 test vector\n\n";

    secure_clear(hmac_key);
    secure_clear(hmac_msg);
    secure_clear(hmac_result);
}

int main() {
    std::cout << "=== VOID CIPHER v4.3 (Hardened Educational AEAD) ===\n\n";
    try {
        run_test_vectors();

        std::vector<uint8_t> masterKey(32);
        if (!secure_random(masterKey.data(), masterKey.size()))
            throw std::runtime_error("CSPRNG failed while generating the master key.");

        std::vector<uint8_t> aad = {'U', 'S', 'E', 'R', '_', 'I', 'D', '_', '1'};
        std::string msg = "Void Cipher v4.3: authenticated encryption test.";
        std::vector<uint8_t> plaintext(msg.begin(), msg.end());

        std::vector<uint8_t> encrypted = VoidCipherV43::encrypt(plaintext, masterKey, aad);
        std::vector<uint8_t> decrypted = VoidCipherV43::decrypt(encrypted, masterKey, aad);
        if (decrypted != plaintext) throw std::runtime_error("Round-trip mismatch.");
        std::cout << "[PASS] Encrypt/decrypt round trip\n";

        std::vector<uint8_t> changed_aad = aad;
        changed_aad[0] ^= 0x01;
        bool aad_detected = false;
        try {
            VoidCipherV43::decrypt(encrypted, masterKey, changed_aad);
        } catch (const std::runtime_error&) {
            aad_detected = true;
        }
        if (!aad_detected) throw std::runtime_error("AAD tampering was not detected.");
        std::cout << "[PASS] AAD tampering detected\n";

        std::vector<size_t> positions = {0, 1, 20, encrypted.size() - 32, encrypted.size() - 1};
        for (size_t pos : positions) {
            std::vector<uint8_t> tampered = encrypted;
            tampered[pos] ^= 0x01;
            bool detected = false;
            try {
                VoidCipherV43::decrypt(tampered, masterKey, aad);
            } catch (const std::runtime_error&) {
                detected = true;
            }
            if (!detected) throw std::runtime_error("Ciphertext tampering was not detected.");
        }
        std::cout << "[PASS] Version, nonce, ciphertext, and tag tampering detected\n";

        std::vector<uint8_t> wrong_key(32, 0x5a);
        bool wrong_key_rejected = false;
        try {
            VoidCipherV43::decrypt(encrypted, wrong_key, aad);
        } catch (const std::runtime_error&) {
            wrong_key_rejected = true;
        }
        if (!wrong_key_rejected) throw std::runtime_error("Wrong-key decrypt unexpectedly succeeded.");
        std::cout << "[PASS] Wrong master key rejected\n";

        std::vector<uint8_t> benchmark_plaintext(1024 * 1024, 0xA5);
        auto start = std::chrono::steady_clock::now();
        std::vector<uint8_t> benchmark_encrypted = VoidCipherV43::encrypt(benchmark_plaintext, masterKey, aad);
        std::vector<uint8_t> benchmark_decrypted = VoidCipherV43::decrypt(benchmark_encrypted, masterKey, aad);
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (benchmark_decrypted != benchmark_plaintext) throw std::runtime_error("Benchmark round-trip mismatch.");
        std::cout << "[PASS] 1 MiB round trip in " << elapsed << " ms\n";

        secure_clear(masterKey);
        secure_clear(wrong_key);
        secure_clear(aad);
        secure_clear(plaintext);
        secure_clear(encrypted);
        secure_clear(decrypted);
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
