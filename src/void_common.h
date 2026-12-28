// Void Cipher v8.0 - shared primitives for network_node / network_client.
// Only standard libraries: OpenSSL (AES-256-GCM, HKDF-SHA256, SHA-256, RAND),
// liboqs (ML-KEM-768), ZeroMQ. No home-made cryptography except GF(2^8) Shamir
// sharing, which is byte-identical to the v7 implementation (poly 0x11B).
#pragma once

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <zmq.hpp>
#include <zmq_addon.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <ctime>
#include <memory>
#include <mutex>
#include <set>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(VOID_HAS_LIBOQS)
#include <oqs/oqs.h>
#endif

namespace void_cipher::v8 {

using Bytes = std::vector<uint8_t>;

struct VoidError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// ---------------------------------------------------------------- secrets
// Heap buffer that is mlock'ed (best effort) and cleansed on destruction.
class Secret {
public:
    Secret() = default;
    explicit Secret(size_t n) : v_(n) { lock(); }
    Secret(const uint8_t* p, size_t n) : v_(p, p + n) { lock(); }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    Secret(Secret&& o) noexcept : v_(std::move(o.v_)) { o.v_.clear(); }
    Secret& operator=(Secret&& o) noexcept {
        if (this != &o) { wipe(); v_ = std::move(o.v_); o.v_.clear(); }
        return *this;
    }
    ~Secret() { wipe(); }
    uint8_t* data() { return v_.data(); }
    const uint8_t* data() const { return v_.data(); }
    size_t size() const { return v_.size(); }
    uint8_t& operator[](size_t i) { return v_[i]; }
    const uint8_t& operator[](size_t i) const { return v_[i]; }
    void wipe() {
        if (!v_.empty()) { OPENSSL_cleanse(v_.data(), v_.size()); munlock(v_.data(), v_.size()); }
        v_.clear();
    }
private:
    void lock() { if (!v_.empty()) (void)mlock(v_.data(), v_.size()); }  // best effort
    Bytes v_;
};

inline void cleanse(Bytes& b) { if (!b.empty()) OPENSSL_cleanse(b.data(), b.size()); }

inline void random_fill(uint8_t* p, size_t n) {
    if (RAND_bytes(p, static_cast<int>(n)) != 1) throw VoidError("CSPRNG failure");
}
inline Bytes random_bytes(size_t n) { Bytes b(n); random_fill(b.data(), n); return b; }

inline std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
inline std::string hex(const Bytes& b) { return hex(b.data(), b.size()); }

inline Bytes sha256(const Bytes& a, const Bytes& b = {}) {
    Bytes in(a); in.insert(in.end(), b.begin(), b.end());
    Bytes out(32); unsigned len = 0;
    if (EVP_Digest(in.data(), in.size(), out.data(), &len, EVP_sha256(), nullptr) != 1 || len != 32)
        throw VoidError("SHA-256 failed");
    return out;
}

// Every AES-GCM nonce in v8 comes from here: 96 random bits from the OS CSPRNG, and a repeat within
// the process is fatal (CWE-323/329).
inline Bytes fresh_nonce12() {
    static std::mutex m;
    static std::set<std::string> seen;
    Bytes n = random_bytes(12);
    std::lock_guard<std::mutex> lock(m);
    if (seen.size() >= (1u << 20)) seen.clear();
    if (!seen.insert(std::string(n.begin(), n.end())).second)
        throw VoidError("AES-GCM nonce reuse detected; refusing to encrypt");
    return n;
}

// ---------------------------------------------------------- Shamir 3-of-5
// Split only. There is deliberately NO reconstruct function in v8: the master
// key is never reassembled by any node or client; recombination happens as a
// linear map inside the MPC program (see mpc/void_gcm_decrypt.mpc).
inline uint8_t gf256_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        r ^= static_cast<uint8_t>(a & (0U - (b & 1U)));
        const uint8_t hi = static_cast<uint8_t>(0U - (a >> 7));
        a = static_cast<uint8_t>(static_cast<uint8_t>(a << 1) ^ (0x1bU & hi));
        b >>= 1;
    }
    return r;
}

struct Share { uint8_t x; Secret y; };

inline std::vector<Share> shamir_split_3_of_5(const Secret& secret) {
    if (secret.size() == 0) throw VoidError("cannot split empty secret");
    Secret coef(secret.size() * 2);
    random_fill(coef.data(), coef.size());
    std::vector<Share> out;
    for (uint8_t x = 1; x <= 5; ++x) {
        Share s{x, Secret(secret.size())};
        const uint8_t x2 = gf256_mul(x, x);
        for (size_t i = 0; i < secret.size(); ++i)
            s.y[i] = static_cast<uint8_t>(secret[i] ^ gf256_mul(coef[2 * i], x) ^
                                          gf256_mul(coef[2 * i + 1], x2));
        out.push_back(std::move(s));
    }
    return out;
}

// ------------------------------------------------------------ AES-256-GCM
struct EvpCtxDel { void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); } };
using EvpCtx = std::unique_ptr<EVP_CIPHER_CTX, EvpCtxDel>;

// Returns ciphertext || 16-byte tag.
inline Bytes aead_seal(const uint8_t* key32, const Bytes& nonce12, const Bytes& aad,
                       const uint8_t* pt, size_t n) {
    if (nonce12.size() != 12) throw VoidError("GCM nonce must be 12 bytes");
    if (n > 0x7fffffffU || aad.size() > 0x7fffffffU) throw VoidError("GCM input too large");
    EvpCtx c(EVP_CIPHER_CTX_new());
    int len = 0;
    Bytes out(n + 16);
    if (!c || EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_EncryptInit_ex(c.get(), nullptr, nullptr, key32, nonce12.data()) != 1 ||
        (!aad.empty() && EVP_EncryptUpdate(c.get(), nullptr, &len, aad.data(), (int)aad.size()) != 1) ||
        (n && EVP_EncryptUpdate(c.get(), out.data(), &len, pt, (int)n) != 1) ||
        EVP_EncryptFinal_ex(c.get(), out.data() + n, &len) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + n) != 1)
        throw VoidError("AES-256-GCM encryption failed");
    return out;
}

// Input is ciphertext || tag. Throws on authentication failure.
inline Secret aead_open(const uint8_t* key32, const Bytes& nonce12, const Bytes& aad,
                        const Bytes& ct_tag) {
    if (nonce12.size() != 12 || ct_tag.size() < 16) throw VoidError("malformed AEAD input");
    const size_t n = ct_tag.size() - 16;
    if (n > 0x7fffffffU || aad.size() > 0x7fffffffU) throw VoidError("GCM input too large");
    EvpCtx c(EVP_CIPHER_CTX_new());
    Secret pt(n);
    int len = 0;
    Bytes tag(ct_tag.end() - 16, ct_tag.end());
    if (!c || EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_DecryptInit_ex(c.get(), nullptr, nullptr, key32, nonce12.data()) != 1 ||
        (!aad.empty() && EVP_DecryptUpdate(c.get(), nullptr, &len, aad.data(), (int)aad.size()) != 1) ||
        (n && EVP_DecryptUpdate(c.get(), pt.data(), &len, ct_tag.data(), (int)n) != 1) ||
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()) != 1 ||
        EVP_DecryptFinal_ex(c.get(), pt.data() + n, &len) != 1)
        throw VoidError("AEAD authentication failed");
    return pt;
}

// ---------------------------------------------------------- HKDF-SHA256
inline Secret hkdf_sha256(const Secret& ikm, const Bytes& salt, const std::string& info,
                          size_t out_len) {
    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (!kdf) throw VoidError("HKDF unavailable");
    EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) throw VoidError("HKDF context failed");
    char digest[] = "SHA256";
    OSSL_PARAM p[5];
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm.data()), ikm.size());
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size());
    p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                             const_cast<char*>(info.data()), info.size());
    p[4] = OSSL_PARAM_construct_end();
    Secret out(out_len);
    const int rc = EVP_KDF_derive(ctx, out.data(), out.size(), p);
    EVP_KDF_CTX_free(ctx);
    if (rc != 1) throw VoidError("HKDF derivation failed");
    return out;
}

// ----------------------------- hybrid KEM: X25519 + ML-KEM-768 (concatenation combiner)
// Node public key  = ML-KEM-768 pk (1184) || X25519 pk (32)
// KEM ciphertext   = ML-KEM-768 ct (1088) || client ephemeral X25519 pk (32)
// Shared secret    = ML-KEM ss (32) || X25519 ss (32), fed to HKDF with the full transcript
// (NIST SP 800-227 style hybrid). There is no negotiation: both components are always present,
// lengths are fixed, and failure of EITHER component aborts => no downgrade path (CWE-757).
struct KemKeypair { Bytes pub; Secret sec; };   // sec = ML-KEM sk (2400) || X25519 sk (32)
constexpr size_t kMlkemPk = 1184, kMlkemSk = 2400, kMlkemCt = 1088, kX25519 = 32;

struct PkeyDel { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
struct PctxDel { void operator()(EVP_PKEY_CTX* k) const { EVP_PKEY_CTX_free(k); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyDel>;

inline Pkey x25519_generate() {
    Pkey k(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
    if (!k) throw VoidError("X25519 keygen failed");
    return k;
}
inline Bytes x25519_raw_pub(EVP_PKEY* k) {
    size_t n = kX25519; Bytes b(n);
    if (EVP_PKEY_get_raw_public_key(k, b.data(), &n) != 1 || n != kX25519) throw VoidError("X25519 export failed");
    return b;
}
inline Secret x25519_derive(EVP_PKEY* priv, const uint8_t* peer_pub) {
    Pkey peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub, kX25519));
    std::unique_ptr<EVP_PKEY_CTX, PctxDel> ctx(priv ? EVP_PKEY_CTX_new(priv, nullptr) : nullptr);
    size_t n = kX25519; Secret ss(n);
    // OpenSSL fails the derivation for low-order peer points (all-zero output): treated as fatal.
    if (!peer || !ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) != 1 ||
        EVP_PKEY_derive(ctx.get(), ss.data(), &n) != 1 || n != kX25519)
        throw VoidError("X25519 key agreement failed");
    return ss;
}

#if defined(VOID_HAS_LIBOQS)
struct KemDel { void operator()(OQS_KEM* k) const { OQS_KEM_free(k); } };
inline std::unique_ptr<OQS_KEM, KemDel> kem_new() {
    std::unique_ptr<OQS_KEM, KemDel> k(OQS_KEM_new(OQS_KEM_alg_ml_kem_768));
    if (!k) throw VoidError("liboqs was built without ML-KEM-768 (need liboqs >= 0.12)");
    if (k->length_public_key != kMlkemPk || k->length_secret_key != kMlkemSk ||
        k->length_ciphertext != kMlkemCt || k->length_shared_secret != 32)
        throw VoidError("unexpected ML-KEM-768 parameter sizes");
    return k;
}
inline size_t kem_ct_len() { (void)kem_new(); return kMlkemCt + kX25519; }
inline KemKeypair kem_keygen() {
    auto k = kem_new();
    KemKeypair kp{Bytes(kMlkemPk), Secret(kMlkemSk + kX25519)};
    if (OQS_KEM_keypair(k.get(), kp.pub.data(), kp.sec.data()) != OQS_SUCCESS)
        throw VoidError("ML-KEM keygen failed");
    Pkey x = x25519_generate();
    const Bytes xp = x25519_raw_pub(x.get());
    kp.pub.insert(kp.pub.end(), xp.begin(), xp.end());
    size_t n = kX25519;
    if (EVP_PKEY_get_raw_private_key(x.get(), kp.sec.data() + kMlkemSk, &n) != 1 || n != kX25519)
        throw VoidError("X25519 private export failed");
    return kp;
}
inline Secret kem_encaps(const Bytes& pub, Bytes& ct_out) {
    auto k = kem_new();
    if (pub.size() != kMlkemPk + kX25519) throw VoidError("bad hybrid public key length");
    ct_out.assign(kMlkemCt, 0);
    Secret ss(64);
    if (OQS_KEM_encaps(k.get(), ct_out.data(), ss.data(), pub.data()) != OQS_SUCCESS)
        throw VoidError("ML-KEM encapsulation failed");
    Pkey eph = x25519_generate();
    const Bytes ep = x25519_raw_pub(eph.get());
    Secret xs = x25519_derive(eph.get(), pub.data() + kMlkemPk);
    std::memcpy(ss.data() + 32, xs.data(), 32);
    ct_out.insert(ct_out.end(), ep.begin(), ep.end());
    return ss;
}
inline Secret kem_decaps(const Bytes& ct, const Secret& sec) {
    auto k = kem_new();
    if (ct.size() != kMlkemCt + kX25519 || sec.size() != kMlkemSk + kX25519)
        throw VoidError("bad hybrid KEM input length");
    Secret ss(64);
    if (OQS_KEM_decaps(k.get(), ss.data(), ct.data(), sec.data()) != OQS_SUCCESS)
        throw VoidError("ML-KEM decapsulation failed");
    Pkey priv(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, sec.data() + kMlkemSk, kX25519));
    if (!priv) throw VoidError("X25519 private key load failed");
    Secret xs = x25519_derive(priv.get(), ct.data() + kMlkemCt);
    std::memcpy(ss.data() + 32, xs.data(), 32);
    return ss;
}
#else
[[noreturn]] inline void kem_unavailable() {
    throw VoidError("FAIL-CLOSED: built without liboqs (VOID_HAS_LIBOQS). Hybrid X25519+ML-KEM-768 is "
                    "unavailable, so no key material may be transmitted. See HUMAN_TASKS.md.");
}
inline size_t kem_ct_len() { kem_unavailable(); }
inline KemKeypair kem_keygen() { kem_unavailable(); }
inline Secret kem_encaps(const Bytes&, Bytes&) { kem_unavailable(); }
inline Secret kem_decaps(const Bytes&, const Secret&) { kem_unavailable(); }
#endif

// ----------------------------------------------------- hybrid-less KEM channel
// One fresh ML-KEM encapsulation per request => per-request single-use keys,
// direction-separated, bound to the recipient node's public key.
struct Channel { Bytes kem_ct; Secret k_req, k_resp; };

inline void derive_channel_keys(const Secret& ss, const Bytes& kem_ct, const Bytes& node_pub,
                                Secret& k_req, Secret& k_resp) {
    const Bytes pub_hash = sha256(node_pub);
    const std::string tag(pub_hash.begin(), pub_hash.end());
    k_req = hkdf_sha256(ss, kem_ct, "VoidCipher-v8/X25519+MLKEM768/req/" + tag, 32);
    k_resp = hkdf_sha256(ss, kem_ct, "VoidCipher-v8/X25519+MLKEM768/resp/" + tag, 32);
}

inline Bytes with_prefix(const char* p, const Bytes& b) {
    Bytes out(p, p + std::strlen(p));
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

// ----------------------------------------------------------- serialization
class Writer {
public:
    ~Writer() { cleanse(b_); }
    void u8(uint8_t v) { b_.push_back(v); }
    void u16(uint16_t v) { b_.push_back(v >> 8); b_.push_back(v & 0xff); }
    void u32(uint32_t v) { for (int s = 24; s >= 0; s -= 8) b_.push_back((v >> s) & 0xff); }
    void raw(const uint8_t* p, size_t n) { b_.insert(b_.end(), p, p + n); }
    void raw(const Bytes& v) { raw(v.data(), v.size()); }
    void blob(const uint8_t* p, size_t n) { u32(static_cast<uint32_t>(n)); raw(p, n); }
    void blob(const Bytes& v) { blob(v.data(), v.size()); }
    const Bytes& bytes() const { return b_; }
private:
    Bytes b_;
};

class Reader {
public:
    Reader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    explicit Reader(const Bytes& b) : Reader(b.data(), b.size()) {}
    explicit Reader(const Secret& s) : Reader(s.data(), s.size()) {}
    uint8_t u8() { need(1); return p_[o_++]; }
    uint16_t u16() { uint16_t a = u8(); return static_cast<uint16_t>((a << 8) | u8()); }
    uint32_t u32() { uint32_t a = 0; for (int i = 0; i < 4; ++i) a = (a << 8) | u8(); return a; }
    Bytes raw(size_t n) { need(n); Bytes r(p_ + o_, p_ + o_ + n); o_ += n; return r; }
    Bytes blob(size_t max_len) {
        const uint32_t n = u32();
        if (n > max_len) throw VoidError("field exceeds maximum length");
        return raw(n);
    }
    void done() const { if (o_ != n_) throw VoidError("trailing bytes in message"); }
private:
    void need(size_t n) const { if (n > n_ - o_) throw VoidError("truncated message"); }
    const uint8_t* p_; size_t n_; size_t o_ = 0;
};

// ------------------------------------------------- key cryptoperiod metadata (CWE-320/324)
// <key>.meta holds "created=<unix>\nexpires=<unix>\n". Using a key outside that window, or without
// metadata, is a hard error (fail-closed).
inline void write_key_meta(const std::string& path, long days) {
    const long now = static_cast<long>(std::time(nullptr));
    const std::string t = "created=" + std::to_string(now) + "\nexpires=" + std::to_string(now + days * 86400L) + "\n";
    std::ofstream f(path, std::ios::trunc);
    if (!f) throw VoidError("cannot write " + path);
    f << t;
}
inline void check_key_meta(const std::string& path) {
    std::ifstream f(path);
    if (!f) throw VoidError("missing key metadata " + path + " (cryptoperiod unknown): refusing to use key");
    long created = -1, expires = -1; std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("created=", 0) == 0) created = std::atol(line.c_str() + 8);
        if (line.rfind("expires=", 0) == 0) expires = std::atol(line.c_str() + 8);
    }
    const long now = static_cast<long>(std::time(nullptr));
    if (created < 0 || expires <= created) throw VoidError("corrupt key metadata " + path);
    if (now < created) throw VoidError("key not yet valid (clock skew?): " + path);
    if (now >= expires) throw VoidError("key past its cryptoperiod, rotate it: " + path);
}

// ----------------------------------------------------------------- files
inline Bytes read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw VoidError("cannot open " + path);
    return Bytes(std::istreambuf_iterator<char>(f), {});
}
inline void write_file(const std::string& path, const Bytes& data, mode_t mode) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw VoidError("cannot write " + path);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    f.close();
    if (chmod(path.c_str(), mode) != 0) throw VoidError("chmod failed for " + path);
}

// ------------------------------------------------------------- ZeroMQ I/O
inline void send_frames(zmq::socket_t& s, const std::vector<Bytes>& frames) {
    std::vector<zmq::message_t> msgs;
    for (const auto& f : frames) msgs.emplace_back(f.data(), f.size());
    if (!zmq::send_multipart(s, msgs)) throw VoidError("ZeroMQ send failed");
}
inline std::optional<std::vector<Bytes>> recv_frames(zmq::socket_t& s) {
    std::vector<zmq::message_t> msgs;
    auto r = zmq::recv_multipart(s, std::back_inserter(msgs));
    if (!r) return std::nullopt;  // timeout
    std::vector<Bytes> out;
    for (auto& m : msgs) {
        const auto* p = static_cast<const uint8_t*>(m.data());
        out.emplace_back(p, p + m.size());
    }
    return out;
}

// --------------------------------------------------------- request framing
enum MsgType : uint8_t { kStoreShare = 1, kDecrypt = 2 };
enum Status : uint8_t { kOk = 0, kError = 1, kAuthFail = 2 };
constexpr size_t kMaxCt = 64, kMaxAad = 32;

// Client side: wraps `body` for the node owning `node_pub`.
inline std::vector<Bytes> seal_request(const Bytes& node_pub, MsgType type, const Bytes& body,
                                       Channel& ch_out) {
    // ---------------------------------------------------------------------
    // STORE-NOW-DECRYPT-LATER MITIGATION: the AEAD key is derived from BOTH an
    // ML-KEM-768 (FIPS 203) and an X25519 shared secret (hybrid). A recorded
    // transcript cannot be opened later by a quantum adversary who breaks X25519,
    // and a flaw in the newer ML-KEM cannot expose it to a classical attacker either.
    // (Confidentiality only; node authenticity comes from the pinned node public
    // key, client authorization is out of scope - see HUMAN_TASKS.md.)
    // ---------------------------------------------------------------------
    Secret ss = kem_encaps(node_pub, ch_out.kem_ct);
    derive_channel_keys(ss, ch_out.kem_ct, node_pub, ch_out.k_req, ch_out.k_resp);
    Writer w; w.u8(type); w.raw(body);
    const Bytes nonce = fresh_nonce12();
    Bytes ct = aead_seal(ch_out.k_req.data(), nonce, with_prefix("VC8Q", ch_out.kem_ct),
                         w.bytes().data(), w.bytes().size());
    return {ch_out.kem_ct, nonce, ct};
}

// Client side: opens a node reply. Returns {status, body}.
inline std::pair<uint8_t, Secret> open_reply(const Channel& ch, const std::vector<Bytes>& f) {
    if (f.size() != 2) throw VoidError("node returned an error or malformed reply");
    Secret pt = aead_open(ch.k_resp.data(), f[0], with_prefix("VC8R", ch.kem_ct), f[1]);
    if (pt.size() < 1) throw VoidError("empty reply");
    return {pt[0], Secret(pt.data() + 1, pt.size() - 1)};
}

}  // namespace void_cipher::v8
