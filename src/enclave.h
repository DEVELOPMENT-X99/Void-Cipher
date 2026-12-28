// Void Cipher v8.0 - hardware enclave readiness (INTERFACE ONLY, fail-closed).
//
// No SGX / TrustZone / SEV backend exists in this project and none is claimed. make_enclave()
// refuses to return anything unless the operator explicitly passes --allow-software-enclave, and even
// then the software fallback offers NO protection against an attacker with root or memory access
// (its sealing key lives in the same process) and can never attest.
//
// HUMAN ACTION REQUIRED: SGX/TrustZone SDK + capable hardware, then a class deriving from IEnclave.
#pragma once

#include "void_common.h"

namespace void_cipher::v8 {

struct EnclaveUnavailable : VoidError {
    using VoidError::VoidError;
};

class IEnclave {
public:
    virtual ~IEnclave() = default;
    virtual std::string name() const = 0;
    virtual bool hardware_backed() const = 0;
    virtual void init() = 0;
    // Binds `data` to this enclave instance and to `label`; returns an opaque blob.
    virtual Bytes seal(const Secret& data, const std::string& label) = 0;
    virtual Secret unseal(const Bytes& blob, const std::string& label) = 0;
    // Hardware quote over a verifier-chosen challenge. Software backends must throw.
    virtual Bytes attest(const Bytes& challenge) = 0;
};

// Development-only fallback. Key material sits in ordinary process memory.
class SoftwareEnclave final : public IEnclave {
public:
    std::string name() const override { return "software-enclave (NO hardware isolation)"; }
    bool hardware_backed() const override { return false; }
    void init() override {
        key_ = Secret(32);
        random_fill(key_.data(), key_.size());
        ready_ = true;
    }
    Bytes seal(const Secret& data, const std::string& label) override {
        need_ready();
        const Bytes nonce = fresh_nonce12();
        Bytes ct = aead_seal(key_.data(), nonce, aad(label), data.data(), data.size());
        Bytes blob{1};                                   // format version
        blob.insert(blob.end(), nonce.begin(), nonce.end());
        blob.insert(blob.end(), ct.begin(), ct.end());
        return blob;
    }
    Secret unseal(const Bytes& blob, const std::string& label) override {
        need_ready();
        if (blob.size() < 1 + 12 + 16 || blob[0] != 1) throw VoidError("unseal failed");
        const Bytes nonce(blob.begin() + 1, blob.begin() + 13);
        const Bytes ct(blob.begin() + 13, blob.end());
        try {
            return aead_open(key_.data(), nonce, aad(label), ct);
        } catch (const VoidError&) {
            throw VoidError("unseal failed");            // uniform error: wrong label, tamper, wrong enclave
        }
    }
    Bytes attest(const Bytes&) override {
        throw EnclaveUnavailable("FAIL-CLOSED: a software enclave cannot produce a hardware attestation. "
                                 "HUMAN ACTION REQUIRED: SGX/TrustZone SDK + capable hardware.");
    }
private:
    static Bytes aad(const std::string& label) { const std::string s = "VC8-SEAL|" + label; return Bytes(s.begin(), s.end()); }
    void need_ready() const { if (!ready_) throw EnclaveUnavailable("enclave not initialised"); }
    Secret key_;
    bool ready_ = false;
};

inline std::unique_ptr<IEnclave> make_enclave(bool allow_software_enclave) {
    // No hardware backend is compiled in. Add one here when the SDK and hardware exist.
    if (!allow_software_enclave)
        throw EnclaveUnavailable("FAIL-CLOSED: no hardware enclave backend is available. "
                                 "HUMAN ACTION REQUIRED: SGX/TrustZone SDK + capable hardware. "
                                 "For development only, pass --allow-software-enclave "
                                 "(gives NO protection against root or memory access).");
    auto e = std::make_unique<SoftwareEnclave>();
    e->init();
    return e;
}

}  // namespace void_cipher::v8
