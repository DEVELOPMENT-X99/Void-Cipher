// Void Cipher v8.0 - network node.
//   network_node keygen --id N --dir KEYDIR
//   network_node serve  --id N --bind tcp://0.0.0.0:556N --dir KEYDIR
//                       --mpc-root MPSPDZ --mpc-program-dir DIR --mpc-host0 HOST [--mpc-port P]
//                       [--mpc-timeout S] [--no-mpc]
//   network_node selftest --dir KEYDIR            (hybrid KEM, channel, enclave interface checks)
//   network_node enclave-check [--allow-software-enclave]   (fail-closed unless the flag is given)
//
// A node stores ONE Shamir share (in locked RAM only) and takes part in the 3-party
// MPC decryption. It never reconstructs the master key.

#include "enclave.h"
#include "mpc_backend.h"

#include <filesystem>
#include <iostream>
#include <map>
#include <unordered_set>

using namespace void_cipher::v8;

namespace {

std::map<std::string, std::string> parse_args(int argc, char** argv, int first) {
    std::map<std::string, std::string> a;
    for (int i = first; i < argc; ++i) {
        std::string k = argv[i];
        if (k.rfind("--", 0) != 0) throw VoidError("unexpected argument: " + k);
        k = k.substr(2);
        if (k == "no-mpc" || k == "allow-software-enclave") { a[k] = "1"; continue; }
        if (i + 1 >= argc) throw VoidError("missing value for --" + k);
        a[k] = argv[++i];
    }
    return a;
}
std::string need(const std::map<std::string, std::string>& a, const std::string& k) {
    auto it = a.find(k);
    if (it == a.end()) throw VoidError("missing required option --" + k);
    return it->second;
}
std::string opt(const std::map<std::string, std::string>& a, const std::string& k, const std::string& d) {
    auto it = a.find(k);
    return it == a.end() ? d : it->second;
}

std::string key_path(const std::string& dir, int id, const char* ext) {
    return dir + "/node" + std::to_string(id) + ".kem." + ext;
}

struct StoredShare { uint8_t x; Secret y; };

class Node {
public:
    Node(int id, const std::string& dir, std::unique_ptr<RealMPCBackend> backend)
        : id_(id), backend_(std::move(backend)) {
        struct stat st{};
        const std::string sec_path = key_path(dir, id, "sec");
        if (stat(sec_path.c_str(), &st) != 0) throw VoidError("missing " + sec_path + " (run keygen)");
        if ((st.st_mode & 077) != 0) throw VoidError(sec_path + " must be mode 0600");
        check_key_meta(key_path(dir, id, "meta"));            // cryptoperiod: fail-closed when expired
        pub_ = read_file(key_path(dir, id, "pub"));
        Bytes s = read_file(sec_path);
        sec_ = Secret(s.data(), s.size());
        cleanse(s);
    }

    // Always returns a frame list ready to send (REP sockets must answer).
    std::vector<Bytes> handle(const std::vector<Bytes>& f) {
        try {
            if (f.size() != 3 || f[0].size() != kem_ct_len() || f[1].size() != 12)
                throw VoidError("malformed envelope");
            const Bytes& kem_ct = f[0];
            const std::string replay_key = hex(sha256(kem_ct));
            Secret ss = kem_decaps(kem_ct, sec_);
            Secret k_req, k_resp;
            derive_channel_keys(ss, kem_ct, pub_, k_req, k_resp);
            Secret plain = aead_open(k_req.data(), f[1], with_prefix("VC8Q", kem_ct), f[2]);
            if (!seen_.insert(replay_key).second) throw VoidError("replayed request");  // after auth
            if (seen_.size() > 100000) seen_.clear();

            uint8_t status = kError;
            Secret body;
            try {
                std::tie(status, body) = dispatch(plain);
            } catch (const std::exception& e) {
                std::cerr << "[node " << id_ << "] request failed: " << e.what() << "\n";
                status = kError;
            }
            Writer w; w.u8(status); w.raw(body.data(), body.size());
            const Bytes nonce = fresh_nonce12();
            Bytes ct = aead_seal(k_resp.data(), nonce, with_prefix("VC8R", kem_ct),
                                 w.bytes().data(), w.bytes().size());
            return {nonce, ct};
        } catch (const std::exception& e) {
            std::cerr << "[node " << id_ << "] rejected envelope: " << e.what() << "\n";
            return {Bytes{'V', 'C', '8', 'E'}};   // no detail leaked to unauthenticated peers
        }
    }

private:
    std::pair<uint8_t, Secret> dispatch(const Secret& plain) {
        Reader r(plain);
        const uint8_t type = r.u8();
        if (type == kStoreShare) return store_share(r);
        if (type == kDecrypt) return decrypt(r);
        throw VoidError("unknown message type");
    }

    std::pair<uint8_t, Secret> store_share(Reader& r) {
        const std::string session = hex(r.raw(16));
        const uint8_t x = r.u8();
        Bytes y = r.blob(32);
        r.done();
        if (x != id_ || y.size() != 32) { cleanse(y); throw VoidError("share does not belong to this node"); }
        if (shares_.count(session)) { cleanse(y); throw VoidError("session already provisioned"); }
        if (shares_.size() >= 1024) { cleanse(y); throw VoidError("share store full"); }
        shares_.emplace(session, StoredShare{x, Secret(y.data(), y.size())});
        cleanse(y);
        std::cerr << "[node " << id_ << "] stored share for session " << session.substr(0, 8) << "...\n";
        return {kOk, Secret()};
    }

    std::pair<uint8_t, Secret> decrypt(Reader& r) {
        if (!backend_) throw MpcUnavailable("FAIL-CLOSED: node started with --no-mpc");
        const std::string session = hex(r.raw(16));
        const Bytes q = r.raw(3);
        MpcJob job;
        job.nonce = r.raw(12);
        job.tag = r.raw(16);
        job.ct = r.blob(kMaxCt);
        job.aad = r.blob(kMaxAad);
        r.done();
        job.xs = {q[0], q[1], q[2]};
        auto it = shares_.find(session);
        if (it == shares_.end()) throw VoidError("no share for session");
        job.party_index = 3;
        for (size_t i = 0; i < 3; ++i) if (job.xs[i] == id_) job.party_index = i;
        if (job.party_index == 3) throw VoidError("this node is not in the requested quorum");
        job.key_share = &it->second.y;

        std::cerr << "[node " << id_ << "] MPC decrypt, party " << job.party_index << " via "
                  << backend_->name() << "\n";
        MpcResult res = backend_->decrypt_aes256_gcm(job);
        if (job.party_index != 0) return {kOk, Secret()};          // only party 0 learns verdict + plaintext
        if (!res.authentic) return {kAuthFail, Secret()};
        return {kOk, std::move(res.plaintext)};
    }

    int id_;
    std::unique_ptr<RealMPCBackend> backend_;
    Bytes pub_;
    Secret sec_;
    std::map<std::string, StoredShare> shares_;
    std::unordered_set<std::string> seen_;
};

int cmd_keygen(const std::map<std::string, std::string>& a) {
    const int id = std::stoi(need(a, "id"));
    if (id < 1 || id > 5) throw VoidError("--id must be 1..5");
    const std::string dir = need(a, "dir");
    KemKeypair kp = kem_keygen();
    write_file(key_path(dir, id, "pub"), kp.pub, 0644);
    write_file(key_path(dir, id, "sec"), Bytes(kp.sec.data(), kp.sec.data() + kp.sec.size()), 0600);
    const long days = std::stol(opt(a, "cryptoperiod-days", "90"));
    if (days < 1 || days > 730) throw VoidError("--cryptoperiod-days must be 1..730");
    write_key_meta(key_path(dir, id, "meta"), days);
    std::cout << "wrote " << key_path(dir, id, "pub") << " (distribute to clients out of band)\n"
              << "pubkey SHA-256: " << hex(sha256(kp.pub)) << "\n";
    return 0;
}

int cmd_selftest(const std::map<std::string, std::string>&) {
    auto open_with = [](const Secret& req_key, const Bytes& nonce, const Bytes& sealed) {
        try { aead_open(req_key.data(), nonce, {}, sealed); return true; } catch (const VoidError&) { return false; }
    };
    auto derive = [](const Secret& ss, const Bytes& ct, const Bytes& pub) {
        Secret rq, rs; derive_channel_keys(ss, ct, pub, rq, rs); return rq;
    };
    KemKeypair kp = kem_keygen();
    Channel ch;
    Secret ss = kem_encaps(kp.pub, ch.kem_ct);
    const Bytes nonce = random_bytes(12), msg{1, 2, 3, 4};
    Secret k_send = derive(ss, ch.kem_ct, kp.pub);
    const Bytes sealed = aead_seal(k_send.data(), nonce, {}, msg.data(), msg.size());

    // 1. honest round trip
    Secret k_recv = derive(kem_decaps(ch.kem_ct, kp.sec), ch.kem_ct, kp.pub);
    Secret opened = aead_open(k_recv.data(), nonce, {}, sealed);
    if (opened.size() != 4 || std::memcmp(opened.data(), msg.data(), 4) != 0) throw VoidError("selftest: round trip mismatch");
    std::cout << "[PASS] hybrid X25519+ML-KEM-768 round trip\n";

    // 2. tampered ML-KEM ciphertext: ML-KEM decaps "succeeds" (implicit rejection) but the key differs
    Bytes bad = ch.kem_ct; bad[10] ^= 1;
    if (open_with(derive(kem_decaps(bad, kp.sec), bad, kp.pub), nonce, sealed)) throw VoidError("selftest: tampered ML-KEM ct accepted");
    std::cout << "[PASS] tampered ML-KEM ciphertext rejected\n";

    // 3. tampered X25519 component
    bad = ch.kem_ct; bad[kMlkemCt + 5] ^= 1;
    bool x_rejected = false;
    try { x_rejected = !open_with(derive(kem_decaps(bad, kp.sec), bad, kp.pub), nonce, sealed); }
    catch (const VoidError&) { x_rejected = true; }
    if (!x_rejected) throw VoidError("selftest: tampered X25519 share accepted");
    std::cout << "[PASS] tampered X25519 component rejected\n";

    // 4. low-order X25519 point (all zero) must hard-fail, not yield a predictable secret
    bad = ch.kem_ct; std::fill(bad.begin() + kMlkemCt, bad.end(), 0);
    try { kem_decaps(bad, kp.sec); throw VoidError("selftest: low-order X25519 point accepted"); }
    catch (const VoidError& e) { if (std::string(e.what()).find("selftest") != std::string::npos) throw; }
    std::cout << "[PASS] low-order X25519 point rejected\n";

    // 5. wrong recipient key and truncated inputs
    KemKeypair other = kem_keygen();
    if (open_with(derive(kem_decaps(ch.kem_ct, other.sec), ch.kem_ct, kp.pub), nonce, sealed)) throw VoidError("selftest: wrong key accepted");
    try { kem_decaps(Bytes(ch.kem_ct.begin(), ch.kem_ct.end() - 1), kp.sec); throw VoidError("selftest: short ct accepted"); }
    catch (const VoidError& e) { if (std::string(e.what()).find("selftest") != std::string::npos) throw; }
    std::cout << "[PASS] wrong key and malformed lengths rejected\n";

    // 6. downgrade: an ML-KEM-only (classical component missing) public key must be refused
    try { Bytes c2; kem_encaps(Bytes(kp.pub.begin(), kp.pub.begin() + kMlkemPk), c2); throw VoidError("selftest: downgraded key accepted"); }
    catch (const VoidError& e) { if (std::string(e.what()).find("selftest") != std::string::npos) throw; }
    std::cout << "[PASS] downgrade to single-algorithm key refused\n";

    // 7. nonce registry: random 96-bit nonces never repeat in-process
    std::set<std::string> uniq;
    for (int i = 0; i < 2000; ++i) { const Bytes nn = fresh_nonce12(); if (!uniq.insert(hex(nn)).second) throw VoidError("selftest: duplicate nonce"); }
    std::cout << "[PASS] fresh AES-GCM nonces are unique\n";

    // 8. uniform errors: every kind of malformed/forged request yields byte-identical replies
    char tmpl[] = "/tmp/void-selftest-XXXXXX";
    if (!mkdtemp(tmpl)) throw VoidError("selftest: mkdtemp failed");
    const std::string d = tmpl;
    write_file(key_path(d, 1, "pub"), kp.pub, 0644);
    write_file(key_path(d, 1, "sec"), Bytes(kp.sec.data(), kp.sec.data() + kp.sec.size()), 0600);
    write_key_meta(key_path(d, 1, "meta"), 1);
    Node node(1, d, nullptr);
    const std::vector<Bytes> r1 = node.handle({Bytes{1, 2, 3}});
    const std::vector<Bytes> r2 = node.handle({random_bytes(kem_ct_len()), random_bytes(12), random_bytes(64)});
    const std::vector<Bytes> r3 = node.handle({ch.kem_ct, nonce, random_bytes(40)});
    Bytes forged = sealed; forged.back() ^= 1;
    const std::vector<Bytes> r4 = node.handle({ch.kem_ct, nonce, forged});
    if (!(r1 == r2 && r2 == r3 && r3 == r4 && r1.size() == 1)) throw VoidError("selftest: error replies are distinguishable");
    std::filesystem::remove_all(d);
    std::cout << "[PASS] malformed, forged and tampered requests get identical error replies\n";

    // 9. enclave interface: fail-closed by default; software fallback seals but never attests
    try { make_enclave(false); throw VoidError("selftest: enclave created without the explicit flag"); }
    catch (const EnclaveUnavailable& e) { if (std::string(e.what()).find("HUMAN ACTION REQUIRED") == std::string::npos) throw VoidError("selftest: missing human-action message"); }
    auto enc = make_enclave(true);
    Secret blobsrc(reinterpret_cast<const uint8_t*>("share-bytes"), 11);
    Bytes blob = enc->seal(blobsrc, "share/1");
    Secret back = enc->unseal(blob, "share/1");
    if (back.size() != 11 || std::memcmp(back.data(), "share-bytes", 11) != 0) throw VoidError("selftest: enclave round trip mismatch");
    bool bad_label = false, bad_tamper = false, no_attest = false;
    try { enc->unseal(blob, "share/2"); } catch (const VoidError&) { bad_label = true; }
    blob.back() ^= 1;
    try { enc->unseal(blob, "share/1"); } catch (const VoidError&) { bad_tamper = true; }
    try { enc->attest(random_bytes(16)); } catch (const EnclaveUnavailable&) { no_attest = true; }
    if (!bad_label || !bad_tamper || !no_attest) throw VoidError("selftest: enclave fail-closed behaviour broken");
    if (enc->hardware_backed()) throw VoidError("selftest: software enclave claims hardware backing");
    std::cout << "[PASS] enclave interface: fail-closed by default; software fallback seals, never attests, claims no hardware\n";
    return 0;
}

int cmd_enclave_check(const std::map<std::string, std::string>& a) {
    auto e = make_enclave(a.count("allow-software-enclave") != 0);   // throws EnclaveUnavailable by default
    std::cerr << "WARNING: using " << e->name() << "; hardware_backed=" << (e->hardware_backed() ? "yes" : "no") << "\n";
    try { e->attest(random_bytes(16)); } catch (const EnclaveUnavailable& ex) { std::cerr << ex.what() << "\n"; }
    return 0;
}

int cmd_serve(const std::map<std::string, std::string>& a) {
    const int id = std::stoi(need(a, "id"));
    if (id < 1 || id > 5) throw VoidError("--id must be 1..5");
    (void)kem_ct_len();   // fail closed immediately if liboqs/ML-KEM-768 is unavailable

    std::unique_ptr<RealMPCBackend> backend;
    if (!a.count("no-mpc")) {
        MpSpdzConfig cfg;
        cfg.root = opt(a, "mpc-root", std::getenv("MPSPDZ_ROOT") ? std::getenv("MPSPDZ_ROOT") : "");
        cfg.program_dir = opt(a, "mpc-program-dir", VOID_MPC_PROGRAM_DIR);
        cfg.host0 = need(a, "mpc-host0");
        cfg.base_port = static_cast<uint16_t>(std::stoi(opt(a, "mpc-port", "14000")));
        cfg.timeout_s = std::stoi(opt(a, "mpc-timeout", "180"));
        backend = std::make_unique<MpSpdzBackend>(cfg);      // throws MpcUnavailable if not ready
    } else {
        std::cerr << "[node " << id << "] WARNING: --no-mpc: shares can be stored, decryption disabled\n";
    }
    Node node(id, need(a, "dir"), std::move(backend));

    zmq::context_t ctx(1);
    zmq::socket_t sock(ctx, zmq::socket_type::rep);
    sock.set(zmq::sockopt::linger, 0);
    sock.bind(need(a, "bind"));
    std::cerr << "[node " << id << "] listening on " << need(a, "bind")
              << " (hybrid X25519+ML-KEM-768 envelope, per-request keys)\n";
    for (;;) {
        auto frames = recv_frames(sock);
        if (!frames) continue;
        send_frames(sock, node.handle(*frames));
    }
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 2) throw VoidError("usage: network_node keygen|serve|selftest [options]");
        const std::string cmd = argv[1];
        const auto args = parse_args(argc, argv, 2);
        if (cmd == "keygen") return cmd_keygen(args);
        if (cmd == "serve") return cmd_serve(args);
        if (cmd == "selftest") return cmd_selftest(args);
        if (cmd == "enclave-check") return cmd_enclave_check(args);
        throw VoidError("unknown command: " + cmd);
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}
