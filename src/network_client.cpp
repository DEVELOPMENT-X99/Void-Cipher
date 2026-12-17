// Void Cipher v8.0 - network client.
//
//   network_client provision --dir KEYDIR --endpoints 1=tcp://h:5561,...,5=tcp://h:5565
//                            --in PLAINTEXT_FILE --record-out RECORD [--aad TEXT]
//       Encrypts with a fresh AES-256-GCM master key, splits the key 3-of-5, sends share i to
//       node i over an ML-KEM-768 envelope, wipes the key, and writes the public record.
//
//   network_client decrypt   --dir KEYDIR --endpoints ... --record RECORD [--out FILE]
//       Sends the ciphertext record to nodes 1, 3 and 5 over ML-KEM-768 envelopes. The three
//       nodes decrypt via 3-party MPC; node 1 (MPC party 0) returns the plaintext.
//
// Node public keys are PINNED from --dir (node<N>.kem.pub, distributed out of band):
// ML-KEM is unauthenticated by itself, so pinning is what prevents a MITM.

#include "void_common.h"

#include <iostream>
#include <map>

using namespace void_cipher::v8;

namespace {

constexpr uint8_t kRecordMagic[8] = {'V', 'C', 'R', 'E', 'C', '8', 0, 1};
const std::array<int, 3> kDecryptQuorum = {1, 3, 5};

std::map<std::string, std::string> parse_args(int argc, char** argv, int first) {
    std::map<std::string, std::string> a;
    for (int i = first; i < argc; i += 2) {
        std::string k = argv[i];
        if (k.rfind("--", 0) != 0 || i + 1 >= argc) throw VoidError("bad argument near: " + k);
        a[k.substr(2)] = argv[i + 1];
    }
    return a;
}
std::string need(const std::map<std::string, std::string>& a, const std::string& k) {
    auto it = a.find(k);
    if (it == a.end()) throw VoidError("missing required option --" + k);
    return it->second;
}

std::map<int, std::string> parse_endpoints(const std::string& s) {
    std::map<int, std::string> m;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t comma = s.find(',', pos);
        if (comma == std::string::npos) comma = s.size();
        const std::string item = s.substr(pos, comma - pos);
        const size_t eq = item.find('=');
        if (eq == std::string::npos) throw VoidError("endpoint must look like 1=tcp://host:port");
        m[std::stoi(item.substr(0, eq))] = item.substr(eq + 1);
        pos = comma + 1;
    }
    return m;
}

struct Record { Bytes session, nonce, tag, ct, aad; };

void save_record(const std::string& path, const Record& r) {
    Writer w;
    w.raw(kRecordMagic, 8); w.raw(r.session); w.raw(r.nonce); w.raw(r.tag);
    w.blob(r.ct); w.blob(r.aad);
    write_file(path, w.bytes(), 0644);   // public data: ciphertext, nonce, tag, AAD
}
Record load_record(const std::string& path) {
    const Bytes b = read_file(path);
    Reader rd(b);
    if (rd.raw(8) != Bytes(kRecordMagic, kRecordMagic + 8)) throw VoidError("not a v8 record");
    Record r;
    r.session = rd.raw(16); r.nonce = rd.raw(12); r.tag = rd.raw(16);
    r.ct = rd.blob(kMaxCt); r.aad = rd.blob(kMaxAad);
    rd.done();
    return r;
}

// One REQ socket per node; all requests are sent BEFORE any reply is awaited, because the
// three MPC parties block on each other and a sequential send/recv would deadlock.
struct Call {
    int id;
    Channel ch;
    std::unique_ptr<zmq::socket_t> sock;
};

std::vector<Call> send_all(zmq::context_t& ctx, const std::string& dir,
                           const std::map<int, std::string>& eps,
                           const std::vector<std::pair<int, std::pair<MsgType, Bytes>>>& reqs,
                           int timeout_ms) {
    std::vector<Call> calls;
    for (const auto& [id, req] : reqs) {
        auto ep = eps.find(id);
        if (ep == eps.end()) throw VoidError("no endpoint for node " + std::to_string(id));
        check_key_meta(dir + "/node" + std::to_string(id) + ".kem.meta");          // cryptoperiod
        const Bytes pub = read_file(dir + "/node" + std::to_string(id) + ".kem.pub");  // pinned
        Call c{id, {}, std::make_unique<zmq::socket_t>(ctx, zmq::socket_type::req)};
        c.sock->set(zmq::sockopt::linger, 0);
        c.sock->set(zmq::sockopt::rcvtimeo, timeout_ms);
        c.sock->connect(ep->second);
        send_frames(*c.sock, seal_request(pub, req.first, req.second, c.ch));
        calls.push_back(std::move(c));
    }
    return calls;
}

std::pair<uint8_t, Secret> receive(Call& c) {
    auto frames = recv_frames(*c.sock);
    if (!frames) throw VoidError("timeout waiting for node " + std::to_string(c.id));
    return open_reply(c.ch, *frames);
}

int cmd_provision(const std::map<std::string, std::string>& a) {
    const std::string dir = need(a, "dir");
    const auto eps = parse_endpoints(need(a, "endpoints"));
    const Bytes plain = read_file(need(a, "in"));
    const std::string aad_s = a.count("aad") ? a.at("aad") : "";
    if (plain.empty() || plain.size() > kMaxCt)
        throw VoidError("plaintext must be 1.." + std::to_string(kMaxCt) + " bytes (MPC circuit bound)");
    if (aad_s.size() > kMaxAad) throw VoidError("AAD too long for MPC circuit bound");

    Record rec;
    rec.session = random_bytes(16);
    rec.nonce = fresh_nonce12();
    rec.aad = Bytes(aad_s.begin(), aad_s.end());

    std::vector<std::pair<int, std::pair<MsgType, Bytes>>> reqs;
    {
        // The master key exists here, on the provisioning client, only until the split.
        // (Production: replace with distributed key generation - see HUMAN_TASKS.md.)
        Secret master(32);
        random_fill(master.data(), 32);
        Bytes sealed = aead_seal(master.data(), rec.nonce, rec.aad, plain.data(), plain.size());
        rec.ct.assign(sealed.begin(), sealed.end() - 16);
        rec.tag.assign(sealed.end() - 16, sealed.end());
#if defined(VOID_TEST_HOOKS)
        // Test-only build (void_client_testhooks): export key + shares so the isolation test can
        // scan node memory for them. Never compiled into the production void_client.
        std::vector<Share> shares = shamir_split_3_of_5(master);
        if (a.count("test-dump")) {
            std::string d = "master " + hex(master.data(), 32) + "\n";
            for (const Share& s : shares) d += "share" + std::to_string(s.x) + " " + hex(s.y.data(), 32) + "\n";
            write_file(a.at("test-dump"), Bytes(d.begin(), d.end()), 0600);
        }
        for (const Share& s : shares) {
#else
        for (const Share& s : shamir_split_3_of_5(master)) {
#endif
            Writer w; w.raw(rec.session); w.u8(s.x); w.blob(s.y.data(), s.y.size());
            reqs.push_back({s.x, {kStoreShare, w.bytes()}});
        }
    }   // master wiped here; request bodies are wiped right after they are sent (below)

    zmq::context_t ctx(1);
    auto calls = send_all(ctx, dir, eps, reqs, 15000);
    for (auto& r : reqs) cleanse(r.second.second);
    for (auto& c : calls) {
        auto [status, body] = receive(c);
        if (status != kOk) throw VoidError("node " + std::to_string(c.id) + " refused the share");
        std::cout << "node " << c.id << ": share stored\n";
    }
    save_record(need(a, "record-out"), rec);
    std::cout << "record written; session " << hex(rec.session) << "\n";
    return 0;
}

int cmd_decrypt(const std::map<std::string, std::string>& a) {
    const std::string dir = need(a, "dir");
    const auto eps = parse_endpoints(need(a, "endpoints"));
    const Record rec = load_record(need(a, "record"));

    Writer w;
    w.raw(rec.session);
    for (int id : kDecryptQuorum) w.u8(static_cast<uint8_t>(id));
    w.raw(rec.nonce); w.raw(rec.tag); w.blob(rec.ct); w.blob(rec.aad);
    std::vector<std::pair<int, std::pair<MsgType, Bytes>>> reqs;
    for (int id : kDecryptQuorum) reqs.push_back({id, {kDecrypt, w.bytes()}});

    zmq::context_t ctx(1);
    auto calls = send_all(ctx, dir, eps, reqs, 240000);   // all three first, then collect
    std::optional<Secret> plaintext;
    for (auto& c : calls) {
        auto [status, body] = receive(c);
        if (status == kAuthFail) throw VoidError("MPC rejected the record: GCM authentication failed");
        if (status != kOk) throw VoidError("node " + std::to_string(c.id) + " reported an error");
        if (c.id == kDecryptQuorum[0]) plaintext = std::move(body);
    }
    if (!plaintext || plaintext->size() != rec.ct.size())
        throw VoidError("recipient node returned no valid plaintext");
    if (a.count("out")) {
        write_file(a.at("out"), Bytes(plaintext->data(), plaintext->data() + plaintext->size()), 0600);
        std::cout << "plaintext written to " << a.at("out") << "\n";
    } else {
        std::cout.write(reinterpret_cast<const char*>(plaintext->data()),
                        static_cast<std::streamsize>(plaintext->size()));
        std::cout << "\n";
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 2) throw VoidError("usage: network_client provision|decrypt [options]");
        const std::string cmd = argv[1];
        const auto args = parse_args(argc, argv, 2);
        if (cmd == "provision") return cmd_provision(args);
        if (cmd == "decrypt") return cmd_decrypt(args);
        throw VoidError("unknown command: " + cmd);
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}
