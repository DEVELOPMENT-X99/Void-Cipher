// Void Cipher v8.0 - real MPC backend interface (replaces v7 LocalMPCSimulator).
//
// Security model implemented by MpSpdzBackend (3 parties, 1 malicious corruption,
// honest majority, MP-SPDZ `malicious-rep-bin-party.x`, binary-circuit / replicated
// secret sharing over GF(2)):
//   * Each node feeds ONLY its own Shamir share (32 bytes) into the MPC as a
//     private input. Shares never leave the node in the clear.
//   * Lagrange recombination at x=0 is a public-constant GF(2)-linear map; it is
//     evaluated on secret-shared bits INSIDE the MPC (mpc/void_gcm_decrypt.mpc).
//     The 256-bit master key therefore exists only as replicated bit shares; no
//     process ever holds it in RAM as a contiguous value.
//   * AES-256-GCM decryption (CTR keystream, GHASH, tag check) is a Boolean circuit
//     evaluated on those shares. Plaintext bits are released only if the tag verifies.
//   * Output is XOR-masked with a pad supplied by party 0, so only party 0 (the
//     recipient node) learns the plaintext. LIMITATION: party 0 sees it; hiding it
//     from all nodes needs the client as an MPC party (see HUMAN_TASKS.md).
//
// Fail-closed: every missing prerequisite throws MpcUnavailable. There is no
// fallback path that reconstructs the key.
#pragma once

#include "void_common.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <sstream>

#if defined(_WIN32)
#error "v8 MPC backend is Linux/POSIX only (run via Docker/WSL2 on Windows)."
#endif

namespace void_cipher::v8 {

struct MpcUnavailable : VoidError {
    using VoidError::VoidError;
};

struct MpcJob {
    std::array<uint8_t, 3> xs;       // Shamir x-coordinates of the quorum, strictly ascending
    size_t party_index;              // 0..2, position of this node in xs
    const Secret* key_share;         // this node's 32-byte Shamir y-vector
    Bytes nonce, ct, tag, aad;       // public record fields (12 / n / 16 / m bytes)
};

struct MpcResult {
    bool authentic = false;          // GCM tag verdict; only party 0 learns it (others: "ran to completion")
    Secret plaintext;                // filled only for party_index == 0 and authentic == true
};

class RealMPCBackend {
public:
    virtual ~RealMPCBackend() = default;
    virtual std::string name() const = 0;
    // Collective call: all three quorum members must invoke it for the same record.
    virtual MpcResult decrypt_aes256_gcm(const MpcJob& job) = 0;
};

struct MpSpdzConfig {
    std::string root;                              // MP-SPDZ checkout (built)
    std::string program_dir;                       // dir containing void_gcm_decrypt.mpc
    std::string host0;                             // host/IP of MPC party 0
    uint16_t base_port = 14000;                    // MP-SPDZ -pn
    int timeout_s = 180;
    std::string party_binary = "malicious-rep-bin-party.x";
};

namespace detail {

// Runs argv in cwd, captures stdout, kills on timeout. Returns exit status.
inline int run_child(const std::vector<std::string>& args, const std::string& cwd, int timeout_s,
                     std::string* out) {
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) != 0) throw VoidError("pipe failed");
    const pid_t pid = fork();
    if (pid < 0) throw VoidError("fork failed");
    if (pid == 0) {
        if (chdir(cwd.c_str()) != 0) _exit(126);
        dup2(pipefd[1], STDOUT_FILENO);
        std::vector<char*> argv;
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }
    close(pipefd[1]);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
    auto remaining_ms = [&] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   deadline - std::chrono::steady_clock::now()).count();
    };
    bool timed_out = false;
    char buf[4096];
    for (;;) {
        const auto left = remaining_ms();
        if (left <= 0) { timed_out = true; break; }
        pollfd pfd{pipefd[0], POLLIN, 0};
        const int pr = poll(&pfd, 1, static_cast<int>(left > 1000 ? 1000 : left));
        if (pr < 0) { timed_out = true; break; }
        if (pr == 0) continue;
        const ssize_t n = read(pipefd[0], buf, sizeof buf);
        if (n <= 0) break;  // EOF
        if (out) out->append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);
    int status = 0;
    if (timed_out) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        throw VoidError("subprocess timed out: " + args[0]);
    }
    while (waitpid(pid, &status, WNOHANG) == 0) {
        if (remaining_ms() <= 0) { kill(pid, SIGKILL); waitpid(pid, &status, 0);
                                   throw VoidError("subprocess timed out: " + args[0]); }
        usleep(20000);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

// Share material is written to tmpfs (/dev/shm, RAM) only, zeroed and unlinked on exit.
// If /dev/shm is missing we refuse rather than fall back to disk.
class ScopedInputFile {
public:
    ScopedInputFile(const std::string& link_path, const std::string& content)
        : link_(link_path), size_(content.size()) {
        if (!std::filesystem::is_directory("/dev/shm"))
            throw MpcUnavailable("FAIL-CLOSED: /dev/shm (tmpfs) unavailable; refusing to write "
                                 "key-share material to disk.");
        shm_ = "/dev/shm/void-mpc-" + hex(random_bytes(12));
        fd_ = open(shm_.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd_ < 0) throw VoidError("cannot create tmpfs input file");
        if (write(fd_, content.data(), content.size()) != static_cast<ssize_t>(content.size())) {
            cleanup(); throw VoidError("short write to tmpfs input file");
        }
        std::error_code ec;
        std::filesystem::remove(link_, ec);
        std::filesystem::create_symlink(shm_, link_, ec);
        if (ec) { cleanup(); throw VoidError("cannot link MPC input file: " + ec.message()); }
    }
    ~ScopedInputFile() { cleanup(); }
    ScopedInputFile(const ScopedInputFile&) = delete;
    ScopedInputFile& operator=(const ScopedInputFile&) = delete;
private:
    void cleanup() {
        if (fd_ >= 0) {
            std::string zeros(size_, '\0');
            if (lseek(fd_, 0, SEEK_SET) == 0) (void)!write(fd_, zeros.data(), zeros.size());
            close(fd_); fd_ = -1;
        }
        std::error_code ec;
        std::filesystem::remove(link_, ec);
        if (!shm_.empty()) unlink(shm_.c_str());
    }
    std::string link_, shm_;
    size_t size_;
    int fd_ = -1;
};

inline void append_bits(std::string& s, const uint8_t* p, size_t n) {   // LSB-first per byte
    for (size_t i = 0; i < n; ++i)
        for (int k = 0; k < 8; ++k) { s += ((p[i] >> k) & 1) ? '1' : '0'; s += ' '; }
}

}  // namespace detail

class MpSpdzBackend final : public RealMPCBackend {
public:
    explicit MpSpdzBackend(MpSpdzConfig cfg) : cfg_(std::move(cfg)) {
        namespace fs = std::filesystem;
        auto need = [](const fs::path& p, const char* what) {
            if (!fs::exists(p))
                throw MpcUnavailable(std::string("FAIL-CLOSED: MP-SPDZ prerequisite missing: ") + what +
                                     " (" + p.string() + "). See HUMAN_TASKS.md.");
        };
        if (cfg_.root.empty())
            throw MpcUnavailable("FAIL-CLOSED: MP-SPDZ root not configured (--mpc-root / "
                                 "MPSPDZ_ROOT). See HUMAN_TASKS.md.");
        need(fs::path(cfg_.root) / "compile.py", "compile.py");
        need(fs::path(cfg_.root) / cfg_.party_binary, cfg_.party_binary.c_str());
        need(fs::path(cfg_.root) / "Programs" / "Source", "Programs/Source");
        need(fs::path(cfg_.program_dir) / "void_gcm_decrypt.mpc", "void_gcm_decrypt.mpc");
        if (cfg_.host0.empty() || cfg_.base_port == 0)
            throw MpcUnavailable("FAIL-CLOSED: MPC party-0 host/port not configured.");
        fs::copy_file(fs::path(cfg_.program_dir) / "void_gcm_decrypt.mpc",
                      fs::path(cfg_.root) / "Programs" / "Source" / "void_gcm_decrypt.mpc",
                      fs::copy_options::overwrite_existing);
        fs::create_directories(fs::path(cfg_.root) / "Player-Data");
    }

    std::string name() const override { return "MP-SPDZ/" + cfg_.party_binary + " (3-party Boolean circuit)"; }

    MpcResult decrypt_aes256_gcm(const MpcJob& j) override {
        validate(j);
        const std::string prog = compile(j);

        // Private + public inputs for this party, in the exact order the .mpc reads them:
        //   share(32B) | nonce(12B) | ct | tag(16B) | aad | [party 0 only: output pad]
        std::string tokens;
        detail::append_bits(tokens, j.key_share->data(), 32);
        detail::append_bits(tokens, j.nonce.data(), j.nonce.size());
        detail::append_bits(tokens, j.ct.data(), j.ct.size());
        detail::append_bits(tokens, j.tag.data(), j.tag.size());
        detail::append_bits(tokens, j.aad.data(), j.aad.size());
        Secret pad;
        if (j.party_index == 0) {
            pad = Secret(j.ct.size());
            random_fill(pad.data(), pad.size());
            detail::append_bits(tokens, pad.data(), pad.size());
        }
        const std::string link = cfg_.root + "/Player-Data/Input-P" +
                                 std::to_string(j.party_index) + "-0";
        std::string out;
        {
            detail::ScopedInputFile input(link, tokens);
            OPENSSL_cleanse(tokens.data(), tokens.size());
            const int rc = detail::run_child(
                {cfg_.root + "/" + cfg_.party_binary, "-p", std::to_string(j.party_index),
                 "-h", cfg_.host0, "-pn", std::to_string(cfg_.base_port), prog},
                cfg_.root, cfg_.timeout_s, &out);
            if (rc != 0) throw VoidError("MPC party exited with status " + std::to_string(rc));
        }
        return parse(out, j, pad);
    }

private:
    static void validate(const MpcJob& j) {
        if (j.party_index > 2 || !j.key_share || j.key_share->size() != 32)
            throw VoidError("invalid MPC job: share/party");
        if (j.nonce.size() != 12 || j.tag.size() != 16) throw VoidError("invalid MPC job: nonce/tag");
        if (j.ct.empty() || j.ct.size() > kMaxCt || j.aad.size() > kMaxAad)
            throw VoidError("invalid MPC job: ciphertext/AAD size outside supported circuit bounds");
        if (!(j.xs[0] >= 1 && j.xs[0] < j.xs[1] && j.xs[1] < j.xs[2] && j.xs[2] <= 5))
            throw VoidError("invalid MPC job: quorum must be 3 ascending ids in 1..5");
    }

    // Circuit shape depends on |ct|, |aad| and the quorum, so the program is compiled per shape.
    std::string compile(const MpcJob& j) {
        const std::string prog = "void_gcm_decrypt-" + std::to_string(j.ct.size()) + "-" +
                                 std::to_string(j.aad.size()) + "-" + std::to_string(j.xs[0]) + "-" +
                                 std::to_string(j.xs[1]) + "-" + std::to_string(j.xs[2]);
        const auto sch = std::filesystem::path(cfg_.root) / "Programs" / "Schedules" / (prog + ".sch");
        if (!std::filesystem::exists(sch)) {
            std::string log;
            const int rc = detail::run_child(
                {"python3", "compile.py", "-B", "32", "void_gcm_decrypt", std::to_string(j.ct.size()),
                 std::to_string(j.aad.size()), std::to_string(j.xs[0]), std::to_string(j.xs[1]),
                 std::to_string(j.xs[2])},
                cfg_.root, 600, &log);
            if (rc != 0 || !std::filesystem::exists(sch))
                throw MpcUnavailable("FAIL-CLOSED: MP-SPDZ failed to compile void_gcm_decrypt.mpc "
                                     "(rc=" + std::to_string(rc) + "). Check MP-SPDZ version and "
                                     "Bristol circuit download; see HUMAN_TASKS.md.");
        }
        return prog;
    }

    static MpcResult parse(const std::string& out, const MpcJob& j, const Secret& pad) {
        MpcResult r;
        int ok = -1;
        std::vector<uint8_t> bits;
        std::istringstream in(out);
        std::string tag; int v;
        while (in >> tag) {
            if (tag == "VC_OK" && (in >> v)) ok = v;
            else if (tag == "VC_B" && (in >> v)) bits.push_back(static_cast<uint8_t>(v & 1));
        }
        // MP-SPDZ prints public outputs on party 0 only; other parties just run to completion.
        if (j.party_index != 0) { r.authentic = true; return r; }   // verdict is party 0's
        if (ok != 0 && ok != 1) throw VoidError("MPC output missing authentication verdict");
        r.authentic = (ok == 1);
        if (!r.authentic) return r;
        if (bits.size() != j.ct.size() * 8) throw VoidError("MPC output has unexpected length");
        r.plaintext = Secret(j.ct.size());
        for (size_t i = 0; i < j.ct.size(); ++i) {
            uint8_t b = 0;
            for (int k = 0; k < 8; ++k) b |= static_cast<uint8_t>(bits[8 * i + k] << k);
            r.plaintext[i] = static_cast<uint8_t>(b ^ pad[i]);   // remove party-0 output mask
        }
        return r;
    }

    MpSpdzConfig cfg_;
};

}  // namespace void_cipher::v8
