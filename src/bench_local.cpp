// Local AES-256-GCM baseline for the Phase 6 benchmark (same OpenSSL code path as v8 envelopes).
//   void_bench_local            prints: "<size_bytes> <iterations> <mean_us> <MiB_per_s>" per message size
#include "void_common.h"

#include <chrono>
#include <iostream>

using namespace void_cipher::v8;

int main() {
    try {
        Secret key(32);
        random_fill(key.data(), 32);
        const Bytes aad{'b', 'e', 'n', 'c', 'h'};
        for (size_t size : {size_t(24), size_t(64), size_t(1) << 20}) {
            Bytes pt = random_bytes(size);
            const int iters = size >= (1u << 20) ? 200 : 20000;
            // warm-up
            for (int i = 0; i < 10; ++i) {
                Bytes n = fresh_nonce12();
                Bytes ct = aead_seal(key.data(), n, aad, pt.data(), pt.size());
                (void)aead_open(key.data(), n, aad, ct);
            }
            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < iters; ++i) {
                Bytes n = fresh_nonce12();
                Bytes ct = aead_seal(key.data(), n, aad, pt.data(), pt.size());
                Secret back = aead_open(key.data(), n, aad, ct);      // seal + open = one round trip
                if (back.size() != size) return 2;
            }
            const double us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / iters;
            const double mibs = (static_cast<double>(size) / (1 << 20)) / (us / 1e6);
            std::cout << size << " " << iters << " " << us << " " << mibs << "\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}
