# HUMAN_TASKS.md - what a human must do before v8.0 runs

The v8 binaries **fail closed**: missing liboqs, MP-SPDZ, `/dev/shm`, or pinned keys => hard error,
never a weaker fallback. Work through this list top to bottom. Linux/Docker only (Ubuntu 24.04 tested).

## A. Install dependencies
- [ ] `sudo apt install build-essential cmake ninja-build pkg-config libssl-dev libzmq3-dev cppzmq-dev python3 git`
- [ ] Build **liboqs >= 0.12** (Ubuntu 24.04 has no package). Must include ML-KEM-768:
  ```bash
  git clone --depth 1 --branch 0.12.0 https://github.com/open-quantum-safe/liboqs.git
  cmake -S liboqs -B liboqs/build -GNinja -DCMAKE_INSTALL_PREFIX=/opt/liboqs \
        -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON
  sudo cmake --build liboqs/build --target install
  export LD_LIBRARY_PATH=/opt/liboqs/lib
  ```
- [ ] Clone and build **MP-SPDZ** (pin a release tag; record it here: `______`):
  ```bash
  git clone https://github.com/data61/MP-SPDZ.git /opt/MP-SPDZ && cd /opt/MP-SPDZ
  git checkout <release-tag>
  make -j"$(nproc)" setup && make -j"$(nproc)" malicious-rep-bin-party.x
  export MPSPDZ_ROOT=/opt/MP-SPDZ
  ```
- [ ] Confirm `$MPSPDZ_ROOT/compile.py` and `$MPSPDZ_ROOT/malicious-rep-bin-party.x` exist.
- [ ] Ensure the build host can download the Bristol Fashion `aes_256` circuit once
      (MP-SPDZ `Compiler/circuit.py` fetches it on first compile), or pre-place it under
      `$MPSPDZ_ROOT/Programs/Circuits/`.

## B. Build
- [ ] `cmake -S . -B build -DVOID_BUILD_V8=ON -Dliboqs_DIR=/opt/liboqs/lib/cmake/liboqs -DMPSPDZ_ROOT=$MPSPDZ_ROOT`
- [ ] `cmake --build build` - CMake must print **no** "NOT found" warnings.
- [ ] `./build/network_node selftest --dir .` prints `[PASS] ML-KEM-768 ...`

## C. MPC verification status
Verified in the authoring sandbox on **MP-SPDZ v0.4.4**, `malicious-rep-bin-party.x`, 3 local parties
(`tests/v8_phase2_mpc_test.py`): exact plaintext vs OpenSSL AES-GCM (16/24/40-byte records), tampered tag
releases nothing, master key never found in node/MPC-party memory. Real runs corrected these details
(already fixed in code): no `-N` flag; input file is `Player-Data/Input-P<i>-0`; only party 0 prints
outputs; AES circuit bit order follows `Programs/Source/aes_circuit.mpc`.
- [ ] Re-run on YOUR build: `ctest --test-dir build -R v8_phase2 --output-on-failure` (Docker: see Section G).
- [ ] If `clang++` fails with `invalid feature combination: +avx10.1-256`, add
      `ARCH = -mavx2 -maes -mpclmul -msse4.1 -mbmi2` to `$MPSPDZ_ROOT/CONFIG.mine` and rebuild.
- [ ] Run `Scripts/setup-ssl.sh 3` in MP-SPDZ once (TLS between parties). Docker image does it (DEV keys only).
- [ ] Memory scanning is a regression check, not a proof. Independent review of the MPC program is still required.
- [ ] Compile + run time for your max size (`kMaxCt=64`, `kMaxAad=32`) is acceptable (24 B record: ~2 s on 1 core).

## D. Keys and identity
- [ ] **Phase 3 changed the node key format** (hybrid X25519 + ML-KEM-768, 1216-byte public key). Delete old `node*.kem.*` files and run `docker compose -f docker-compose.v8.yml down -v` before reusing a setup.
- [ ] On each node host `i`: `network_node keygen --id i --dir /secure/dir` (secret key is mode 0600).
- [ ] Copy every `node<i>.kem.pub` to the client **out of band**; compare the printed SHA-256 fingerprints
      by a second channel. These pinned keys are the only node authentication (ML-KEM does not authenticate).
- [ ] Put the secret key on an encrypted volume / HSM-backed secret store. Never commit `*.kem.sec`.

## E. Run (5 nodes; nodes 1,3,5 form the decrypt quorum; MPC party 0 = node 1)
```bash
# every node i (own MP-SPDZ checkout/copy per node on a shared host):
network_node serve --id i --bind tcp://0.0.0.0:556i --dir KEYS --mpc-root $MPSPDZ_ROOT \
                   --mpc-host0 <node1-ip> --mpc-port 14000
# client:
EP=1=tcp://n1:5561,2=tcp://n2:5562,3=tcp://n3:5563,4=tcp://n4:5564,5=tcp://n5:5565
network_client provision --dir PUBKEYS --endpoints $EP --in msg.txt --record-out rec.bin --aad ctx
network_client decrypt   --dir PUBKEYS --endpoints $EP --record rec.bin
```
- [ ] Open firewall: 5561-5565/tcp (client->node) and MP-SPDZ ports `14000..` between nodes 1/3/5.
- [ ] Nodes 1,3,5 must reach each other on the MPC port; use a private network.

## F. Known limitations you must accept or fix before any real use
- [ ] **Output recipient**: party 0 (node 1) learns the plaintext and relays it over the ML-KEM channel.
      Hiding it from all nodes needs the client as an MPC party (future work).
- [ ] **Provisioning**: the client briefly holds the master key to split it. Replace with distributed key generation.
- [ ] **Client authorization**: any holder of node public keys can submit requests. Add ML-DSA/mTLS client auth.
- [ ] **Share persistence**: shares live in node RAM only; a restart loses them (by design). Add sealed storage.
- [ ] **Availability**: a request that reaches only some quorum nodes makes the others wait until `--mpc-timeout`.
- [ ] Circuit size limits: plaintext <= 64 B, AAD <= 32 B (per-bit MPC GHASH). Raise only after benchmarking.
- [ ] Independent security review of everything above. This is an unaudited research prototype.

## G. Docker route (Windows-friendly, dev/test only)
- [ ] `docker compose -f docker-compose.v8.yml up -d --build` (first build compiles MP-SPDZ: long)
- [ ] `MPSPDZ_REF=v0.4.4` is the version Phase 2 was verified on; keep it unless you re-run Section C.
- [ ] Client steps are in the header of `docker-compose.v8.yml`. The shared `pubkeys` volume replaces out-of-band key pinning: do NOT reuse this setup in production.

## H. Phase 4 hardening status (`ctest -R "forbidden|checklist"`)
- Verified: CSPRNG-only, nonce-reuse guard (v6/v7 and v8), key zeroization, key cryptoperiod enforced (default 90 days,
  `network_node keygen --cryptoperiod-days N`; expired or metadata-less keys are refused), no downgrade, AEAD-only,
  uniform error replies, hybrid X25519 + ML-KEM-768, forbidden-pattern gate that fails CI.
- [ ] HUMAN ACTION REQUIRED: provide a concrete `PolicyVerifier` (v7 policy signatures) that validates against a trusted root,
      e.g. ML-DSA or Ed25519 trust anchor. Today only the fail-closed interface exists; no signature scheme is implemented.
- [ ] Rotate node keys before expiry: re-run `keygen`, redistribute `*.kem.pub` and `*.kem.meta` out of band.
- [ ] The pattern gate scans `src/`, `mpc/`, `tests/`, `docker/`; `legacy/` is excluded (intentionally flawed v1).

## I. Phase 5 and 6 status
- [ ] HUMAN ACTION REQUIRED: SGX/TrustZone SDK + capable hardware. Today only `src/enclave.h` (interface + fail-closed software
      fallback) exists. Never enable `--allow-software-enclave` for real data.
- [ ] Re-run `formal/void_v8_envelope.spthy` with a Tamarin-supported Maude (3.2.1+); the authoring run used Maude 3.2 (warned, ran, 0 wellformedness issues).
- [ ] Re-run `cmake --build build --target bench` on your real topology; sandbox numbers are single-host loopback.
- [ ] Sanitizer build: `cmake -S . -B build-san -DVOID_SANITIZE=ON -DVOID_BUILD_V8=ON ...` then `ctest --test-dir build-san`.
