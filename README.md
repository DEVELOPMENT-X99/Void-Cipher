<div align="center">

# Void Cipher v8.0

### Distributed threshold decryption prototype: hybrid X25519 + ML-KEM-768 and real 3-party MPC

**Developed by [luka](https://github.com/DEVELOPMENT-X99)**

[![License: MIT](https://img.shields.io/badge/License-MIT-2563eb.svg?style=for-the-badge)](LICENSE)
[![Language: C++17](https://img.shields.io/badge/C++-17-f97316.svg?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Status: Non-Production Prototype](https://img.shields.io/badge/status-non--production%20prototype-orange.svg?style=for-the-badge)](#security-disclaimer)
[![Build](https://img.shields.io/github/actions/workflow/status/DEVELOPMENT-X99/Void-Cipher/build.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/DEVELOPMENT-X99/Void-Cipher/actions/workflows/build.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0f172a.svg?style=for-the-badge)](#-build-and-run)

<img src=".github/assets/void-cipher-banner.svg" alt="Void Cipher project banner" width="100%">

**How an intuitive encryption idea became a chain of cryptanalytic failures, and then a bounded, tested distributed system.**

</div>

> [!CAUTION]
> Void Cipher is a **research and education project**, not a reviewed cryptographic library, and it has **not been independently audited**.
> Do **not** use it to protect sensitive or production data. For production, use a vetted library with maintained key management and independent review.
> The v6/v7 executable (`void_cipher`) is a local AES-256-GCM implementation plus an in-process 3-of-5 simulation that reconstructs the key in one process.
> The v8 network system (`void_node` / `void_client`) is separate: it never reconstructs the key, but it still has known limits
> (node 1 learns the plaintext, the provisioning client briefly holds the key, no client authentication; see [HUMAN_TASKS.md](HUMAN_TASKS.md)).

## Project status

| Phase | What | Status |
|---|---|---|
| 1 | Real network layer (ZeroMQ, `void_node` / `void_client`) | Done, tested in Docker |
| 2 | Real 3-party MPC decryption (MP-SPDZ), key never reconstructed | Done, tested in Docker |
| 3 | Hybrid X25519 + ML-KEM-768 handshake | Done, tested in Docker |
| 4 | Crypto hardening and automated forbidden-pattern gate | Done, tested in Docker (v7 policy signature verifier still missing) |
| 5 | Enclave interface (fail-closed, no SGX/TrustZone claim) | Done (interface only; no hardware backend exists) |
| 6 | Benchmarks, sanitizer CI, formal model (Tamarin) | Done in the authoring sandbox; re-run on your side |

## Quick start (v8, Docker)

```bash
docker build -f Dockerfile.v8 -t void-v8 .          # builds liboqs + MP-SPDZ, then runs the whole test suite
docker compose -f docker-compose.v8.yml up -d        # 5 nodes on an isolated bridge network
docker compose -f docker-compose.v8.yml run --rm client bash
```

Inside the client container:

```bash
EP=1=tcp://node1:5561,2=tcp://node2:5562,3=tcp://node3:5563,4=tcp://node4:5564,5=tcp://node5:5565
echo "hello void v8" > m.txt
network_client provision --dir /pubkeys --endpoints $EP --in m.txt --record-out /tmp/rec.bin --aad ctx
network_client decrypt   --dir /pubkeys --endpoints $EP --record /tmp/rec.bin
```

The original v7 single-process simulator is still available with `docker-compose up --build` (file `docker-compose.yml`).
Architecture and protocol details: [docs/ARCHITECTURE-v8.md](docs/ARCHITECTURE-v8.md).
Benchmarks: [docs/BENCHMARKS.md](docs/BENCHMARKS.md). Formal model: [formal/](formal/README.md).

### Threat model gap: memory exposure and hardware enclaves

The node keeps its Shamir share in locked process RAM, and the MPC keeps the key only as secret-shared bits. An attacker
with **root on a node host** (or its hypervisor, or a cold-boot / DMA capability) can still read that node's own share and
its MPC state. Splitting across three parties means one compromised node is not enough, but two colluding or compromised
nodes in the MPC quorum are outside the protocol's guarantee, and the system makes no claim against a compromised host OS.
`src/enclave.h` defines the `IEnclave` interface (init, seal, unseal, attest) so a hardware backend can later close this gap.
**No SGX, TrustZone or SEV backend exists and none is claimed.** The only implementation is a software fallback that
fails closed unless `--allow-software-enclave` is passed, gives no protection against root, and can never attest.
HUMAN ACTION REQUIRED: SGX/TrustZone SDK + capable hardware.

---

## Table of Contents

- [Project status](#project-status)
- [Quick start (v8, Docker)](#quick-start-v8-docker)
- [Why Void Cipher?](#why-void-cipher)
- [v8.0 System Requirements](#v80-distributed-architecture---system-requirements)
- [Abstract](#abstract)
- [The Void Paradigm](#the-void-paradigm-zero-ram-policy)
- [Cryptographic Architecture](#cryptographic-architecture)
- [Security Model and Threat Assumptions](#security-model--threat-assumptions)
- [Current v6 Encryption](#current-v6-encryption)
- [Encryption Format](#encryption-format)
- [Cryptographic Pipeline](#cryptographic-pipeline)
- [The Iterative Story](#the-iterative-story)
- [Security Properties](#security-properties)
- [Validation and Testing](#validation-and-testing)
- [AEAD Performance Comparison](#aead-performance-comparison)
- [Build and Run](#build-and-run)
- [v7 Research Status](#v7-research-status)
- [Repository Map](#repository-map)
- [Cite This Work](#cite-this-work)
- [License](#license)

---

## v8.0 Distributed Architecture - System Requirements

v8.0 adds real networking (ZeroMQ), an ML-KEM-768 handshake (liboqs) and 3-party MPC decryption
(MP-SPDZ) in `src/network_node.cpp`, `src/network_client.cpp`, `src/mpc_backend.h`, `mpc/void_gcm_decrypt.mpc`.
The v6/v7 `void_cipher` executable is unchanged. **Status: unaudited research prototype; the MPC program
is verified only against a Python mock until you complete Section C of [HUMAN_TASKS.md](HUMAN_TASKS.md).**

| Requirement | Version | If missing |
|---|---|---|
| Linux (or Docker/WSL2), C++17, CMake >= 3.10 | Ubuntu 24.04 tested | v8 is POSIX-only; CMake refuses on Windows |
| OpenSSL | >= 3.0 (AES-GCM, HKDF) | build error |
| ZeroMQ `libzmq` + `cppzmq` | libzmq 4.3.x, cppzmq 4.10 | build error |
| liboqs (ML-KEM-768) | >= 0.12 | builds, **fails closed at runtime**; nothing is transmitted |
| MP-SPDZ (`malicious-rep-bin-party.x`) | pinned release | builds, **nodes refuse to decrypt** |
| `/dev/shm` (tmpfs) | - | nodes refuse; key shares are never written to disk |

```bash
cmake -S . -B build -DVOID_BUILD_V8=ON -Dliboqs_DIR=/opt/liboqs/lib/cmake/liboqs -DMPSPDZ_ROOT=/opt/MP-SPDZ
cmake --build build
```

Security properties: client-to-node traffic is protected by per-request hybrid X25519 + ML-KEM-768 + HKDF + AES-256-GCM
(mitigates "Store Now, Decrypt Later"); nodes never reconstruct the master key - Lagrange recombination and
AES-256-GCM verification/decryption run as a Boolean circuit on secret shares inside the MPC. Known
limitations (party 0 sees plaintext, client-side key split, no client authentication) are listed in HUMAN_TASKS.md.

---

## Abstract

Void Cipher v7.0 is a non-production prototype for exploring threshold cryptography and
crypto-agility. It is not a new block cipher and does not claim unconditional security from
combining cryptographic and hardware components. Its design objective—the **Void
Paradigm**—is to minimize where and for how long secrets are exposed.

The prototype includes a complete local 3-of-5 threshold pipeline over GF(2^8), a strict
v7 AEAD format helper, and policy-validation boundaries. The local simulator reconstructs
the test master key in one process before invoking v7 AEAD; it is not a distributed MPC
implementation. Shamir sharing does not, by itself, perform decryption without reconstructing
the secret. QKD, PUF-derived secrets, networked MPC, and trusted execution environments each
have separate assumptions and limits.

v7.0 now includes a complete local simulation of 3-of-5 threshold encryption, proving the mathematical and architectural viability. Networked MPC is the next development phase.

## The Void Paradigm: Zero-RAM Policy

“Zero-RAM” is an architectural target, not a literal claim that sensitive computation uses
no memory. During threshold decryption, the full long-term key should not be reconstructed
in a single server's RAM. Instead, parties evaluate the selected operation over their
shares using a concrete MPC protocol.

This property is not provided by Shamir sharing alone. A service that collects three
shares and interpolates them has reconstructed the key. The local 3-of-5 demo interpolates
the key in one process to validate the mathematical and architectural path; it is not an
MPC implementation and does not establish a Zero-RAM decryption property. A production
setup must also avoid a central dealer learning the complete key; distributed key generation
or an explicitly trusted provisioning process is required.

Plaintext must become readable somewhere if a user is to read it. An enclave may reduce
exposure to host software, but cannot guarantee protection from all endpoint, hardware,
firmware, or side-channel attacks. The design therefore minimizes and documents plaintext
exposure rather than claiming that plaintext never exists.

### Endpoint and root-access boundary

The threat model assumes that the client endpoint and its operating system are trusted
during decryption. A root adversary who can inspect the v6 process may scrape the
caller-held AES key, plaintext buffers, or provider state from RAM. The `secure_clear`
helpers are best-effort erasure for the specific buffers passed to them; they cannot stop
live memory capture or guarantee removal of copies, registers, or provider-internal state.
The proposed “Zero-RAM” goal means minimizing key exposure and avoiding centralized key
reconstruction in a future MPC implementation, not eliminating RAM or resisting a root
adversary at the endpoint.

## Cryptographic Architecture

### Shamir 3-of-5

For each secret byte \(s\), use the AES irreducible polynomial
\(x^8+x^4+x^3+x+1\) to define GF(2^8). Choose independent uniform
\(a_1,a_2 \in \mathrm{GF}(2^8)\) and define
\(f(x)=s+a_1x+a_2x^2\). Party \(i\) receives the corresponding byte evaluation
\(S_i=(i,f(i))\), for \(i \in \{1,2,3,4,5\}\). Repeat independently for each byte.
Any three shares interpolate the secret byte \(f(0)=s\); any two or fewer reveal no
information in the ideal Shamir model.

The implementation is an educational example, not an audited key-sharing library. Shares
are unauthenticated by this construction; deployments need authenticated transport and
protections against malicious share modification.

The 3-of-5 reconstruction threshold does **not** specify the MPC corruption threshold.
The intended sharing property protects the secret from up to two independently compromised
share holders, assuming the shares were generated and stored separately. The repository
does not currently distribute shares or enforce this property in a service. A real system
also relies on a correctly selected MPC backend, its corruption threshold, and the integrity
of its setup and implementation; no such backend is implemented here.

### MPC, PUF, and QKD

- **MPC** is intended to evaluate cryptographic operations on distributed inputs without
  revealing the key to one coordinator. A conventional AEAD implementation does not become
  threshold-safe simply because its key is stored as Shamir shares.
- **PUF and fuzzy extractor:** a fuzzy extractor may derive a repeatable device-bound
  secret from noisy PUF measurements. Helper-data leakage, entropy, reliability, tamper
  resistance, and side channels require analysis. Raw PUF output is not treated as a
  general-purpose key.
- **QKD** may establish shared key material under a defined physical and device model. It
  requires an authenticated classical channel and does not protect endpoints, plaintext
  after decryption, or availability.
- **SGX or TrustZone** may reduce exposure to some host software; neither is assumed
  immune to side channels, hardware flaws, firmware compromise, or endpoint attacks.

### Algorithmic agility

The v7 helper strictly accepts the v7 format identifier and rejects older versions. The
version byte must also be authenticated as AEAD associated data; parsing alone cannot
authenticate a record or prevent replay of an old, otherwise valid record. Production
rollback resistance requires authenticated policy and rollback-resistant state.

Agility can enable migration to a new suite, including a future post-quantum key
encapsulation mechanism (KEM), but a KEM is not a drop-in replacement for AES-GCM.
PQC mechanisms retain computational assumptions. Existing records need a compatible
reader or explicit migration/re-encryption; backward compatibility is not automatic.

### Networked threshold simulation

The optional `--v7-network-demo` launches five node threads. The client sends the v7
ciphertext and AAD to Nodes 1, 3, and 5; those nodes establish pairwise ML-KEM-768
shared secrets, exchange AES-256-GCM-protected Shamir shares, and Node 1 reconstructs
the key locally before decrypting. The client does not receive the key. It is an
in-process simulation, **not secure MPC**: Node 1 sees the reconstructed key, and the
five nodes do not have process or machine isolation.

```mermaid
flowchart LR
    C[Client: ciphertext + AAD] --> N1
    C --> N3
    C --> N5
    subgraph S[Five simulated node threads]
        N1[Node 1: designated decryptor]
        N2[Node 2: idle]
        N3[Node 3]
        N4[Node 4: idle]
        N5[Node 5]
    end
    N1 <-->|ML-KEM-768 + AES-GCM share| N3
    N1 <-->|ML-KEM-768 + AES-GCM share| N5
    N3 <-->|ML-KEM-768 + AES-GCM share| N5
    N1 --> R[Reconstruct key locally; decrypt]
    R --> P[Plaintext returned to client]
```

ML-KEM protects captured share-transport ciphertexts against the **store-now, decrypt-later**
threat, assuming a secure implementation and authenticated recipient keys. ML-KEM is a
key-encapsulation mechanism, not an authentication protocol: this simulator's in-process
node-key roster is trusted and does not model certificates, signatures, or hostile network
peers. A deployment must authenticate and pin node identities, implement distributed key
generation, and use a reviewed threshold-decryption protocol before claiming MPC security.
The CMake build enables this mode only when OpenSSL 3.5+ is found; otherwise the network
demo fails closed instead of substituting a non-PQC transport.

## Security Model & Threat Assumptions

| Component | Intended protection | Main assumptions and limits |
|---|---|---|
| Shamir sharing | Hides a secret from fewer than the reconstruction threshold of shares | Correct independent randomness and separate storage; reconstruction reveals the secret |
| MPC | Computes a function over distributed inputs under a chosen protocol | Security depends on its corruption threshold, adversary model, setup, and implementation |
| QKD | Establishes shared key material under a physical model | Requires an authenticated classical channel and trusted device assumptions |
| PUF / fuzzy extractor | Derives a repeatable device-bound secret | Entropy, helper-data leakage, tamper, and side-channel properties must be evaluated |
| SGX / TrustZone | May reduce exposure to some host software | Not assumed immune to side channels, hardware flaws, or endpoint compromise |

The intended Shamir property limits disclosure from fewer than three isolated shares; the
threaded demo does not provide isolation between simulated nodes. No claim is made that the
prototype protects against supply-chain attacks, endpoint compromise, or quantum attacks on
the underlying AEAD. The endpoint and any future MPC backend remain trusted components.
`IThresholdMPC` is a contract only; the repository does not include a configured MPC backend.

### Fail-closed MPC boundary

Fail-closed behavior is a deliberate security control: if the v7 MPC evaluation interface
is invoked without a configured backend, `UnimplementedThresholdMPC` throws an error rather
than falling back to collecting shares or reconstructing a key centrally. The separate
`LocalMPCSimulator` provides a deliberately in-process 3-of-5 demonstration and is not a
networked or production MPC backend. Defining `VOID_CIPHER_PRODUCTION_BUILD` stops
compilation while using this local simulator as a production boundary.

---

## Why Void Cipher?

Void Cipher is an independent cryptographic case study created at **Sirte University**.
It documents a complete engineering lifecycle rather than presenting only the final result:

```text
Spatial metaphor  -->  Mathematical critique  -->  Stream construction
       |                        |                         |
       v                        v                         v
 Mask leakage             Shannon limits             entropy collapse
       |                        |                         |
       +------------------------+-------------------------+
                                |
                                v
                    Standardized authenticated encryption
                                |
                                v
                         Void Cipher v6
```

The project demonstrates that adding complexity does not inherently create security.
Early versions were built around spatial coordinates and positional transformations.
Cryptanalysis exposed coordinate leakage, impossible perfect-secrecy claims, wasted entropy,
side-channel exposure, and implementation vulnerabilities.

The current default uses **AES-256-GCM** through Windows CNG on Windows and OpenSSL EVP
on other supported platforms. The custom v5 construction is retained only for backward
decryption and the educational benchmark; new encryption does not use it.

## Current v6 Encryption

### Core components

| Component | Responsibility |
|---|---|
| AES-256-GCM | Authenticated encryption provided by Windows CNG or OpenSSL EVP |
| 32-byte key | Required exact key size; the API does not derive keys from passwords |
| OS CSPRNG | Generates a 12-byte nonce for each encryption |
| 16-byte tag | Authenticates ciphertext, nonce, associated data, and the format version |
| v5 compatibility | Existing v5 records can still be decrypted; new encryption writes v6 |

```mermaid
flowchart LR
    MK[32-byte key]
    N[12-byte random nonce]
    PT[Plaintext]
    AAD[Associated data]
    VER[Version byte]

    MK --> AEAD[AES-256-GCM]
    N --> AEAD
    PT --> AEAD
    AAD --> AEAD
    VER --> AEAD
    AEAD --> OUT[Version + nonce + ciphertext + 16-byte tag]
```

---

## Encryption Format

```text
Offset  Size       Field
0       1 byte     Version: 0x06
1       12 bytes   Random nonce
13      N bytes    Ciphertext
13 + N  16 bytes   AES-GCM authentication tag
```

The minimum valid record size is **29 bytes**: 1-byte version + 12-byte nonce + 16-byte tag.
The version byte is authenticated together with the caller-provided AAD.
The implementation limits serialized records to at most \(2^{32}-1\) bytes to fit the
cross-platform provider APIs.

### Key and nonce policy

The key must be exactly 32 bytes. This API accepts raw key bytes; it does not turn a password
into a cryptographic key. Use a standard password-based KDF and a unique salt in any password
workflow.

AES-GCM requires a nonce to be unique for each encryption under the same key. Void Cipher
generates a random 96-bit nonce from the OS CSPRNG; this makes collisions unlikely at ordinary
volumes but does not guarantee uniqueness. The API does not track nonce use, so applications
must manage per-key encryption volume and rotate keys. VM snapshots or restoring old state can
also repeat random-generator state.

## Design References

- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final): Galois/Counter Mode (GCM)
- [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116): AEAD interface, AES-256-GCM profile, and nonce requirements
- [Microsoft CNG authenticated cipher API](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_authenticated_cipher_mode_info)
- [OpenSSL EVP encryption API](https://docs.openssl.org/3.5/man3/EVP_EncryptInit/)

---

## Cryptographic Pipeline

### Encryption

```mermaid
sequenceDiagram
    actor C as Caller
    participant V as Void Cipher
    participant RNG as OS CSPRNG
    participant AEAD as AES-256-GCM provider

    C->>V: plaintext + 32-byte key + optional AAD
    V->>RNG: generate 12-byte nonce
    RNG-->>V: nonce
    V->>AEAD: encrypt and authenticate (version || AAD)
    AEAD-->>V: ciphertext + 16-byte tag
    V-->>C: 0x06 || nonce || ciphertext || tag
```

### Decryption

Decryption verifies the record before producing plaintext:

```mermaid
sequenceDiagram
    actor C as Caller
    participant V as Void Cipher
    participant AEAD as AES-256-GCM provider

    C->>V: encrypted record + key + AAD
    V->>V: parse version, nonce, ciphertext, and tag
    V->>AEAD: authenticate and decrypt (version || AAD)
    alt authentication fails
        V-->>C: integrity failure
    else authentication succeeds
        V-->>C: plaintext
    end
```

The AEAD provider does not return plaintext to the caller unless authentication succeeds.

---

## The Iterative Story

| Version | Construction | Finding |
|---|---|---|
| **v1.0** | Spatial coordinate mapper | Coordinates and masks exposed enough structure to neutralize the concealment mechanism; the format also expanded data dramatically. |
| **v2.0** | Positional pseudo-ITS design | Shannon's theorem rejected the perfect-secrecy claim because a 64-bit key cannot equal the entropy of arbitrarily larger messages. |
| **v3.0** | Public Q-Block with HMAC output | HMAC material was discarded aggressively, the effective state collapsed, and public data-dependent memory access enabled cache-side-channel analysis. |
| **v4.3** | Derived-key CTR-style construction | Added nonce randomness, domain-separated subkeys, a 64-bit big-endian counter, authenticated length framing, HMAC tags, validation vectors, and secure-wipe routines. |
| **v6** | AES-256-GCM via platform providers | Replaced the custom construction for new encryption; retained v5 decryption for compatibility. |

The [cryptanalysis report](docs/Void_Cipher_Report.tex) and
[cryptographic notes](docs/Cryptanalysis_Notes.md) explain the failures and
the engineering lessons in detail.

---

## Security Properties

What the current design intentionally provides:

- AES-256-GCM through CNG on Windows and OpenSSL EVP on Linux
- Random 12-byte nonces from the operating-system CSPRNG
- Authentication of the version byte and caller-provided AAD
- Rejection of wrong keys, changed AAD, and tampered records
- An AES-256-GCM known-answer test and authenticated-decryption failure test
- Backward decryption support for v5 records

What it does **not** establish:

- Independent cryptographic review or certification
- Safe key storage, password-based key derivation, or application-level key management
- Guaranteed nonce uniqueness across processes, restored backups, or VM snapshots
- Resistance to quantum cryptanalysis at a production-security level

Using a standardized primitive does not constitute a security audit or an endorsement for
production use; applications still need correct key and nonce management.

---

## Validation and Testing

The executable runs its checks before the smoke-test stage:

| Validation | Purpose |
|---|---|
| NIST SHA-256 vector | Verify SHA-256 padding, compression, and digest output |
| Chunked multi-block SHA-256 vector | Exercise block-boundary updates |
| RFC 4231 HMAC vector | Verify HMAC key processing and digest output |
| Streaming HMAC vector | Verify incremental authentication updates |
| Encrypt/decrypt round trip | Verify complete message reconstruction |
| Empty message and AAD | Verify the minimum-size authenticated record |
| AAD tampering | Verify metadata authentication |
| Version, nonce, ciphertext, and tag tampering | Verify all major record fields |
| AES-256-GCM known-answer tests | Verify empty and non-empty messages against fixed NIST test vectors |
| Wrong-key rejection | Verify authenticated decryption rejects an incorrect key |
| Legacy v5 decryption | Verify backward compatibility for existing records |
| v7 Shamir reconstruction | Check every 3-of-5 quorum over GF(2^8), field arithmetic, and malformed-share rejection |
| v7 version helper | Reject non-v7 headers and check version inclusion in the associated-data helper |
| 1 MiB round trip | Exercise a larger input and report elapsed time |
| AEAD comparison | Compare the legacy v5 construction and Windows CNG algorithms |

The CI workflow builds and executes the validation binary on
**Ubuntu and Windows**, and runs the Linux build under AddressSanitizer, LeakSanitizer,
and UndefinedBehaviorSanitizer. These sanitizers detect only certain memory and
undefined-behavior defects on exercised paths; they do not detect cryptographic flaws or
prove protocol security.

---

## AEAD Performance Comparison

On Windows, the executable compares the **legacy v5 construction** with the platform CNG implementations of
**AES-256-GCM** and **ChaCha20-Poly1305** at 1 KiB, 64 KiB, 1 MiB, and 4 MiB. It reports
the median throughput from three encrypt-only samples, serialized output size, and peak
working-set increase. Each algorithm/message-size pair runs in an isolated worker process.
Each implementation is round-trip checked; each encryption uses a fresh random nonce.

Provider/key setup is excluded from timing. The v6 encryption path uses AES-256-GCM through
CNG on Windows, so its legacy comparison row is not the current default. This is an
application-level measurement, not a primitive-only benchmark or a security evaluation. Working-set readings
are process-level, page-granular, and include the round-trip check. RSA is not included:
RSA is asymmetric and is not a comparable bulk-data AEAD.

The benchmark preserves the earlier custom implementation as a clearly labeled legacy
baseline; its measurements do not indicate security or competitiveness.

---

## Build and Run

The build instructions below build the existing **v6 educational executable**. They do
not build or validate a v7 threshold protocol. The optional v7 Shamir demo is strictly
educational and must not be used to protect data.

### Requirements

- CMake 3.10 or newer
- A C++17 compiler
- Windows, or Linux with OpenSSL development files

### Configure and build

**Windows with Visual Studio (multi-configuration generator)**

```bash
cmake -S . -B build
cmake --build build --config Release
```

The executable is `.\build\Release\void_cipher.exe`.

**Windows with MinGW Makefiles (single-configuration generator)**

```powershell
cmake -S . -B build-single -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build-single
.\build-single\void_cipher.exe
```

For Ninja, replace `-G "MinGW Makefiles"` with `-G Ninja` (Ninja must be installed).

**Linux**

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
./build/void_cipher
```

For a single-configuration Windows build, the optional demo executable is
`.\build-single\void_cipher.exe --v7-shamir-demo`; for Visual Studio, use
`.\build\Release\void_cipher.exe --v7-shamir-demo`.

An empty or invalid build environment should fail explicitly; there is no fallback to
an insecure pseudo-random source.

### Optional v7 arithmetic demonstration

```powershell
.\build\Release\void_cipher.exe --v7-shamir-demo
```

**Linux**

```bash
./build/void_cipher --v7-shamir-demo
```

The demo shares each test byte over GF(2^8), checks all ten 3-of-5 interpolation quorums,
checks the field multiplication vector, and rejects duplicate/out-of-range share indices,
mismatched share lengths, empty secrets, and v6 headers.
It deliberately reconstructs the test secret in-process. The header helper demonstrates
strict version selection and constructs a version-bound AAD value. The executable now
connects this arithmetic to a local v7 AEAD decryption pipeline for the 3-of-5 demonstration.
It is not an audited key-sharing implementation or a networked MPC service.

### Threaded network simulation (OpenSSL 3.5+)

Build with OpenSSL 3.5 or newer to enable the real ML-KEM-768 handshake path, then run:

```powershell
.\build\Release\void_cipher.exe --v7-network-demo
```

```bash
./build/void_cipher --v7-network-demo
```

The demo launches five node threads and tests the 1/3/5 quorum. It prints share-transfer
and decryption logs. Without OpenSSL 3.5+, the executable reports that the feature is
unavailable; it does not fall back to classical or mock cryptography. CTest registers the
end-to-end handshake test when ML-KEM support is found, and otherwise tests this fail-closed
behavior.

## v7 Research Status

The v6/v7 source (`src/void_cipher.cpp`) contains an educational GF(2^8) Shamir demonstration, a strict v7
version-header helper, policy interfaces, a local 3-of-5 pipeline, and an optional threaded network simulation.
That simulation reconstructs the key at Node 1 and is **not** MPC; it is kept for history and for the original tests.

**v8 supersedes it for anything distributed.** `void_node` / `void_client` run over real TCP, protect traffic with a
hybrid X25519 + ML-KEM-768 envelope, and decrypt with a real MP-SPDZ Boolean circuit so no process reconstructs the key.
Still not implemented: distributed key generation, client authentication, QKD, PUF, hardware enclaves, a concrete
policy-signature verifier, and independent review. See [HUMAN_TASKS.md](HUMAN_TASKS.md).

---

## Repository Map

```text
Void-Cipher/
├── src/
│   ├── void_cipher.cpp         # v6 AES-GCM API, v5 decryption, v7 demos, validation program
│   ├── network_node.cpp        # v8 node (void_node): stores one share, runs MPC party
│   ├── network_client.cpp      # v8 client (void_client): provision / decrypt
│   ├── mpc_backend.h           # RealMPCBackend interface + MP-SPDZ wrapper
│   └── void_common.h           # hybrid KEM, AEAD, HKDF, Shamir split, framing
├── mpc/void_gcm_decrypt.mpc    # AES-256-GCM decryption as a 3-party Boolean circuit
├── tests/                      # network, MPC isolation, forbidden-pattern gate, hardening checklist
├── docker/                     # container entrypoint
├── Dockerfile.v8               # v8 image (liboqs + MP-SPDZ + tests)
├── docker-compose.v8.yml       # 5 nodes + client, isolated bridge network
├── Dockerfile, docker-compose.yml   # original v7 simulator
├── legacy/legacy_v1_flawed.cpp # Historical flawed prototype (excluded from scans)
├── docs/                       # ARCHITECTURE-v8.md, report (.tex), cryptanalysis notes
├── .github/                    # CI workflow and README assets
├── HUMAN_TASKS.md              # exact manual steps and known limitations
├── SECURITY.md, CITATION.cff, LICENSE
└── CMakeLists.txt
```

---

## Cite This Work

Use the repository metadata in [CITATION.cff](CITATION.cff).

```bibtex
@software{void_cipher_chronicles,
  title  = {Void Cipher Chronicles: A Cryptographic Retrospective},
  author = {luka},
  year   = {2026},
  url    = {https://github.com/DEVELOPMENT-X99/Void-Cipher},
  license = {MIT}
}
```

---

## License

This project is released under the [MIT License](LICENSE).
