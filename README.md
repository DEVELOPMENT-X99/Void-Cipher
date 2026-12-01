# Void Cipher v4.3

<div align="center">

### A cryptographic engineering retrospective and educational AEAD implementation

[![License: MIT](https://img.shields.io/badge/License-MIT-2563eb.svg?style=for-the-badge)](LICENSE)
[![Language: C++17](https://img.shields.io/badge/C++-17-f97316.svg?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Build](https://img.shields.io/github/actions/workflow/status/DEVELOPMENT-X99/Void-Cipher/build.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/DEVELOPMENT-X99/Void-Cipher/actions/workflows/build.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0f172a.svg?style=for-the-badge)](#-build-and-run)

<img src=".github/assets/void-cipher-banner.svg" alt="Void Cipher v4.3 banner" width="100%">

**How an intuitive encryption idea became a chain of cryptanalytic failures—and ultimately a deliberately bounded educational cipher.**

</div>

> [!CAUTION]
> Void Cipher is a **research and education project**, not a reviewed cryptographic library.
> Its custom SHA-256, HMAC, CTR mode, nonce handling, and MAC composition have not undergone an independent security audit.
> Do **not** use it to protect sensitive or production data.
> Prefer established implementations such as **AES-256-GCM**, **ChaCha20-Poly1305**, or vetted libraries such as **libsodium**.

---

## Table of Contents

- [Why Void Cipher?](#why-void-cipher)
- [The v4.3 Architecture](#the-v43-architecture)
- [Encryption Format](#encryption-format)
- [Cryptographic Pipeline](#cryptographic-pipeline)
- [The Iterative Story](#the-iterative-story)
- [Security Properties](#security-properties)
- [Validation and Testing](#validation-and-testing)
- [Build and Run](#build-and-run)
- [Repository Map](#repository-map)
- [Cite This Work](#cite-this-work)
- [License](#license)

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
                    Key separation + Encrypt-then-MAC
                                |
                                v
                         Educational v4.3
```

The project demonstrates that adding complexity does not inherently create security.
Early versions were built around spatial coordinates and positional transformations.
Cryptanalysis exposed coordinate leakage, impossible perfect-secrecy claims, wasted entropy,
side-channel exposure, and implementation vulnerabilities.

The final architecture abandons those spatial concepts and preserves only a small, inspectable
C++ implementation of a **HMAC-SHA256-derived, CTR-style encrypt-then-MAC design**.

---

## The v4.3 Architecture

### Core components

| Component | Responsibility |
|---|---|
| OS CSPRNG | Generates the 16-byte nonce from the system random source |
| SHA-256 | Provides the hash primitive used during HMAC construction |
| HMAC-SHA256 | Derives separate encryption and authentication subkeys |
| CTR-style generator | Produces 32-byte blocks from nonce and big-endian counter |
| Encrypt-then-MAC | Authenticates AAD, nonce, ciphertext, and ciphertext length |
| Constant-time comparison | Accumulates tag differences without an early exit |
| Secure clearing | Attempts to wipe sensitive vectors and context data where supported |

### High-level design

<img src=".github/assets/void-cipher-architecture.svg" alt="Void Cipher v4.3 architecture" width="100%">

```mermaid
flowchart LR
    MK[32-byte master key]
    N[16-byte random nonce]
    PT[Plaintext]
    AAD[Associated data]

    MK --> KDFENC[HMAC-SHA256 enc label]
    N --> KDFENC
    MK --> KDFMAC[HMAC-SHA256 mac label]
    N --> KDFMAC

    KDFENC --> KS[32-byte keystream blocks]
    N --> KS
    PT --> XOR[XOR]
    KS --> XOR
    XOR --> CT[Ciphertext]

    AAD --> TAG[HMAC-SHA256]
    N --> TAG
    CT --> TAG
    KDFMAC --> TAG
    TAG --> MAC[32-byte authentication tag]

    CT --> OUT[Version + nonce + ciphertext + tag]
    N --> OUT
    MAC --> OUT
```

---

## Encryption Format

```text
Offset  Size       Field
0       1 byte     Version: 0x05
1       16 bytes   Random nonce
17      N bytes    Ciphertext
17 + N  32 bytes   HMAC-SHA256 authentication tag
```

The minimum valid record size is **49 bytes**: 1-byte version + 16-byte nonce + 32-byte tag.
The implementation does not embed plaintext length in the clear beyond the ciphertext length used in the MAC input.

### Key derivation

The master key must contain at least 32 bytes.

```text
K_enc = HMAC-SHA256(master_key, "enc" || nonce)
K_mac = HMAC-SHA256(master_key, "mac" || nonce)
```

Domain-separation labels and the random nonce prevent encryption and authentication keys
from being treated as a shared HMAC context.

---

## Cryptographic Pipeline

### Encryption

```mermaid
sequenceDiagram
    actor C as Caller
    participant V as VoidCipherV43
    participant RNG as OS CSPRNG
    participant H as HMAC-SHA256

    C->>V: plaintext + 32-byte key + optional AAD
    V->>RNG: generate 16-byte nonce
    RNG-->>V: nonce
    V->>H: derive K_enc and K_mac
    loop every 32 ciphertext bytes
        V->>H: nonce || big-endian counter
        H-->>V: 32-byte keystream
        V->>V: ciphertext = plaintext XOR keystream
    end
    V->>H: HMAC(K_mac, AAD || len(AAD) || nonce || ciphertext || len(ciphertext))
    H-->>V: 32-byte tag
    V-->>C: 0x05 || nonce || ciphertext || tag
```

### Decryption

Decryption verifies the record before producing plaintext:

```mermaid
sequenceDiagram
    actor C as Caller
    participant V as VoidCipherV43
    participant H as HMAC-SHA256

    C->>V: encrypted record + key + AAD
    V->>V: parse version, nonce, ciphertext, and tag
    V->>H: derive K_enc and K_mac
    V->>H: recompute authentication tag
    H-->>V: expected tag
    V->>V: constant-time tag comparison
    alt tag mismatch
        V-->>C: integrity failure
    else tag matches
        V->>V: decrypt CTR blocks
        V-->>C: plaintext
    end
```

This order is important: the implementation performs integrity verification before decrypting
and releasing plaintext.

---

## The Iterative Story

| Version | Construction | Finding |
|---|---|---|
| **v1.0** | Spatial coordinate mapper | Coordinates and masks exposed enough structure to neutralize the concealment mechanism; the format also expanded data dramatically. |
| **v2.0** | Positional pseudo-ITS design | Shannon's theorem rejected the perfect-secrecy claim because a 64-bit key cannot equal the entropy of arbitrarily larger messages. |
| **v3.0** | Public Q-Block with HMAC output | HMAC material was discarded aggressively, the effective state collapsed, and public data-dependent memory access enabled cache-side-channel analysis. |
| **v4.3** | Derived-key CTR-style construction | Added nonce randomness, domain-separated subkeys, a 64-bit big-endian counter, authenticated length framing, HMAC tags, validation vectors, and secure-wipe routines. |

The [cryptanalysis report](docs/Void_Cipher_Report.tex) and
[cryptographic notes](docs/Cryptanalysis_Notes.md) explain the failures and
the engineering lessons in detail.

---

## Security Properties

What the current design intentionally provides:

- Random 16-byte nonces from `BCryptGenRandom` on Windows or `getrandom` on Linux
- Independent encryption and authentication subkeys derived from the master key
- 64-bit big-endian counters with a 32-byte block keystream unit
- Binding of ciphertext, nonce, AAD, and encoded lengths into the MAC
- Integrity rejection for malformed versions, wrong keys, changed AAD, and tampered records
- SHA-256 and RFC 4231 HMAC assertions during startup
- No plaintext output until the MAC has been verified

What it does **not** establish:

- Independent cryptographic review or certification
- Security against all implementation-side channels
- Formal IND-CCA/AEAD proof for this custom composition
- Nonce abuse resistance
- Resistance to quantum cryptanalysis at a production-security level
- A replacement for standards reviewed and maintained by cryptographers

A 32-byte master key defines a 256-bit symmetric key class, but this is not equivalent
to a proof of implementation security or an endorsement for production use.

---

## Validation and Testing

The executable runs its checks before the smoke-test stage:

| Validation | Purpose |
|---|---|
| NIST SHA-256 vector | Verify SHA-256 padding, compression, and digest output |
| RFC 4231 HMAC vector | Verify HMAC key processing and digest output |
| Encrypt/decrypt round trip | Verify complete message reconstruction |
| AAD tampering | Verify metadata authentication |
| Version, nonce, ciphertext, and tag tampering | Verify all major record fields |
| Wrong-key rejection | Verify key separation and MAC failure behavior |
| 1 MiB round trip | Exercise a larger input and report elapsed time |

The CI workflow builds and executes the validation binary on
**Ubuntu and Windows**.

---

## Build and Run

### Requirements

- CMake 3.10 or newer
- A C++17 compiler
- Windows or Linux

### Configure and build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

### Run

**Windows**

```powershell
.\build\Release\void_cipher.exe
```

**Linux / macOS**

```bash
./build/void_cipher
```

An empty or invalid build environment should fail explicitly; there is no fallback to
an insecure pseudo-random source.

---

## Repository Map

```text
Void-Cipher/
├── .github/
│   └── workflows/build.yml      # Cross-platform CI
├── src/
│   └── void_cipher.cpp         # v4.3 implementation and validation program
├── legacy/
│   └── legacy_v1_flawed.cpp    # Historical flawed prototype
├── docs/
│   ├── Void_Cipher_Report.tex  # Academic retrospective
│   └── Cryptanalysis_Notes.md  # Vulnerabilities and fixes
├── CMakeLists.txt
├── CITATION.cff
├── LICENSE
└── README.md
```

---

## Cite This Work

Use the repository metadata in [CITATION.cff](CITATION.cff).

```bibtex
@software{void_cipher_chronicles,
  title  = {Void Cipher Chronicles: A Cryptographic Retrospective},
  author = {{DEVELOPMENT-X99}},
  year   = {2026},
  url    = {https://github.com/DEVELOPMENT-X99/Void-Cipher},
  license = {MIT}
}
```

---

## License

This project is released under the [MIT License](LICENSE).
