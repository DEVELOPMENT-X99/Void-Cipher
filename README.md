# Void Cipher v6

<div align="center">

### A cryptographic engineering retrospective and educational AEAD implementation

[![License: MIT](https://img.shields.io/badge/License-MIT-2563eb.svg?style=for-the-badge)](LICENSE)
[![Language: C++17](https://img.shields.io/badge/C++-17-f97316.svg?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Build](https://img.shields.io/github/actions/workflow/status/DEVELOPMENT-X99/Void-Cipher/build.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/DEVELOPMENT-X99/Void-Cipher/actions/workflows/build.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0f172a.svg?style=for-the-badge)](#-build-and-run)

<img src=".github/assets/void-cipher-banner.svg" alt="Void Cipher project banner" width="100%">

**How an intuitive encryption idea became a chain of cryptanalytic failures—and ultimately a deliberately bounded educational cipher.**

</div>

> [!CAUTION]
> Void Cipher is a **research and education project**, not a reviewed cryptographic library.
> The current AES-256-GCM provider integration and the legacy v5 decryption path have not undergone an independent security audit.
> Do **not** use it to protect sensitive or production data.
> For production use, prefer a vetted library with a maintained API, secure key management, and independent review.

---

## Table of Contents

- [Why Void Cipher?](#why-void-cipher)
- [Current v6 Encryption](#current-v6-encryption)
- [Encryption Format](#encryption-format)
- [Cryptographic Pipeline](#cryptographic-pipeline)
- [The Iterative Story](#the-iterative-story)
- [Security Properties](#security-properties)
- [Validation and Testing](#validation-and-testing)
- [AEAD Performance Comparison](#aead-performance-comparison)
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
| 1 MiB round trip | Exercise a larger input and report elapsed time |
| AEAD comparison | Compare the legacy v5 construction and Windows CNG algorithms |

The CI workflow builds and executes the validation binary on
**Ubuntu and Windows**.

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

### Requirements

- CMake 3.10 or newer
- A C++17 compiler
- Windows, or Linux with OpenSSL development files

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

**Linux**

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
│   └── void_cipher.cpp         # v6 AES-GCM API, v5 decryption, and validation program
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
