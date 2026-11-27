# Void Cipher Chronicles: A Cryptographic Retrospective

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Language](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus)
![Status](https://img.shields.io/badge/status-educational%20research-orange)

> ⚠️ **Security disclaimer:** This is an **educational research project**. It has not been
> independently audited. **Do not use it to protect real data.** For production, use a
> vetted library (libsodium, OpenSSL, BoringSSL) and a standard AEAD such as
> AES-GCM or ChaCha20-Poly1305.

## 📖 Overview
This repository documents the complete lifecycle of the "Void Cipher" project, an independent
cryptographic research effort conducted at Sirte University.

What began as a naive attempt to build a post-quantum cipher using spatial mapping evolved
through multiple iterations. Through rigorous cryptanalysis (Shannon entropy analysis,
IND-CPA reduction failures, and side-channel threat modeling) the spatial architecture was
proven to be cryptographically vacuous and highly inefficient.

The project serves as a pedagogical case study in cryptographic engineering, culminating in a
formal self-critique and a redesigned AEAD architecture (**v4.3**) built from scratch in C++.

## 🧠 The Cryptographic Journey

| Version | Design | Outcome |
|---------|--------|---------|
| **v1.0** | Spatial Mapper | ❌ *Mask Neutralization*: transmitted coordinates leaked the plaintext |
| **v2.0** | "ITS Illusion" | ❌ Invalid Shannon entropy bound (64-bit key cannot give perfect secrecy) |
| **v3.0** | Q-Block stream cipher | ❌ Decorative architecture, cache-timing leaks, ~97% wasted computation |
| **v4.3** | Educational AEAD | ✅ HMAC-SHA256 in CTR mode, Encrypt-then-MAC, OS CSPRNG, constant-time MAC check |

## 🗂️ Repository Structure
```text
Void-Cipher/
├── src/
│   └── void_cipher.cpp          # Final v4.3 implementation (educational AEAD)
├── legacy/
│   └── legacy_v1_flawed.cpp     # v1.0, intentionally insecure, kept for study
├── docs/
│   ├── Void_Cipher_Report.tex   # Full academic retrospective (LaTeX source)
│   └── Cryptanalysis_Notes.md   # Peer-review notes + 9 vulnerabilities fixed in v4.x
├── CMakeLists.txt
├── CITATION.cff
├── LICENSE
└── README.md
```

## 🔐 v4.3 Design Highlights
- **Encrypt-then-MAC** with separate encryption and MAC keys (derived via HMAC labels)
- **HMAC-SHA256 in CTR mode** with a 64-bit big-endian counter
- **OS-level CSPRNG** (`getrandom` on Linux, `BCryptGenRandom` on Windows) for nonces
- **Constant-time** tag comparison and **secure memory wiping** of key material
- Built-in self-tests with NIST SHA-256 and RFC 4231 HMAC test vectors

## 🚀 Build & Run

**With g++ directly**
```bash
g++ -std=c++17 -O2 src/void_cipher.cpp -o void_cipher
./void_cipher
```

**With CMake**
```bash
cmake -S . -B build
cmake --build build
./build/void_cipher
```

Expected output ends with `[SUCCESS] Encrypted ...`, the decrypted message, and
`[PASS] Tampering detected`.

**Build the report (requires a LaTeX distribution)**
```bash
cd docs && pdflatex Void_Cipher_Report.tex
```

## 📚 Further Reading
- [`docs/Cryptanalysis_Notes.md`](docs/Cryptanalysis_Notes.md): why each version failed
- [`docs/Void_Cipher_Report.tex`](docs/Void_Cipher_Report.tex): the formal write-up

## 📄 License
Released under the [MIT License](LICENSE).
