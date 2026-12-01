# Void Cipher v4.3: Secure Educational AEAD Framework

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Language: C++17](https://img.shields.io/badge/Language-C%2B%2B17-orange.svg)]()
[![Build](https://github.com/DEVELOPMENT-X99/Void-Cipher/actions/workflows/build.yml/badge.svg)](https://github.com/DEVELOPMENT-X99/Void-Cipher/actions/workflows/build.yml)

> **⚡ Engineering Note:** This repository documents the complete, iterative design of a symmetric encryption system. The final architecture (**v4.3**) uses separate HMAC-SHA256-derived keys in HMAC-CTR-then-MAC mode. It is educational and does **not** replace reviewed standards such as AES-GCM or ChaCha20-Poly1305 for production use.

## 📖 Overview
Void Cipher is an independent cryptographic research project developed at Sirte University. It chronicles the full lifecycle of designing an encryption system—from an initial theoretical concept to a hardened, production-grade architectural pattern (AEAD). 

Through rigorous cryptanalysis (Shannon entropy limits, IND-CPA reduction models, and side-channel threat modeling), the project identifies structural weaknesses in early theoretical models and successfully mitigates them in the final v4.3 implementation.

## 🧠 The Cryptographic Journey (Iterative Engineering)
The project demonstrates a mature, scientific approach to cryptographic design, embracing self-critique and continuous hardening:

| Version | Design Phase | Engineering Outcome |
| :--- | :--- | :--- |
| **v1.0** | Spatial Mapper | **Discovery:** Identified "Mask Neutralization" (coordinate leakage) and 1000% data expansion. |
| **v2.0** | Positional ITS | **Discovery:** Proved the impossibility of Information-Theoretic Security (ITS) with a 64-bit key. |
| **v3.0** | Q-Block Cipher | **Discovery:** Identified cache-timing side-channels and an entropy collapse (20-bit index). |
| **v4.3** | **Final Hardened AEAD** | **Resolution:** Abandoned insecure spatial metaphors. Implemented robust HMAC-SHA256 in CTR mode with OS-level CSPRNG, Key Separation, and Encrypt-then-MAC. |

### Security Validation

With a 32-byte master key, this design targets a 256-bit symmetric key-strength class, exceeding the
roughly 112-bit security estimate commonly assigned to RSA-2048. This is a symmetric-vs-asymmetric
comparison, not a claim that the custom implementation has received independent cryptographic review.

The executable performs asserted NIST SHA-256 and RFC 4231 HMAC test vectors, round-trip validation,
AAD and ciphertext tampering checks, wrong-key rejection, and a 1 MiB throughput smoke test.

Run a release build with CMake:

```bash
cmake -S . -B build
cmake --build build --config Release
```

Run the executable from `build/Release/void_cipher.exe` on Windows or `build/void_cipher` on Linux/macOS.

## 🗂️ Repository Structure
```text
Void-Cipher/
├── src/
│   └── void_cipher.cpp          # Final v4.3 hardened AEAD implementation
├── legacy/
│   └── legacy_v1_flawed.cpp     # v1.0 prototype (retained for cryptanalysis study)
├── docs/
│   ├── Void_Cipher_Report.tex   # Full academic retrospective (LaTeX)
│   └── Cryptanalysis_Notes.md   # Security audit notes (9 vulnerabilities fixed)
├── CMakeLists.txt
├── CITATION.cff
├── LICENSE
└── README.md
