# Void Cipher v8 architecture

```mermaid
sequenceDiagram
    participant C as void_client
    participant N1 as node 1 (MPC party 0)
    participant N3 as node 3 (MPC party 1)
    participant N5 as node 5 (MPC party 2)
    Note over C,N5: provision: key split 3-of-5, one share per node
    C->>N1: share (hybrid X25519+ML-KEM-768 envelope)
    C->>N3: share (same, one envelope per node)
    C->>N5: share (same)
    Note over C,N5: decrypt: record sent to nodes 1, 3, 5 together
    C->>N1: ciphertext + tag + AAD
    C->>N3: ciphertext + tag + AAD
    C->>N5: ciphertext + tag + AAD
    N1-->>N3: MP-SPDZ malicious-rep-bin-party (secret-shared bits)
    N3-->>N5: Lagrange + AES-256-GCM as a Boolean circuit
    N1->>C: plaintext (only if the GCM tag verified)
```

## Components
- **Envelope** (`src/void_common.h`): each request is sealed with a fresh hybrid KEM (X25519 + ML-KEM-768, concatenated
  secrets through HKDF-SHA256) into single-use AES-256-GCM keys. Node public keys are pinned out of band and carry a
  cryptoperiod (`*.kem.meta`); expired or metadata-less keys are refused.
- **Node** (`src/network_node.cpp`): holds one Shamir share in locked RAM, rejects replays, answers every malformed or
  forged request with the same one-frame error.
- **MPC** (`mpc/void_gcm_decrypt.mpc`, `src/mpc_backend.h`): MP-SPDZ `malicious-rep-bin-party.x`, 3 parties, 1 corruption.
  Lagrange recombination at x=0 is a GF(2)-linear map on secret-shared bits, then AES-256-GCM (CTR keystream, GHASH, tag
  check) runs as a Boolean circuit. Plaintext bits are released only if the tag verifies and are masked for party 0.
- **No reconstruct function** exists in v8 code. `tests/v8_phase2_mpc_test.py` scans node and MPC-party memory for the
  master key during a real decryption (a regression check, not a proof).

## Enclave readiness and formal model
`src/enclave.h` is an interface with a fail-closed software fallback (see the README threat-model section); there is no
hardware backend. `formal/void_v8_envelope.spthy` is a Tamarin model of the hybrid envelope; its results and limits are in
`formal/README.md`. Benchmarks are in `docs/BENCHMARKS.md`.

## Known limits
Party 0 (node 1) learns the plaintext; the provisioning client briefly holds the master key; clients are not
authenticated; shares live only in node RAM; record size is capped (plaintext 64 B, AAD 32 B). Full list: `HUMAN_TASKS.md`.
