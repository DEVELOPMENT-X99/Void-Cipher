# Formal model

`void_v8_envelope.spthy` is a Tamarin (symbolic, Dolev-Yao) model of the client-to-node envelope:
hybrid KEM (X25519 + ML-KEM-768), KDF, AEAD, pinned node keys, and the node reply.

```bash
LC_ALL=C.UTF-8 tamarin-prover --prove formal/void_v8_envelope.spthy
```

Result of the last run (Tamarin 1.12.0, Maude 3.2, 0 wellformedness warnings, ~1 s):

| Lemma | Result | Meaning |
|---|---|---|
| `executable` | verified | an honest client/node run exists |
| `secrecy_needs_x25519_break` | verified | breaking ML-KEM alone does not reveal a share |
| `secrecy_needs_mlkem_break` | verified | breaking X25519 alone does not reveal a share |
| `secrecy_fails_if_both_broken` | verified | non-vacuity: with both broken, the share leaks |
| `node_reply_authentic` | verified | the client only accepts replies produced by the pinned node |
| `client_auth_missing` | **falsified (expected)** | any holder of the node public keys can submit a share: no client authentication |

What this does **not** cover: the MPC protocol, Shamir sharing, TLS between MPC parties, the replay cache,
timing, or implementation bugs. KEMs are abstracted as "encapsulate a fresh secret" (assumes IND-CCA security of both).
Maude 3.2 is not on Tamarin 1.12.0's officially supported list (it warned but ran); re-run with Maude 3.2.1 or newer
before citing the results. ProVerif/Tamarin proofs are only as good as the model.
