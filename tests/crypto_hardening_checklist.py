#!/usr/bin/env python3
"""Phase 4 'Crypto Hardening Checklist': asserts every item, prints PASS / BLOCKED per item.
   crypto_hardening_checklist.py <repo_root> <bin_dir>      (needs the v8 build + liboqs)"""
import os, re, shutil, subprocess, sys, tempfile
ROOT, BIN = sys.argv[1], sys.argv[2]
NODE, CLIENT, VC = (os.path.join(BIN, n) for n in ("void_node", "void_client", "void_cipher"))
results, blocked = [], []
def run(*a, **k): return subprocess.run(list(a), capture_output=True, text=True, **k)
def item(name, cond, detail=""):
    results.append((name, bool(cond))); print(("[PASS] " if cond else "[FAIL] ") + name + (f" - {detail}" if detail and not cond else ""))
def read(p): return open(os.path.join(ROOT, p), encoding="utf-8", errors="replace").read()

st = run(NODE, "selftest", "--dir", ".")
if st.returncode != 0:
    print("HUMAN ACTION REQUIRED: install liboqs >= 0.12 and rebuild (selftest needs the hybrid KEM)"); sys.exit(77)
v7 = run(VC)
v7s = run(VC, "--v7-shamir-demo")   # strict-version / obsolete-record rejection demo
src = read("src/void_cipher.cpp") + read("src/void_common.h") + read("src/network_node.cpp") + read("src/network_client.cpp")

item("C1  CSPRNG only, no rand()/mt19937 (CWE-330/338)",
     run("python3", os.path.join(ROOT, "tests/forbidden_patterns_test.py"), ROOT).returncode == 0
     and re.search(r"getrandom|BCryptGenRandom", src) and "RAND_bytes" in src)
item("C2  fresh unique 96-bit AES-GCM nonce, reuse is fatal (CWE-323/329) [v6/v7 + v8]",
     "[PASS] AES-GCM nonce uniqueness guard" in v7.stdout and "[PASS] fresh AES-GCM nonces are unique" in st.stdout,
     v7.stdout[-200:])
tmp = tempfile.mkdtemp()
try:
    run(NODE, "keygen", "--id", "1", "--dir", tmp)
    meta = os.path.join(tmp, "node1.kem.meta")
    ok_meta = os.path.exists(meta)
    srv = lambda: run(NODE, "serve", "--id", "1", "--bind", "tcp://127.0.0.1:29991", "--dir", tmp, "--no-mpc", timeout=5) if False else None
    # expired key: node refuses to start, client refuses to use the pinned key
    open(meta, "w").write("created=1000\nexpires=2000\n")
    n = run(NODE, "serve", "--id", "1", "--bind", "tcp://127.0.0.1:29991", "--dir", tmp, "--no-mpc")
    open(os.path.join(tmp, "m"), "wb").write(b"x")
    c = run(CLIENT, "provision", "--dir", tmp, "--endpoints", "1=tcp://127.0.0.1:29991", "--in", os.path.join(tmp, "m"), "--record-out", os.path.join(tmp, "r"))
    os.remove(meta)
    n2 = run(NODE, "serve", "--id", "1", "--bind", "tcp://127.0.0.1:29991", "--dir", tmp, "--no-mpc")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
item("C3  key zeroization on Secret destruction + cryptoperiod metadata enforced (CWE-320/324)",
     ok_meta and "OPENSSL_cleanse" in src and "secure_clear" in src
     and n.returncode != 0 and "cryptoperiod" in n.stderr and c.returncode != 0 and "cryptoperiod" in c.stderr
     and n2.returncode != 0 and "missing key metadata" in n2.stderr, (n.stderr + c.stderr + n2.stderr)[:300])
item("C4  no downgrade: single-algorithm keys refused, obsolete record versions refused (CWE-757)",
     "[PASS] downgrade to single-algorithm key refused" in st.stdout
     and "Version, nonce, ciphertext, and tag tampering detected" in v7.stdout
     and "strict-version" in v7s.stdout and v7s.returncode == 0, v7s.stdout[-300:])
item("C5  AEAD only: AES-256-GCM everywhere, no CBC/CTR/ECB EVP modes (CWE-325/327)",
     "EVP_aes_256_gcm" in src and not re.search(r"EVP_aes_\d+_(cbc|ctr|ecb|cfb|ofb)", src))
item("C6  policy signatures must verify before use (CWE-347)",
     "if (!verifier.verify(policy))" in read("src/void_cipher.cpp"))
if not re.search(r"class \w+\s*:\s*public PolicyVerifier", read("src/void_cipher.cpp")):
    blocked.append("HUMAN ACTION REQUIRED: provide a concrete PolicyVerifier that validates signatures against a trusted root (e.g. ML-DSA / Ed25519 trust anchor); only the fail-closed interface exists")
item("C7  uniform errors: forged/malformed/tampered requests are indistinguishable (CWE-203/325)",
     "[PASS] malformed, forged and tampered requests get identical error replies" in st.stdout)
item("C8  hybrid X25519 + ML-KEM-768, either component failing aborts (SP 800-227)",
     all(x in st.stdout for x in ("hybrid X25519+ML-KEM-768 round trip", "tampered ML-KEM ciphertext rejected",
                                  "tampered X25519 component rejected", "low-order X25519 point rejected")))
item("C9  static scan of all sources for forbidden patterns passes",
     run("python3", os.path.join(ROOT, "tests/forbidden_patterns_test.py"), ROOT).returncode == 0)
e1 = run(NODE, "enclave-check"); e2 = run(NODE, "enclave-check", "--allow-software-enclave")
item("C10 enclave interface fails closed unless --allow-software-enclave; software fallback never attests or claims hardware",
     e1.returncode != 0 and "FAIL-CLOSED" in e1.stderr and "HUMAN ACTION REQUIRED" in e1.stderr
     and e2.returncode == 0 and "hardware_backed=no" in e2.stderr and "cannot produce a hardware attestation" in e2.stderr,
     e1.stderr + e2.stderr)
blocked.append("HUMAN ACTION REQUIRED: SGX/TrustZone SDK + capable hardware (no hardware enclave backend exists)")
try:
    model = read("formal/void_v8_envelope.spthy")
except OSError:
    model = ""
item("C11 formal model present with hybrid-secrecy, reply-authenticity and the expected-falsified client-auth lemma",
     all(x in model for x in ("secrecy_needs_x25519_break", "secrecy_needs_mlkem_break", "secrecy_fails_if_both_broken",
                              "node_reply_authentic", "client_auth_missing", "EXPECTED: FALSIFIED")))
blocked.append("HUMAN ACTION REQUIRED: re-run the Tamarin model with a Maude version on Tamarin's supported list (3.2.1+) before citing it")
for b in blocked: print(b)
bad = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(bad)}/{len(results)} checklist items pass" + (f"; FAILED: {bad}" if bad else ""))
sys.exit(1 if bad else 0)
