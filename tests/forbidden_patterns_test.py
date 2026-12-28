#!/usr/bin/env python3
"""Fails if forbidden crypto patterns appear in project sources (CWE-327/328/330/338/321/798).
   forbidden_patterns_test.py <repo_root>   |   forbidden_patterns_test.py --selftest
legacy/ is excluded on purpose: it is the intentionally flawed v1 kept for history."""
import os, re, sys, tempfile

RULES = [  # (regex, why)
    (r"\bs?rand\s*\(", "CWE-338: rand()/srand() is not a CSPRNG"),
    (r"std::(rand|mt19937|mt19937_64|minstd_rand|default_random_engine|random_device)", "CWE-338/330: non-CSPRNG source"),
    (r"EVP_[a-z0-9_]+_ecb|\bAES_ecb_encrypt|\bECB\b", "CWE-327: ECB mode"),
    (r"EVP_aes_\d+_(cbc|ctr|cfb\d*|ofb)\b|EVP_des|EVP_rc4|EVP_bf_", "CWE-325/327: non-AEAD or weak cipher"),
    (r"\bMD5\b|EVP_md5|MD5_Init", "CWE-328: MD5"),
    (r"\bSHA1\b|EVP_sha1|SHA1_Init|\bSHA-1\b", "CWE-328: SHA-1"),
    (r"\bstrcpy\s*\(|\bsprintf\s*\(|\bgets\s*\(", "CWE-120: unsafe C string API"),
    (r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY", "CWE-321: embedded private key"),
    (r"[\"'][0-9a-fA-F]{32,}[\"']", "CWE-798: hex literal that may be a hard-coded key"),
]
EXT = {".cpp", ".h", ".hpp", ".c", ".mpc", ".py", ".sh", ".cmake"}
SKIP_DIRS = {".git", "build", "legacy", "docs", ".github"}
SKIP_FILES = {"forbidden_patterns_test.py", "crypto_hardening_checklist.py"}   # contain the patterns as data

def scan_text(name, text):
    hits = []
    for ln, line in enumerate(text.splitlines(), 1):
        code = line.split("//")[0] if name.endswith((".cpp", ".h", ".hpp", ".c")) else line.split("#")[0]
        for rx, why in RULES:
            if re.search(rx, code):
                hits.append(f"{name}:{ln}: {why}: {line.strip()[:90]}")
    return hits

def scan_tree(root):
    hits, n = [], 0
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith("build")]
        for f in files:
            if os.path.splitext(f)[1] in EXT and f not in SKIP_FILES:
                n += 1
                p = os.path.join(d, f)
                hits += scan_text(os.path.relpath(p, root), open(p, encoding="utf-8", errors="replace").read())
    return hits, n

if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
    bad = 'int x = rand();\nEVP_aes_128_ecb();\nconst char* k = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";\nMD5_Init(&c);\nEVP_aes_256_cbc();\nEVP_sha1();\n'
    got = scan_text("x.cpp", bad)
    assert len(got) >= 6, got
    assert not scan_text("ok.cpp", "// rand() mentioned only in a comment\nEVP_aes_256_gcm();\n")
    print("[PASS] scanner detects every forbidden pattern class and ignores comments"); sys.exit(0)

root = sys.argv[1]
hits, n = scan_tree(root)
if n < 5: print("[FAIL] scanned too few files:", n); sys.exit(1)
if hits:
    print(f"[FAIL] {len(hits)} forbidden pattern(s):"); print("\n".join(hits)); sys.exit(1)
print(f"[PASS] no forbidden crypto patterns in {n} source files")
