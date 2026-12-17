#!/usr/bin/env python3
"""Phase 2: real 3-party MPC decryption through void_node/void_client, plus key-isolation checks.

  v8_phase2_mpc_test.py <bin_dir> <MPSPDZ_ROOT>

Asserts (all on real MP-SPDZ `malicious-rep-bin-party.x`, no simulator):
  1. client -> nodes 1,3,5 -> MPC -> plaintext equals the original input
  2. a record with a flipped tag byte is rejected and releases nothing
  3. memory isolation: while nodes and MPC parties run, the 32-byte master key never appears in the
     memory of ANY node or MPC-party process; each node holds exactly its own share and no other.
Memory scanning is a regression check for key-reconstruction bugs, not a proof of security.
Exit 77 (CTest SKIP) if prerequisites are missing.
"""
import os, shutil, subprocess, sys, tempfile, time

BIN, ROOT = sys.argv[1], sys.argv[2]
NODE, CLIENT, CLIENT_T = (os.path.join(BIN, n) for n in ("void_node", "void_client", "void_client_testhooks"))
PORT, MPC_PORT = 28560, 28000
PLAINTEXT = b"phase2 real MPC test 24B"          # 24 bytes
assert len(PLAINTEXT) == 24

def skip(msg):
    print("HUMAN ACTION REQUIRED:", msg); sys.exit(77)

if subprocess.run([NODE, "selftest", "--dir", "."], capture_output=True).returncode != 0:
    skip("install liboqs >= 0.12 and rebuild with -Dliboqs_DIR=<prefix>/lib/cmake/liboqs")
for f in ("compile.py", "malicious-rep-bin-party.x", "Player-Data/P0.pem"):
    if not os.path.exists(os.path.join(ROOT, f)):
        skip(f"build MP-SPDZ and run Scripts/setup-ssl.sh 3 in {ROOT} (missing {f})")

T = tempfile.mkdtemp(prefix="void-p2-")
procs = []
def cleanup():
    for p in procs:
        p.kill()
    shutil.rmtree(T, ignore_errors=True)
def fail(msg):
    print("[FAIL]", msg)
    for i in range(1, 6):
        lf = os.path.join(T, f"node{i}.log")
        if os.path.exists(lf):
            print(f"--- node{i}.log"); print(open(lf).read()[-600:])
    cleanup(); sys.exit(1)
def ok(msg): print("[PASS]", msg)

# ---- memory scanner -------------------------------------------------------------------
def regions(pid):
    with open(f"/proc/{pid}/maps") as m:
        for line in m:
            parts = line.split()
            if "r" not in parts[1] or (len(parts) > 5 and parts[5] in ("[vvar]", "[vsyscall]", "[vdso]")):
                continue
            a, b = (int(x, 16) for x in parts[0].split("-"))
            yield a, b - a
CHUNK, OVERLAP, MAX_REGION = 16 << 20, 64, 1 << 30   # skip >1 GiB mappings (e.g. ASan shadow memory)
def scan(pid, needles):
    found = set()
    try:
        with open(f"/proc/{pid}/mem", "rb", 0) as mem:
            for start, size in regions(pid):
                if size > MAX_REGION:
                    continue
                off, tail = 0, b""
                while off < size:
                    n = min(CHUNK, size - off)
                    try:
                        mem.seek(start + off); data = tail + mem.read(n)
                    except (OSError, ValueError, OverflowError, MemoryError):
                        break
                    for name, nd in needles.items():
                        if nd in data: found.add(name)
                    tail = data[-OVERLAP:]; off += n
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        pass
    return found
def pids_by_cmd(substr):
    out = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if substr in open(f"/proc/{d}/cmdline").read().replace("\0", " "):
                    out.append(int(d))
            except OSError:
                pass
    return out

# ---- setup ----------------------------------------------------------------------------
shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mpc", "void_gcm_decrypt.mpc"),
            os.path.join(ROOT, "Programs", "Source", "void_gcm_decrypt.mpc"))
r = subprocess.run(["python3", "compile.py", "-B", "32", "void_gcm_decrypt", "24", "3", "1", "3", "5"],
                   cwd=ROOT, capture_output=True, text=True)   # pre-compile: nodes would race otherwise
if r.returncode != 0: fail("MP-SPDZ compile failed:\n" + r.stderr[-800:])

keys = os.path.join(T, "keys"); os.mkdir(keys)
for i in range(1, 6):
    if subprocess.run([NODE, "keygen", "--id", str(i), "--dir", keys], capture_output=True).returncode:
        fail(f"keygen {i}")
EP = ",".join(f"{i}=tcp://127.0.0.1:{PORT + i}" for i in range(1, 6))
node_pid = {}
for i in range(1, 6):
    p = subprocess.Popen([NODE, "serve", "--id", str(i), "--bind", f"tcp://127.0.0.1:{PORT + i}", "--dir", keys,
                          "--mpc-root", ROOT, "--mpc-host0", "127.0.0.1", "--mpc-port", str(MPC_PORT),
                          "--mpc-timeout", "240"], stdout=open(os.path.join(T, f"node{i}.log"), "w"),
                         stderr=subprocess.STDOUT)
    procs.append(p); node_pid[i] = p.pid
time.sleep(1)
open(os.path.join(T, "m.txt"), "wb").write(PLAINTEXT)
rec, dump = os.path.join(T, "rec.bin"), os.path.join(T, "dump.txt")
r = subprocess.run([CLIENT_T, "provision", "--dir", keys, "--endpoints", EP, "--in", os.path.join(T, "m.txt"),
                    "--record-out", rec, "--aad", "ctx", "--test-dump", dump], capture_output=True, text=True)
if r.returncode: fail("provision: " + r.stderr + r.stdout)
secrets = {l.split()[0]: bytes.fromhex(l.split()[1]) for l in open(dump)}
master = secrets.pop("master")

# ---- memory isolation, stage A: before any decryption ---------------------------------
needles = {"master": master, **secrets}
for i in (1, 2, 3, 4, 5):
    f = scan(node_pid[i], needles)
    if f != {f"share{i}"}:
        fail(f"node {i} memory holds {sorted(f)}; expected exactly its own share ['share{i}'] and no master key")
ok("each node holds only its own share (positive control found, master key absent)")

# ---- real MPC decryption with concurrent memory scanning ------------------------------
# Three consecutive decryptions (the MPC itself can finish in well under a second), then a final scan of
# the nodes after completion, so freed-but-not-wiped key copies would also be found.
samples, leaked = 0, set()
for round_no in range(3):
    dec = subprocess.Popen([CLIENT, "decrypt", "--dir", keys, "--endpoints", EP, "--record", rec],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    while dec.poll() is None:
        targets = [node_pid[i] for i in (1, 3, 5)] + pids_by_cmd("malicious-rep-bin-party.x")
        for pid in targets:
            leaked |= scan(pid, {"master": master})
            samples += 1
        time.sleep(0.05)
    out, err = dec.communicate()
    if dec.returncode: fail("decrypt failed: " + err.decode())
    if out.rstrip(b"\n") != PLAINTEXT: fail(f"plaintext mismatch: {out!r}")
for i in (1, 2, 3, 4, 5):
    leaked |= scan(node_pid[i], {"master": master}); samples += 1
ok("3 consecutive 3-party MPC decryptions returned the exact plaintext")
if leaked: fail("MASTER KEY FOUND IN PROCESS MEMORY during or after MPC")
if samples < 8: fail(f"too few memory samples ({samples}); test is not meaningful")
ok(f"master key absent from all node + MPC-party memory ({samples} scans)")

# ---- tamper: flipped tag byte must be rejected, nothing released ----------------------
b = bytearray(open(rec, "rb").read()); b[8 + 16 + 12] ^= 1
bad = os.path.join(T, "rec_bad.bin"); open(bad, "wb").write(b)
r = subprocess.run([CLIENT, "decrypt", "--dir", keys, "--endpoints", EP, "--record", bad], capture_output=True)
if r.returncode == 0 or PLAINTEXT in r.stdout: fail("tampered record was not rejected")
if b"authentication failed" not in r.stderr: fail("expected an authentication failure, got: " + r.stderr.decode())
ok("tampered record rejected inside the MPC, no plaintext released")
cleanup()
