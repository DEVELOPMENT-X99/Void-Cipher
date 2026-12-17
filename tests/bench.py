#!/usr/bin/env python3
"""Phase 6 benchmark: networked 3-of-5 decryption (real MP-SPDZ) vs local AES-256-GCM.
   bench.py <bin_dir> <MPSPDZ_ROOT> [iterations] [--out results.md]
Numbers are for the machine they run on (single host, loopback). They are not a security result."""
import os, shutil, statistics, subprocess, sys, tempfile, time

BIN, ROOT = sys.argv[1], sys.argv[2]
ITER = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 20
OUT = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
NODE, CLIENT, LOCAL = (os.path.join(BIN, n) for n in ("void_node", "void_client", "void_bench_local"))
PORT, MPC_PORT, SIZES = 29560, 29000, (24, 64)

if subprocess.run([NODE, "selftest", "--dir", "."], capture_output=True).returncode != 0:
    print("HUMAN ACTION REQUIRED: install liboqs >= 0.12 and rebuild"); sys.exit(77)
for f in ("compile.py", "malicious-rep-bin-party.x", "Player-Data/P0.pem"):
    if not os.path.exists(os.path.join(ROOT, f)):
        print(f"HUMAN ACTION REQUIRED: build MP-SPDZ and run Scripts/setup-ssl.sh 3 in {ROOT}"); sys.exit(77)

T = tempfile.mkdtemp(prefix="void-bench-"); procs = []
def cleanup():
    for p in procs: p.kill()
    shutil.rmtree(T, ignore_errors=True)
import atexit; atexit.register(cleanup)

shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mpc", "void_gcm_decrypt.mpc"),
            os.path.join(ROOT, "Programs", "Source", "void_gcm_decrypt.mpc"))
keys = os.path.join(T, "keys"); os.mkdir(keys)
for i in range(1, 6): subprocess.run([NODE, "keygen", "--id", str(i), "--dir", keys], capture_output=True, check=True)
EP = ",".join(f"{i}=tcp://127.0.0.1:{PORT + i}" for i in range(1, 6))
for size in SIZES:     # pre-compile each circuit shape once (AAD = 3 bytes)
    subprocess.run(["python3", "compile.py", "-B", "32", "void_gcm_decrypt", str(size), "3", "1", "3", "5"],
                   cwd=ROOT, capture_output=True, check=True)
for i in range(1, 6):
    procs.append(subprocess.Popen([NODE, "serve", "--id", str(i), "--bind", f"tcp://127.0.0.1:{PORT + i}", "--dir", keys,
        "--mpc-root", ROOT, "--mpc-host0", "127.0.0.1", "--mpc-port", str(MPC_PORT), "--mpc-timeout", "240"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
time.sleep(1)

rows = []
for size in SIZES:
    msg = os.path.join(T, f"m{size}"); open(msg, "wb").write(os.urandom(size))
    rec = os.path.join(T, f"r{size}")
    t = time.perf_counter()
    subprocess.run([CLIENT, "provision", "--dir", keys, "--endpoints", EP, "--in", msg, "--record-out", rec, "--aad", "ctx"],
                   capture_output=True, check=True)
    prov_ms = (time.perf_counter() - t) * 1000
    lat = []
    for _ in range(ITER):
        t = time.perf_counter()
        r = subprocess.run([CLIENT, "decrypt", "--dir", keys, "--endpoints", EP, "--record", rec], capture_output=True)
        lat.append((time.perf_counter() - t) * 1000)
        if r.returncode: print("decrypt failed:", r.stderr.decode()); sys.exit(1)
    lat.sort()
    p50, p95, mean = lat[len(lat) // 2], lat[min(len(lat) - 1, int(len(lat) * 0.95))], statistics.mean(lat)
    rows.append((size, prov_ms, mean, p50, p95, size / (mean / 1000) / (1 << 20)))

loc = subprocess.run([LOCAL], capture_output=True, text=True, check=True).stdout.split("\n")
local = {int(l.split()[0]): tuple(float(x) for x in l.split()[2:]) for l in loc if l.strip()}

out = ["| Path | Message | Mean latency | p95 latency | Throughput |", "|---|---|---|---|---|"]
for size, prov, mean, p50, p95, mibs in rows:
    out.append(f"| networked 3-of-5 MPC decrypt (5 nodes, MP-SPDZ) | {size} B | {mean:.0f} ms | {p95:.0f} ms | {mibs:.5f} MiB/s |")
for size in sorted(local):
    us, mibs = local[size]
    label = f"{size} B" if size < 1 << 20 else "1 MiB"
    out.append(f"| local AES-256-GCM seal+open | {label} | {us:.2f} us | n/a | {mibs:.1f} MiB/s |")
out.append("")
out.append(f"Iterations per networked row: {ITER}. Provisioning (5 shares): " +
           ", ".join(f"{s} B: {p:.0f} ms" for s, p, *_ in rows) + ". Host: " + os.uname().nodename + f", {os.cpu_count()} CPU(s).")
text = "\n".join(out)
print(text)
if OUT: open(OUT, "w").write(text + "\n")
