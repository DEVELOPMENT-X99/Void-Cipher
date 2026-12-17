# Benchmarks

Produced by `cmake --build build --target bench` (`tests/bench.py`). Single host, loopback, 5 `void_node`
processes plus real MP-SPDZ (`malicious-rep-bin-party.x`, 3 parties). These numbers describe one machine and one
network path; they say nothing about security and will differ on real multi-host deployments.

Run date: 2026-12-17. Host: 1-CPU virtual machine (authoring sandbox), 15 iterations per networked row.

| Path | Message | Mean latency | p95 latency | Throughput |
|---|---|---|---|---|
| networked 3-of-5 MPC decrypt (5 nodes, MP-SPDZ) | 24 B | 379 ms | 397 ms | 0.00006 MiB/s |
| networked 3-of-5 MPC decrypt (5 nodes, MP-SPDZ) | 64 B | 540 ms | 574 ms | 0.00011 MiB/s |
| local AES-256-GCM seal+open | 24 B | 5.11 us | n/a | 4.5 MiB/s |
| local AES-256-GCM seal+open | 64 B | 5.21 us | n/a | 11.7 MiB/s |
| local AES-256-GCM seal+open | 1 MiB | 674.12 us | n/a | 1483.4 MiB/s |

Provisioning (split + 5 hybrid-KEM envelopes) took 14 ms (24 B) and 7 ms (64 B).

Reading the table: the MPC path costs roughly five orders of magnitude more latency than local AES-GCM. Its
throughput is limited by the circuit (per-bit GHASH) and by the 64-byte record cap, so MiB/s is shown only for
comparison; this design suits wrapping small secrets, not bulk data. The client process start-up time is included
in the networked latency (each decrypt launches `void_client`).

To reproduce on your machine: `cmake --build build --target bench` (needs liboqs and a built MP-SPDZ).
