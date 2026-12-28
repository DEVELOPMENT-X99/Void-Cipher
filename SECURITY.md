# Security Policy

Void Cipher is an unaudited research prototype. Do not use it to protect real data.

## Reporting a vulnerability
Please do not open a public issue for security problems. Use GitHub's
[private vulnerability reporting](https://github.com/DEVELOPMENT-X99/Void-Cipher/security/advisories/new)
for this repository. Include the version or commit, a minimal reproduction, and the impact you expect.

## Scope
In scope: `src/`, `mpc/`, `tests/`, `Dockerfile.v8`, `docker-compose.v8.yml`.
Out of scope: `legacy/` (intentionally flawed historical code) and the known limitations listed in
[HUMAN_TASKS.md](HUMAN_TASKS.md), section F.

## Supported versions
Only the `main` branch (v8.x) receives fixes.
