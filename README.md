# SigilFIM

[![CI](https://github.com/One0/SigilFIM/actions/workflows/ci.yml/badge.svg)](https://github.com/One0/SigilFIM/actions/workflows/ci.yml)
[![Security](https://github.com/One0/SigilFIM/actions/workflows/security.yml/badge.svg)](https://github.com/One0/SigilFIM/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

**Cryptographically signed File Integrity Monitoring (FIM) CLI with Ed25519 tamper detection.**

SigilFIM is a lightweight, local-first File Integrity Monitoring tool written in Python. It detects unauthorized file modifications using streaming **SHA-256** hashes and protects the baseline database itself against attacker tampering using **Ed25519** digital signatures.

---

## Why SigilFIM?

After compromising a host, attackers often replace legitimate scripts, binaries, or configuration files with backdoors. A naive hash-only checker fails if the attacker modifies both the target file **and** the baseline file storing its SHA-256 hash.

SigilFIM solves this with **asymmetric trust separation**:

1. **Streaming SHA-256 (64 KiB chunks):** Detects any 1-bit change in file content with constant memory usage, plus tracks POSIX permissions (`chmod`) and symbolic links without following them (`followlinks=False`).
2. **Ed25519 Digital Signatures:** The baseline (`baseline.json`) is serialized as canonical JSON and signed with an offline private key (`private.pem`, mode `0600`). Only the public key (`public.pem`) is deployed on monitored hosts.
3. **Fail-Closed Verification:** `sigilfim check` verifies the Ed25519 signature on raw bytes *before* parsing JSON. If the baseline was tampered with, verification halts immediately with **Exit Code `2`**.

### Comparison: SigilFIM vs. Tripwire vs. AIDE

| Feature | **SigilFIM** | **Tripwire (Open Source)** | **AIDE** |
|---|---|---|---|
| **Primary Language** | Python 3.11+ | C++ | C |
| **Setup Complexity** | Minimal (`uv` / `pip`, zero daemon) | High (policy compiler + site/local keys) | Medium (config file + cron) |
| **Baseline Format** | Canonical JSON + `.sig` | Proprietary binary DB | Plaintext / gzipped DB |
| **Baseline Tamper Protection** | Built-in **Ed25519** asymmetric signature | Built-in cryptographic signing | Manual external signing / read-only media |
| **Reporting** | Rich CLI, JSON (SIEM), Standalone HTML | Text / Email | Text / Email |
| **Target Use Case** | Modern DevSecOps, CI/CD, audits, education | Enterprise Linux servers | Traditional Linux servers |

---

## Key Features

- **Ed25519 Key Management (`sigilfim keygen`):** Generates PEM keypairs with atomic `0o600` permissions on the private key and SHA-256 public key fingerprints.
- **Signed Baselines (`sigilfim init`):** Recursively scans directories, applies glob exclusions (`.git`, `.venv`, `__pycache__`, custom `--exclude`), and writes canonical JSON + `.sig`.
- **Fail-Closed Integrity Checks (`sigilfim check`):** Classifies `MODIFIED`, `METADATA_CHANGED`, `ADDED`, and `DELETED` findings.
- **Multi-Format Reporting:** Colorized Rich terminal tables, machine-readable `--format json`, and zero-CDN, XSS-safe interactive `--format html` audit reports.
- **CI/CD Exit Codes:**
  - `0` — **CLEAN:** Signature valid, zero drift detected.
  - `1` — **DRIFT:** Signature valid, file or metadata changes detected.
  - `2` — **TAMPERED:** Critical security alert — Ed25519 signature verification failed.
  - `3` — **ERROR:** Operational/configuration error (missing file, bad key, I/O error).

---

## Quick Start

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/) (or standard `venv` + `pip`).

```bash
git clone https://github.com/One0/SigilFIM.git
cd SigilFIM

uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

### Basic Usage

```bash
# 1. Generate an Ed25519 keypair (keep private.pem OFFLINE!)
sigilfim keygen --private private.pem --public public.pem

# 2. Create a signed baseline for a directory
sigilfim init ./my-app --key private.pem --output baseline.json

# 3. Verify integrity (terminal output)
sigilfim check ./my-app --baseline baseline.json --pubkey public.pem

# 4. Export an interactive HTML audit report or JSON for SIEM/CI
sigilfim check ./my-app -b baseline.json -p public.pem --format html --report-out audit-report.html
sigilfim check ./my-app -b baseline.json -p public.pem --format json --report-out report.json
```

### Live Attack & Defense Demo

Run the self-contained 5-step demonstration (executes safely inside `mktemp -d`):

```bash
bash scripts/demo_attack.sh
```

See [docs/security/ATTACK_SCENARIO.md](docs/security/ATTACK_SCENARIO.md) for the full technical breakdown of the baseline-tampering attack and asymmetric defense.

---

## Architecture

```text
src/sigilfim/
├── cli.py                 # Typer + Rich CLI orchestration & exit codes
├── crypto.py              # Streaming SHA-256 + Ed25519 keygen/sign/verify
├── scanner.py             # Recursive directory walker (safe symlink handling)
├── engine.py              # Pure diff engine (zero I/O, deterministic)
├── storage.py             # Canonical JSON + fail-closed signature loader
├── models.py              # Strictly typed Pydantic v2 domain models
├── exceptions.py          # Domain exception hierarchy mapped to exit codes
└── reporters/
    ├── json_reporter.py   # Machine-readable JSON export
    └── html_reporter.py   # Standalone interactive HTML report (XSS-safe)
```

---

## Testing & Quality Gate

```bash
ruff check .
mypy src tests
pytest
```

All pull requests are verified via GitHub Actions (`CI` for Ruff, Mypy `--strict`, Pytest with `>= 85%` branch coverage, and `Security` for Gitleaks secret scanning).

---

## Security

Read [SECURITY.md](SECURITY.md) for our threat model, key-separation rules, and responsible disclosure guidelines.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and Conventional Commits guidelines.

## License

Released under the [MIT License](LICENSE).
