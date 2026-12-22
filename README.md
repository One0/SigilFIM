# SigilFIM

**Cryptographically signed File Integrity Monitoring (FIM) CLI with Ed25519 tamper detection.**

SigilFIM is a lightweight, local-first File Integrity Monitoring tool written in Python. It computes **SHA-256** cryptographic hashes of files to detect unauthorized modifications and protects the baseline database itself using **Ed25519** digital signatures.

> **Project Status:** Mission 001 (Project Foundation & Cryptographic Core) completed. CLI, Scanner, and HTML Reporter are scheduled for Missions 002–003.

## Why SigilFIM?

Standard hash-based integrity checks fail if an attacker compromises both the target file **and** the baseline file containing its hash. SigilFIM solves this by separating trust:

1. **SHA-256** detects any 1-bit change in monitored files.
2. **Ed25519** digital signatures ensure that an attacker without the offline private key cannot forge a valid baseline.
3. **Fail-Closed Verification:** If the baseline signature is invalid, verification halts immediately with exit code `2`.

## Quick Start (Development)

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/) (or standard `venv` + `pip`).

```bash
# Clone the repository
git clone https://github.com/One0/SigilFIM.git
cd SigilFIM

# Create virtual environment and install dependencies
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"

# Run tests, linter, and type checker
pytest
ruff check .
mypy src tests
```

## Architecture

SigilFIM follows a clean modular layout:
- `src/sigilfim/crypto.py` — Streaming SHA-256 file hashing & Ed25519 key generation, signing, and verification.
- `src/sigilfim/models.py` — Strictly typed Pydantic v2 data models (`FileRecord`, `Baseline`, `Finding`, `CheckReport`).
- `src/sigilfim/exceptions.py` — Domain-specific exception hierarchy mapped to CI-friendly exit codes.

## Security

See [SECURITY.md](SECURITY.md) for our threat model, key-handling best practices, and vulnerability reporting process.

## License

Released under the [MIT License](LICENSE).
