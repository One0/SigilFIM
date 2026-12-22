# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-22

### Added
- **Cryptographic Core (`sigilfim.crypto`):** Streaming SHA-256 file hashing (64 KiB chunks) and Ed25519 keypair generation (`0o600` atomic private key permissions), signing, verification, and public key fingerprints.
- **Filesystem Scanner (`sigilfim.scanner`):** Recursive directory traversal with configurable glob exclusions and safe symlink handling (`followlinks=False`, `lstat`).
- **Diff Engine (`sigilfim.engine`):** Pure, deterministic comparison classifying `MODIFIED`, `METADATA_CHANGED`, `ADDED`, and `DELETED` findings.
- **Canonical Storage (`sigilfim.storage`):** Deterministic JSON serialization (`sort_keys=True`) and fail-closed Ed25519 signature verification before JSON parsing.
- **CLI (`sigilfim.cli`):** `keygen`, `init`, and `check` commands with Rich terminal tables and CI/CD exit codes (`0`, `1`, `2`, `3`).
- **Reporters (`sigilfim.reporters`):** Machine-readable JSON export (`--format json`) and standalone, zero-CDN, XSS-safe interactive HTML audit report (`--format html`).
- **Security Documentation & Demo Lab:** `docs/security/ATTACK_SCENARIO.md`, `docs/PRESENTATION.md`, and self-contained `scripts/demo_attack.sh`.
- **CI/CD & Testing:** 26 unit, integration, and security regression tests (`>= 85%` coverage), `mypy --strict`, `ruff`, Dependabot, and Gitleaks workflows.
