# SigilFIM — Presentation Guide (8–10 Minutes)

This document provides a structured slide-by-slide outline for presenting **Topic 4: File Integrity Monitoring with Cryptographic Hashes**.

---

## Slide 1 — Title & Problem Statement
- **Title:** SigilFIM — Cryptographically Signed File Integrity Monitoring
- **Context:** After a breach, attackers replace legitimate binaries/scripts with backdoors.
- **Goal:** Detect any unauthorized modification reliably — even if the attacker has root access on the host.

## Slide 2 — Core Concepts
- **Integrity:** Assurance that data has not been altered without authorization.
- **Cryptographic Hash (SHA-256):** Fixed 256-bit fingerprint; a 1-bit change in a file produces a completely different hash (avalanche effect).
- **Industry Context:** Mention **Tripwire** and **AIDE** as classic enterprise FIM tools, and explain why **SigilFIM** was built as a modern, auditable Python CLI.

## Slide 3 — Architecture Overview
- Show the clean modular pipeline:
  `keygen (Ed25519)` → `init (Scanner + Streaming SHA-256 + Canonical JSON + .sig)` → `check (Fail-Closed Verify → Diff Engine → CLI / JSON / HTML)`
- Highlight key engineering decisions:
  - 64 KiB streaming chunks (constant RAM on large files).
  - Never following symlinks (`followlinks=False`) to prevent symlink loops and path escapes.

## Slide 4 — The Attack: Defeating Hash-Only FIM
- Walk through the attack from `docs/security/ATTACK_SCENARIO.md`:
  1. Attacker injects a backdoor into `service.py`.
  2. Attacker computes the new SHA-256 and overwrites `baseline.json`.
  3. A hash-only checker reports **CLEAN (False Negative)**.
- **Takeaway:** Hashing alone does not provide authenticity when the attacker controls the baseline.

## Slide 5 — The Defense: Asymmetric Signatures (Ed25519)
- Explain **Public-Key Cryptography (Private vs. Public Key)**:
  - `private.pem` (`0600`) stays **OFFLINE** on the admin workstation (used only to sign).
  - `public.pem` is deployed on the monitored host (used only to verify).
- Explain **Fail-Closed Verification**: SigilFIM verifies the Ed25519 signature on raw bytes *before* parsing JSON. Any 1-bit edit to `baseline.json` halts execution with **Exit Code `2`**.

## Slide 6 — Live Demo (`bash scripts/demo_attack.sh`)
- Run the 5-step script live in the terminal:
  1. `keygen` (show `mode 0600` & fingerprint)
  2. `init` (show `baseline.json` + `.sig`)
  3. `check` clean → **Exit 0**
  4. Backdoor injected into `service.py` → **Exit 1** + open generated **`audit-report.html`** in browser (show search + Finding Inspector)
  5. Attacker edits `baseline.json` → **Exit 2** (`CRITICAL SECURITY ALERT — BASELINE TAMPERED`)

## Slide 7 — Quality, Security & Open Source Readiness
- **Quality Gate:** 26 automated tests (unit, integration, security/XSS regression), `88%+` coverage, `mypy --strict`, `ruff`.
- **DevSecOps:** GitHub Actions CI, Gitleaks secret scanning, Dependabot, ED25519-signed Git commits.
- **Repository:** `https://github.com/One0/SigilFIM` (MIT License).
