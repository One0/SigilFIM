# Attack & Defense Scenario: File Integrity Monitoring

## 1. Context: Why File Integrity Monitoring (FIM) Matters

After gaining unauthorized access to a server, attackers frequently replace legitimate
system binaries, scripts, or configuration files with trojanized versions (backdoors).
**File Integrity Monitoring (FIM)** detects this by computing cryptographic hashes
(such as **SHA-256**) of known-good files and storing them in a **baseline database**.

Existing enterprise tools such as **Tripwire** and **AIDE (Advanced Intrusion Detection
Environment)** pioneered this approach. **SigilFIM** implements the same core security
principles in a lightweight, auditable Python CLI.

---

## 2. The Attack: Defeating Hash-Only Integrity Checks

A naive FIM implementation relies **only** on SHA-256 hashes stored in `baseline.json`
on the monitored host.

### Attack Steps
1. The attacker compromises the host (e.g., via stolen SSH key or RCE).
2. The attacker modifies a critical file (e.g., `bin/service.py`) to insert a backdoor.
3. Normally, `sha256(bin/service.py)` no longer matches `baseline.json`.
4. **The Bypass:** Because the attacker controls the host, they compute the new SHA-256
   of their backdoored file and overwrite the hash inside `baseline.json`.
5. When the administrator runs a hash-only check, the tool compares the backdoored file
   against the attacker's modified baseline and reports **CLEAN (false negative)**.

> **Key Takeaway:** A cryptographic hash (SHA-256) protects against *accidental*
> corruption and *uncoordinated* tampering, but it **cannot** stop an attacker who
> controls both the file and the baseline database.

---

## 3. The Defense: Asymmetric Signatures (Ed25519) & Trust Separation

To defeat the baseline-tampering attack, SigilFIM introduces **asymmetric cryptography**
using an **Ed25519** keypair:

| Key | Location | Purpose |
|---|---|---|
| **Private Key (`private.pem`)** | **OFFLINE** / Admin workstation (`0600`) | Signs canonical `baseline.json` → produces `baseline.json.sig` |
| **Public Key (`public.pem`)** | Deployed on monitored host (read-only) | Verifies `baseline.json.sig` before trusting any hash |

### Why This Stops the Attacker
1. The attacker modifies `bin/service.py` and updates `baseline.json`.
2. Without the offline `private.pem`, the attacker **cannot forge** a valid Ed25519
   signature (`baseline.json.sig`) for the modified `baseline.json`.
3. During `sigilfim check`, SigilFIM executes **Fail-Closed Verification**:
   - **Step 1:** Verify `baseline.json` bytes against `baseline.json.sig` using `public.pem`.
   - **Step 2:** Verification fails → SigilFIM halts immediately with
     `CRITICAL SECURITY ALERT — BASELINE TAMPERED` and **Exit Code `2`**.

---

## 4. Reproducing the Demo Safely

Run the self-contained demonstration script (operates inside an isolated `mktemp -d`
directory):

```bash
bash scripts/demo_attack.sh
```
