#!/usr/bin/env bash
set -euo pipefail

# Safe, self-contained SigilFIM Attack & Defense demonstration.
# Operates strictly inside a temporary directory created via mktemp -d.

DEMO_DIR="$(mktemp -d)"
TARGET_DIR="${DEMO_DIR}/app"
mkdir -p "${TARGET_DIR}"

echo "=== SigilFIM Attack & Defense Demo ==="
echo "Working directory: ${DEMO_DIR}"
echo ""

echo "print('Legitimate production service v1.0')" > "${TARGET_DIR}/service.py"
echo "DEBUG=false" > "${TARGET_DIR}/config.env"

echo "[1/5] Generating Ed25519 keypair..."
sigilfim keygen --private "${DEMO_DIR}/private.pem" --public "${DEMO_DIR}/public.pem"

echo ""
echo "[2/5] Creating cryptographically signed baseline..."
sigilfim init "${TARGET_DIR}" --key "${DEMO_DIR}/private.pem" --output "${DEMO_DIR}/baseline.json"

echo ""
echo "[3/5] Verifying clean state (Expect Exit 0)..."
sigilfim check "${TARGET_DIR}" --baseline "${DEMO_DIR}/baseline.json" --pubkey "${DEMO_DIR}/public.pem"

echo ""
echo "[4/5] ATTACK PART 1: Attacker injects backdoor into service.py (Expect Exit 1)..."
echo "print('BACKDOOR_INJECTED')" >> "${TARGET_DIR}/service.py"
set +e
sigilfim check "${TARGET_DIR}"   --baseline "${DEMO_DIR}/baseline.json"   --pubkey "${DEMO_DIR}/public.pem"   --format html   --report-out "${DEMO_DIR}/audit-report.html"
EXIT_CODE=$?
set -e
echo "Exit code: ${EXIT_CODE} | HTML report saved to: ${DEMO_DIR}/audit-report.html"

echo ""
echo "[5/5] ATTACK PART 2: Attacker tampers with baseline.json to hide the backdoor (Expect Exit 2)..."
python3 -c "
from pathlib import Path
p = Path('${DEMO_DIR}/baseline.json')
p.write_text(p.read_text().replace('service.py', 'service.py '), encoding='utf-8')
"
set +e
sigilfim check "${TARGET_DIR}" --baseline "${DEMO_DIR}/baseline.json" --pubkey "${DEMO_DIR}/public.pem"
EXIT_CODE=$?
set -e
echo "Exit code: ${EXIT_CODE} (Fail-Closed tamper detection triggered!)"
