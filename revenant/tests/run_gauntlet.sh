#!/usr/bin/env bash
# The revenant gauntlet: prove the attack surface exists on the weak domain,
# apply the hardening, and prove it is gone - against a live Samba AD DC.
#
#   1. bring up the DC + attacker
#   2. AUDIT  -> expect findings (attack surface present)   [must be > 0]
#   3. HARDEN -> apply defense/harden.sh on the DC
#   4. restart the DC so directory-level config (LDAP signing) takes effect
#   5. RE-AUDIT -> expect a clean report                     [must be == 0]
#
# Exit 0 only if both assertions hold.
set -euo pipefail

cd "$(dirname "$0")/.."
COMPOSE=(docker compose)
DC_IP=172.28.0.2

cleanup() { "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

wait_healthy() {  # poll the dc healthcheck for up to ~5 min
  for _ in $(seq 1 60); do
    [[ "$("${COMPOSE[@]}" ps dc --format '{{.Health}}' 2>/dev/null || true)" == "healthy" ]] && return 0
    sleep 5
  done
  return 1
}

echo "== building and starting the lab =="
"${COMPOSE[@]}" up -d --build

echo "== waiting for the DC to be healthy =="
wait_healthy || { echo "FAIL: DC never became healthy"; "${COMPOSE[@]}" logs dc | tail -30; exit 1; }

# Run the auditor in the attacker container and echo its finding_count from the
# JSON report (not the exit code, which cannot tell a crash from a count).
audit() {  # $1 = report path inside attacker
  "${COMPOSE[@]}" exec -T attacker python3 /usr/local/bin/revenant_audit.py \
    --dc-ip "$DC_IP" --domain GRAVELORD --realm GRAVELORD.LAB \
    --user solaire --password Password1 --json "$1" 1>&2
  "${COMPOSE[@]}" exec -T attacker python3 -c \
    "import json;print(json.load(open('$1'))['finding_count'])"
}

echo
echo "== PHASE 1: AUDIT the weak domain (expect findings) =="
WEAK=$(audit /tmp/weak.json) || { echo "FAIL: auditor did not run"; exit 1; }
echo "findings before hardening: ${WEAK}"
if [[ "${WEAK:-0}" -lt 1 ]]; then
  echo "FAIL: expected the weak domain to have findings, got ${WEAK}"
  exit 1
fi

echo
echo "== PHASE 2: HARDEN the domain =="
"${COMPOSE[@]}" cp defense/harden.sh dc:/usr/local/bin/harden.sh
"${COMPOSE[@]}" exec -T dc bash /usr/local/bin/harden.sh 2>&1 | grep -E "^\[harden\]" || true

echo "== restarting the DC to apply directory config =="
"${COMPOSE[@]}" restart dc
wait_healthy || { echo "FAIL: DC did not recover after restart"; exit 1; }

echo
echo "== PHASE 3: RE-AUDIT the hardened domain (expect clean) =="
HARD=$(audit /tmp/hardened.json) || { echo "FAIL: auditor did not run"; exit 1; }
echo "findings after hardening: ${HARD}"

echo
if [[ "$HARD" -eq 0 ]]; then
  echo "PASS: ${WEAK} finding(s) on the weak domain, 0 after hardening."
  exit 0
fi
echo "FAIL: ${HARD} finding(s) remained after hardening."
exit 1
