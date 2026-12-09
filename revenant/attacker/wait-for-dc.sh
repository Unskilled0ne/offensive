#!/usr/bin/env bash
# Block until the DC answers LDAP, so attacks don't race provisioning.
set -euo pipefail
DC_HOST="${REVENANT_DC_HOST:-dc01.gravelord.lab}"
DC_IP="${REVENANT_DC_IP:-}"
deadline=$(( $(date +%s) + 180 ))
echo "[wait] waiting for ${DC_HOST} LDAP..."
until ldapsearch -x -H "ldap://${DC_IP:-$DC_HOST}" -s base -b "" vendorName >/dev/null 2>&1; do
  if (( $(date +%s) > deadline )); then
    echo "[wait] DC did not come up within timeout" >&2
    exit 1
  fi
  sleep 3
done
echo "[wait] DC is up"
