#!/usr/bin/env bash
# Provision a Samba Active Directory Domain Controller, then seed it with the
# deliberately-weak objects the gauntlet attacks. Idempotent across restarts of
# a persisted volume: if a domain already exists we skip provisioning.
set -euo pipefail

REALM="${REVENANT_REALM:-GRAVELORD.LAB}"
DOMAIN="${REVENANT_DOMAIN:-GRAVELORD}"
DC_ADMIN_PASS="${REVENANT_ADMIN_PASS:-Nito-the-Gravelord-1}"
DNS_FORWARDER="${REVENANT_DNS_FORWARDER:-1.1.1.1}"

SENTINEL=/var/lib/samba/.revenant-provisioned

if [[ -f "$SENTINEL" ]]; then
  echo "[dc] already provisioned; starting samba"
else
  echo "[dc] provisioning domain ${DOMAIN} / realm ${REALM}"
  # A fresh provision requires an empty config; remove any partial state.
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${DC_ADMIN_PASS}" \
    --option="dns forwarder = ${DNS_FORWARDER}"

  # Use the kerberos config samba generated.
  cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

  # INTENTIONAL WEAKNESS (audit finding / hardening item): the weak domain does not
  # require LDAP signing/sealing, so plaintext NTLM LDAP binds are accepted. This
  # mirrors a real misconfigured domain and is what harden.sh flips back on.
  if ! grep -q "ldap server require strong auth" /etc/samba/smb.conf; then
    sed -i "/^\[global\]/a \	ldap server require strong auth = no" /etc/samba/smb.conf
  fi

  echo "[dc] seeding gauntlet objects"
  /usr/local/bin/seed.sh "$REALM"

  touch "$SENTINEL"
  echo "[dc] provision complete"
fi

# Run samba in the foreground as PID 1's child so the container stays up.
exec samba --foreground --no-process-group
