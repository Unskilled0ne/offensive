#!/usr/bin/env bash
# Remediate every weakness revenant_audit.py reports. Runs on the domain
# controller (it uses samba-tool and edits smb.conf). After this runs, a fresh
# audit must come back clean. Each block names the finding it closes.
set -euo pipefail

REALM="${REVENANT_REALM:-GRAVELORD.LAB}"
ADMIN_PASS="${REVENANT_ADMIN_PASS:-Nito-the-Gravelord-1}"
st() { samba-tool "$@"; }

echo "[harden] 1/7 kerberoastable: remove the SPN from the service account"
# A user SPN is what makes the account roastable. Real remediation is a gMSA or
# a long random password with AES-only; removing the exposed SPN closes the
# offline-crack path for this lab account.
st spn delete "MSSQLSvc/sql.${REALM,,}:1433" svc_sql || true
st user setpassword svc_sql \
   --newpassword='b8Jr2!q9Xf4w@Lp6Zk=7Vt1Ng3Mh5Rd' >/dev/null

echo "[harden] 2/7 AS-REP roastable: require Kerberos pre-authentication"
# Clear UF_DONT_REQUIRE_PREAUTH -> back to a normal enabled account (512).
SAMDB=/var/lib/samba/private/sam.ldb
DN=$(ldbsearch -H "$SAMDB" "(sAMAccountName=gwyndolin)" dn | sed -n 's/^dn: //p')
printf 'dn: %s\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 512\n' \
   "$DN" | ldbmodify -H "ldap://localhost" -U "Administrator%${ADMIN_PASS}"

echo "[harden] 3/7 over-privileged: remove the standard user from Domain Admins"
st group removemembers "Domain Admins" siegmeyer || true

echo "[harden] 4/7 ACL abuse: remove GenericAll over Domain Admins"
python3 /usr/local/bin/acl.py remove genericall laurentius "(sAMAccountName=Domain Admins)"

echo "[harden] 5/7 DCSync: remove the replication rights from the standard user"
python3 /usr/local/bin/acl.py remove dcsync quelana "@DOMAIN"

echo "[harden] 6/7 weak password policy: enforce length + complexity"
st domain passwordsettings set --complexity=on --min-pwd-length=14 >/dev/null

echo "[harden] 7/7 LDAP signing: require strong auth (signing/sealing)"
# Flip the intentional weakness back to the secure default and reload samba.
sed -i 's/ldap server require strong auth = no/ldap server require strong auth = yes/' \
   /etc/samba/smb.conf
# Drop the lab-only ntlm/log knobs if present.
sed -i '/ntlm auth = yes/d;/log level = 3 auth:5/d' /etc/samba/smb.conf || true

echo "[harden] reloading samba to apply directory config"
smbcontrol all reload-config 2>/dev/null || true

echo "[harden] complete"
