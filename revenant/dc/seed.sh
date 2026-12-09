#!/usr/bin/env bash
# Seed the domain with deliberately-weak objects. Each one maps to one check in
# attacker/revenant_audit.py and one step in defense/harden.sh. Passwords here
# are intentionally weak lab values; nothing real.
set -euo pipefail

REALM="$1"   # e.g. GRAVELORD.LAB

st() { samba-tool "$@"; }

# Relax the default complexity/length policy so the weak passwords below are
# accepted. The audit flags this policy; harden.sh restores it.
st domain passwordsettings set --complexity=off --min-pwd-length=4 --history-length=0 --max-pwd-age=0 >/dev/null

echo "[seed] regular users (all share one weak password)"
for u in siegmeyer solaire laurentius quelana; do
  st user create "$u" 'Password1' --given-name="${u^}" >/dev/null
done

echo "[seed] kerberoastable service account (SPN + weak password)"
st user create svc_sql 'Summon-Sign-2' --given-name="SQL Service" >/dev/null
st user setpassword svc_sql --newpassword='Summon-Sign-2' >/dev/null
# Register a Service Principal Name -> this account is now Kerberoastable.
st spn add "MSSQLSvc/sql.${REALM,,}:1433" svc_sql >/dev/null

echo "[seed] AS-REP roastable user (Kerberos pre-auth not required)"
st user create gwyndolin 'Password1' --given-name="Dark Sun" >/dev/null
# Set UF_DONT_REQUIRE_PREAUTH (0x400000) on a normal account (0x200 = 512),
# giving userAccountControl 4194816. Written straight to the sam.ldb.
SAMDB=/var/lib/samba/private/sam.ldb
cat > /tmp/nopreauth.ldif <<LDIF
dn: $(ldbsearch -H "$SAMDB" "(sAMAccountName=gwyndolin)" dn | sed -n 's/^dn: //p')
changetype: modify
replace: userAccountControl
userAccountControl: 4194816
LDIF
ldbmodify -H "$SAMDB" /tmp/nopreauth.ldif
rm -f /tmp/nopreauth.ldif

echo "[seed] tiered groups for BloodHound attack paths"
st group add "Tier0 Admins" >/dev/null 2>&1 || true
st group addmembers "Domain Admins" siegmeyer >/dev/null 2>&1 || true  # over-privileged helpdesk user

echo "[seed] ACL abuse: grant a standard user GenericAll over Domain Admins"
# laurentius can now rewrite the group and add himself -> Domain Admin.
python3 /usr/local/bin/acl.py add genericall laurentius "(sAMAccountName=Domain Admins)"

echo "[seed] DCSync: grant a standard user the replication rights on the domain"
# quelana can now replicate every secret from the domain head.
python3 /usr/local/bin/acl.py add dcsync quelana "@DOMAIN"

echo "[seed] done"
