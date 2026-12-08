# revenant

**An Active Directory misconfiguration gauntlet that proves its findings against a real directory.**

`revenant` stands up a live **Samba Active Directory domain controller**, seeds it
with the misconfigurations that end most internal engagements — a Kerberoastable
service account, an AS-REP-roastable user, a standard user sitting in Domain
Admins, a user with full control over the Domain Admins group, a user holding
DCSync rights, a weak password policy, and a directory that accepts unsigned
LDAP binds —
and then, from a **low-privilege domain foothold**, enumerates that attack surface
the way an attacker would. It then applies hardening and proves, in the same run,
that every finding is gone.

CI runs the whole loop on every push: **attack → harden → re-audit**, asserting
the weak domain has findings and the hardened domain has none. There are no mocks;
the auditor talks real LDAP and Kerberos to a real DC.

```
weak domain  ─► audit ─► 8 findings (exit 8)
                 │
             harden.sh (on the DC)
                 │
hardened dom ─► audit ─► 0 findings (exit 0)   ✓ gauntlet passes
```

## What it checks

| Check | Severity | How it is detected | Hardening |
|---|---|---|---|
| Kerberoastable account | high | user object exposing a `servicePrincipalName` | remove SPN, rotate to a long random password |
| AS-REP roastable account | high | `userAccountControl` has `DONT_REQUIRE_PREAUTH` | clear the flag (require pre-auth) |
| Over-privileged user | critical | non-baseline member of `Domain Admins` | remove from the group |
| Weak password policy | medium | `minPwdLength < 8` / complexity disabled | enforce length 14 + complexity |
| LDAP signing not enforced | high | an unencrypted simple bind is accepted | `ldap server require strong auth = yes` |
| ACL abuse over a tier-0 group | critical | a non-default trustee with GenericAll / GenericWrite / WriteDacl / WriteOwner on Domain Admins (from its `nTSecurityDescriptor`) | drop the ACE |
| DCSync rights | critical | a non-DC principal granted both replication rights (`Get-Changes` + `Get-Changes-All`) on the domain head | drop the ACEs |

Each row maps to one object in [`dc/seed.sh`](dc/seed.sh), one check in
[`attacker/revenant_audit.py`](attacker/revenant_audit.py), and one step in
[`defense/harden.sh`](defense/harden.sh). The ACL and DCSync findings are read
from the object security descriptors over LDAP, with the
`LDAP_SERVER_SD_FLAGS` control so the DC returns the DACL to the foothold
account; [`dc/acl.py`](dc/acl.py) grants and revokes them on the DC with
Samba's own bindings.

## Run it

Requires Docker with the Compose plugin.

```bash
bash tests/run_gauntlet.sh
```

The script builds both images, waits for the DC to provision, audits, hardens,
restarts the DC, and re-audits — exiting non-zero if either assertion fails.

To explore the lab by hand:

```bash
docker compose up -d --build
# audit from the attacker foothold
docker compose exec attacker python3 /usr/local/bin/revenant_audit.py \
  --dc-ip 172.28.0.2 --domain GRAVELORD --realm GRAVELORD.LAB \
  --user solaire --password Password1
docker compose down -v
```

## Layout

```
dc/        Samba AD DC image + provisioning + weak-object seeding (acl.py grants/revokes ACEs)
attacker/  low-privilege workstation image + the LDAP/Kerberos auditor
defense/   harden.sh — remediates every finding on the DC
tests/     run_gauntlet.sh — the attack → harden → re-audit orchestrator
.github/   CI: the gauntlet + shellcheck
```

## Design notes

- **A real domain, not a mock.** The DC is Samba in AD-DC mode, so Kerberos,
  LDAP and SMB behave like a production directory. Findings are proven by what
  the directory actually answers: the ACL and DCSync checks parse the real
  `nTSecurityDescriptor` the DC returns, and hardening is proven by the same
  descriptor coming back clean.
- **Reproducible tooling.** `impacket` is pinned to a specific commit (see
  [`attacker/Dockerfile`](attacker/Dockerfile)): the 0.12.0 release cannot
  complete an LDAP bind against Samba AD — its SASL bind PDU is rejected as an
  LDAP protocol error — and the pinned commit fixes it.
- **The hardened state is the secure default.** The only intentional weakening
  in the DC image is `ldap server require strong auth = no`; `harden.sh` flips it
  back, and the auditor's own impacket bind keeps working afterwards because it
  negotiates a sealed NTLM bind.

## Limits (what this does and does not prove)

- **It is a detection-and-remediation gauntlet, not an offline-cracking demo.**
  It proves each misconfiguration is *present and reachable* from a foothold, and
  that hardening removes it. It does not crack captured hashes.
- **Samba is not Windows.** Two attacks that need a Windows KDC are detected here
  but not carried through to a captured ticket, because Samba 4.17's Heimdal KDC
  does not honour them the way AD does: it still demands pre-authentication for an
  account flagged `DONT_REQUIRE_PREAUTH` (so AS-REP roasting is detected, not
  harvested), and its service-ticket reply uses a checksum type impacket rejects
  on the TGS request (`KRB_AP_ERR_INAPP_CKSUM`). The misconfiguration detection
  and the hardening are real; the ticket-harvesting step is out of scope on Linux.
- **Samba does not emit Windows Security event logs** (no 4768/4769/4624), so
  this project deliberately does not claim Windows-event-based detections. A
  log-based detection layer would belong on a real Windows DC.
- The lab's weak passwords and realm are fixed, lab-only values; nothing here is
  a credential for any real system.

## License

MIT — see [LICENSE](LICENSE).
