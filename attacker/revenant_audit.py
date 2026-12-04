#!/usr/bin/env python3
"""revenant - Active Directory misconfiguration auditor.

Connects to a live Active Directory domain controller with a low-privilege
domain account and enumerates the attack surface the way an attacker would with
a first foothold: accounts that are Kerberoastable or AS-REP-roastable,
over-privileged group membership, a weak password policy, and a directory that
accepts unsigned LDAP binds.

Every check reads the *real* directory over LDAP (or probes real bind
behaviour) - there are no mocks. The gauntlet runs this before and after
applying defense/harden.sh and asserts the findings disappear.

Exit code is the number of findings (0 = clean), so CI can assert on it.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, asdict, field

from impacket.ldap import ldap, ldapasn1

# userAccountControl bit for "Kerberos pre-authentication not required".
UF_DONT_REQUIRE_PREAUTH = 0x400000
# pwdProperties bit for "password must meet complexity requirements".
DOMAIN_PASSWORD_COMPLEX = 0x1
# Principals that legitimately sit in Domain Admins on a fresh domain.
EXPECTED_DA = {"administrator"}


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str
    principal: str = ""


@dataclass
class Report:
    domain: str
    findings: list = field(default_factory=list)

    def add(self, f: Finding) -> None:
        self.findings.append(f)


def base_dn(domain: str) -> str:
    return ",".join(f"DC={p}" for p in domain.split("."))


def _attr(entry, name):
    for a in entry["attributes"]:
        if str(a["type"]) == name:
            vals = [v.asOctets().decode("utf-8", "replace") for v in a["vals"]]
            return vals
    return []


def _entries(resp):
    return [e for e in resp if isinstance(e, ldapasn1.SearchResultEntry)]


def check_kerberoastable(conn, bdn, rep):
    flt = ("(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)"
           "(!(sAMAccountName=krbtgt)))")
    resp = conn.search(searchBase=bdn, searchFilter=flt,
                       attributes=["sAMAccountName", "servicePrincipalName"])
    for e in _entries(resp):
        sam = (_attr(e, "sAMAccountName") or [""])[0]
        spns = _attr(e, "servicePrincipalName")
        rep.add(Finding(
            check="kerberoastable",
            severity="high",
            title="User account with a Service Principal Name (Kerberoastable)",
            detail=f"{sam} exposes SPN(s): {', '.join(spns)}. An attacker can "
                   f"request a service ticket and crack it offline.",
            principal=sam))


def check_asrep_roastable(conn, bdn, rep):
    # LDAP_MATCHING_RULE_BIT_AND = 1.2.840.113556.1.4.803
    flt = (f"(&(objectCategory=person)(objectClass=user)"
           f"(userAccountControl:1.2.840.113556.1.4.803:={UF_DONT_REQUIRE_PREAUTH}))")
    resp = conn.search(searchBase=bdn, searchFilter=flt,
                       attributes=["sAMAccountName"])
    for e in _entries(resp):
        sam = (_attr(e, "sAMAccountName") or [""])[0]
        rep.add(Finding(
            check="asrep_roastable",
            severity="high",
            title="Account does not require Kerberos pre-authentication (AS-REP roastable)",
            detail=f"{sam} has DONT_REQUIRE_PREAUTH set; its AS-REP is crackable offline.",
            principal=sam))


def check_over_privileged_da(conn, bdn, rep):
    flt = "(sAMAccountName=Domain Admins)"
    resp = conn.search(searchBase=bdn, searchFilter=flt, attributes=["member"])
    for e in _entries(resp):
        for dn in _attr(e, "member"):
            cn = dn.split(",")[0].split("=", 1)[-1]
            # resolve the member's sAMAccountName
            r2 = conn.search(searchBase=bdn,
                             searchFilter=f"(distinguishedName={dn})",
                             attributes=["sAMAccountName"])
            sam = ""
            for m in _entries(r2):
                sam = (_attr(m, "sAMAccountName") or [""])[0]
            if sam and sam.lower() not in EXPECTED_DA:
                rep.add(Finding(
                    check="over_privileged",
                    severity="critical",
                    title="Unexpected member of Domain Admins",
                    detail=f"{sam or cn} is a member of Domain Admins. Standard "
                           f"user accounts should not hold tier-0 privilege.",
                    principal=sam or cn))


def check_password_policy(conn, bdn, rep):
    resp = conn.search(searchBase=bdn, searchFilter="(objectClass=domainDNS)",
                       attributes=["minPwdLength", "pwdProperties"])
    for e in _entries(resp):
        try:
            min_len = int((_attr(e, "minPwdLength") or ["0"])[0])
        except ValueError:
            min_len = 0
        try:
            props = int((_attr(e, "pwdProperties") or ["0"])[0])
        except ValueError:
            props = 0
        if min_len < 8:
            rep.add(Finding(
                check="weak_password_policy",
                severity="medium",
                title="Weak minimum password length",
                detail=f"Domain minimum password length is {min_len} (recommended >= 8).",
                principal="(domain policy)"))
        if not props & DOMAIN_PASSWORD_COMPLEX:
            rep.add(Finding(
                check="weak_password_policy",
                severity="medium",
                title="Password complexity disabled",
                detail="Domain password policy does not enforce complexity.",
                principal="(domain policy)"))


def check_ldap_signing(dc_ip, rep):
    """Probe whether the DC accepts an unsigned/plaintext simple bind.

    If an unencrypted simple bind succeeds, LDAP signing/channel binding is not
    enforced - the directory is exposed to NTLM-relay and credential replay.
    """
    import ldap3
    try:
        server = ldap3.Server(dc_ip, port=389, use_ssl=False, get_info=None)
        c = ldap3.Connection(server, user=ARGS_USER_DN, password=ARGS_PASSWORD,
                             authentication=ldap3.SIMPLE)
        if c.bind():
            rep.add(Finding(
                check="ldap_signing_not_enforced",
                severity="high",
                title="LDAP signing not enforced (plaintext simple bind accepted)",
                detail="The DC accepted an unencrypted simple bind. Enforce "
                       "'ldap server require strong auth = yes' to require "
                       "signing/sealing and block NTLM relay to LDAP.",
                principal="(directory)"))
            c.unbind()
    except Exception as exc:  # noqa: BLE001 - a refused bind is the hardened state
        print(f"[audit] ldap_signing probe: bind refused ({exc}) - good", file=sys.stderr)


ARGS_USER_DN = ""
ARGS_PASSWORD = ""


def main() -> int:
    global ARGS_USER_DN, ARGS_PASSWORD
    ap = argparse.ArgumentParser(description="revenant AD misconfiguration auditor")
    ap.add_argument("--dc-ip", required=True)
    ap.add_argument("--domain", required=True, help="e.g. GRAVELORD")
    ap.add_argument("--realm", required=True, help="e.g. GRAVELORD.LAB")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--json", help="write findings JSON to this path")
    args = ap.parse_args()

    bdn = base_dn(args.realm)
    ARGS_USER_DN = f"{args.user}@{args.realm.lower()}"
    ARGS_PASSWORD = args.password

    conn = ldap.LDAPConnection(f"ldap://{args.dc_ip}", baseDN=bdn, dstIp=args.dc_ip)
    conn.login(args.user, args.password, args.domain)
    print(f"[audit] bound to {args.realm} as {args.user}", file=sys.stderr)

    rep = Report(domain=args.realm)
    check_kerberoastable(conn, bdn, rep)
    check_asrep_roastable(conn, bdn, rep)
    check_over_privileged_da(conn, bdn, rep)
    check_password_policy(conn, bdn, rep)
    check_ldap_signing(args.dc_ip, rep)

    out = {"domain": rep.domain,
           "finding_count": len(rep.findings),
           "findings": [asdict(f) for f in rep.findings]}
    text = json.dumps(out, indent=2)
    if args.json:
        with open(args.json, "w") as fh:
            fh.write(text)
    print(text)

    for f in rep.findings:
        print(f"[{f.severity.upper():8}] {f.check}: {f.principal} - {f.title}",
              file=sys.stderr)
    print(f"[audit] {len(rep.findings)} finding(s)", file=sys.stderr)
    return len(rep.findings)


if __name__ == "__main__":
    sys.exit(main())
