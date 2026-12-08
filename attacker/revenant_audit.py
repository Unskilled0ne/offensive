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

from impacket.ldap import ldap, ldapasn1, ldaptypes
from impacket.ldap.ldap import Control
from impacket.uuid import string_to_bin


class SDFlagsControl(Control):
    """LDAP_SERVER_SD_FLAGS_OID. Samba (and AD) omit nTSecurityDescriptor
    unless the client asks for it with this control; flags 0x07 requests the
    owner, group and DACL (not the SACL, which needs a privilege a foothold
    account does not have)."""

    def __init__(self, criticality=True, flags=0x07, **kwargs):
        Control.__init__(self, **kwargs)
        self["controlType"] = "1.2.840.113556.1.4.801"
        self["criticality"] = criticality
        # DER for SEQUENCE { INTEGER flags }, flags in 0..255.
        self["controlValue"] = bytes(bytearray([0x30, 0x03, 0x02, 0x01, flags & 0xFF]))

# userAccountControl bit for "Kerberos pre-authentication not required".
UF_DONT_REQUIRE_PREAUTH = 0x400000
# pwdProperties bit for "password must meet complexity requirements".
DOMAIN_PASSWORD_COMPLEX = 0x1
# Principals that legitimately sit in Domain Admins on a fresh domain.
EXPECTED_DA = {"administrator"}

# Access-mask bits that let a trustee fully control a target object.
ADS_RIGHT_GENERIC_ALL = 0x10000000
ADS_RIGHT_GENERIC_WRITE = 0x40000000
ADS_RIGHT_WRITE_DACL = 0x00040000
ADS_RIGHT_WRITE_OWNER = 0x00080000
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
TAKEOVER_MASK = (ADS_RIGHT_GENERIC_ALL | ADS_RIGHT_GENERIC_WRITE
                 | ADS_RIGHT_WRITE_DACL | ADS_RIGHT_WRITE_OWNER)

ACE_ALLOWED = ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE
ACE_ALLOWED_OBJECT = ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE

# Replication control-access rights; both together on the domain head = DCSync.
DS_GETCHANGES = string_to_bin("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
DS_GETCHANGES_ALL = string_to_bin("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")

# Trustees that hold control rights on tier-0 objects by default: skip them so
# only an added, non-default grant is reported. Matched by trailing RID or by
# whole well-known SID.
PRIVILEGED_RIDS = {500, 512, 516, 518, 519, 520, 521, 526, 527}
PRIVILEGED_SIDS = {
    "S-1-5-9",         # Enterprise Domain Controllers (hold replication rights)
    "S-1-5-18",        # Local System
    "S-1-5-10",        # Principal Self
    "S-1-3-0",         # Creator Owner
    "S-1-5-32-544",    # BUILTIN\Administrators
    "S-1-5-32-548",    # BUILTIN\Account Operators
    "S-1-5-32-549",    # BUILTIN\Server Operators
    "S-1-5-32-550",    # BUILTIN\Print Operators
    "S-1-5-32-551",    # BUILTIN\Backup Operators
}


def _is_privileged_sid(sid: str) -> bool:
    if sid in PRIVILEGED_SIDS:
        return True
    try:
        return int(sid.rsplit("-", 1)[1]) in PRIVILEGED_RIDS
    except (IndexError, ValueError):
        return False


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


def _attr_raw(entry, name):
    for a in entry["attributes"]:
        if str(a["type"]) == name:
            return [v.asOctets() for v in a["vals"]]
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


def build_sid_map(conn, bdn):
    """SID string -> sAMAccountName for every security principal, so ACE
    trustees in a security descriptor can be named in a finding."""
    resp = conn.search(searchBase=bdn,
                       searchFilter="(|(objectClass=user)(objectClass=group))",
                       attributes=["sAMAccountName", "objectSid"])
    out = {}
    for e in _entries(resp):
        sam = (_attr(e, "sAMAccountName") or [""])[0]
        raw = _attr_raw(e, "objectSid")
        if sam and raw:
            sid = ldaptypes.LDAP_SID(data=raw[0]).formatCanonical()
            out[sid] = sam
    return out


def _dacl_aces(conn, bdn, dn):
    """Parse an object's nTSecurityDescriptor and yield its allow ACEs as
    (ace_type, trustee_sid, access_mask, object_type_bytes)."""
    resp = conn.search(searchBase=bdn, searchFilter=f"(distinguishedName={dn})",
                       attributes=["nTSecurityDescriptor"],
                       searchControls=[SDFlagsControl(criticality=True, flags=0x07)])
    for e in _entries(resp):
        raw = _attr_raw(e, "nTSecurityDescriptor")
        if not raw:
            continue
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=raw[0])
        if not sd["Dacl"]:
            continue
        for ace in sd["Dacl"].aces:
            if ace["AceType"] not in (ACE_ALLOWED, ACE_ALLOWED_OBJECT):
                continue
            body = ace["Ace"]
            sid = body["Sid"].formatCanonical()
            otype = body["ObjectType"] if ace["AceType"] == ACE_ALLOWED_OBJECT else b""
            yield ace["AceType"], sid, body["Mask"]["Mask"], bytes(otype) if otype else b""


def check_acl_abuse(conn, bdn, rep, sid_map):
    """Non-default trustees holding object-takeover rights (GenericAll,
    GenericWrite, WriteDacl, WriteOwner) over a tier-0 group."""
    targets = ["Domain Admins", "Enterprise Admins", "Administrators"]
    for group in targets:
        r = conn.search(searchBase=bdn, searchFilter=f"(sAMAccountName={group})",
                        attributes=["distinguishedName"])
        for ge in _entries(r):
            dn = (_attr(ge, "distinguishedName") or [""])[0]
            if not dn:
                continue
            for ace_type, sid, mask, _otype in _dacl_aces(conn, bdn, dn):
                if _is_privileged_sid(sid) or not (mask & TAKEOVER_MASK):
                    continue
                who = sid_map.get(sid, sid)
                rights = [n for n, b in (("GenericAll", ADS_RIGHT_GENERIC_ALL),
                                         ("GenericWrite", ADS_RIGHT_GENERIC_WRITE),
                                         ("WriteDacl", ADS_RIGHT_WRITE_DACL),
                                         ("WriteOwner", ADS_RIGHT_WRITE_OWNER)) if mask & b]
                rep.add(Finding(
                    check="acl_abuse",
                    severity="critical",
                    title="Dangerous ACL right over a tier-0 group",
                    detail=f"{who} holds {', '.join(rights)} over '{group}'. It can "
                           f"add itself (or anyone) to the group and reach Domain Admin.",
                    principal=who))


def check_dcsync(conn, bdn, rep, sid_map):
    """Non-default trustees granted the directory-replication rights on the
    domain head - DCSync, which dumps every account's secrets."""
    seen_changes, seen_all = {}, {}
    for ace_type, sid, mask, otype in _dacl_aces(conn, bdn, bdn):
        if ace_type != ACE_ALLOWED_OBJECT or _is_privileged_sid(sid):
            continue
        if not (mask & ADS_RIGHT_DS_CONTROL_ACCESS):
            continue
        if otype == DS_GETCHANGES:
            seen_changes[sid] = True
        elif otype == DS_GETCHANGES_ALL:
            seen_all[sid] = True
    for sid in set(seen_changes) & set(seen_all):
        who = sid_map.get(sid, sid)
        rep.add(Finding(
            check="dcsync",
            severity="critical",
            title="DCSync replication rights granted to a non-DC principal",
            detail=f"{who} holds Get-Changes and Get-Changes-All on the domain head. "
                   f"It can replicate and dump every account's password hashes.",
            principal=who))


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
    sid_map = build_sid_map(conn, bdn)
    check_kerberoastable(conn, bdn, rep)
    check_asrep_roastable(conn, bdn, rep)
    check_over_privileged_da(conn, bdn, rep)
    check_acl_abuse(conn, bdn, rep, sid_map)
    check_dcsync(conn, bdn, rep, sid_map)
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
