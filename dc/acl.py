#!/usr/bin/env python3
"""Add or remove a dangerous ACE on an AD object, by trustee sAMAccountName,
using Samba's own directory bindings on the DC.

seed.sh uses it to grant an attack-path primitive (GenericAll over a tier-0
group, or the DCSync replication rights on the domain head); harden.sh uses it
to take the exact same ACE back. The auditor on the attacker box then proves,
over LDAP, that the primitive is present before hardening and gone after.

Usage: acl.py {add|remove} {genericall|dcsync} <trustee-sam> <target>
  <target> is an LDAP filter for the object, or @DOMAIN for the domain head.
"""
import re
import sys

import ldb
from ldb import SCOPE_SUBTREE
from samba.auth import system_session
from samba.dcerpc import security
from samba.ndr import ndr_pack, ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.sd_utils import SDUtils

SAMDB_URL = "/var/lib/samba/private/sam.ldb"

# Control-access right GUIDs for directory replication; holding both on the
# domain head is DCSync.
GETCHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GETCHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"


def connect():
    db = SamDB(url=SAMDB_URL, session_info=system_session(), lp=LoadParm())
    return db, SDUtils(db)


def sid_of(db, sam):
    res = db.search(expression=f"(sAMAccountName={sam})", attrs=["objectSid"])
    if not res:
        raise SystemExit(f"[acl] no such principal: {sam}")
    return str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))


def dn_of(db, target):
    if target == "@DOMAIN":
        return str(db.domain_dn())
    res = db.search(base=str(db.domain_dn()), scope=SCOPE_SUBTREE, expression=target, attrs=["dn"])
    if not res:
        raise SystemExit(f"[acl] no object matched: {target}")
    return str(res[0].dn)


def aces(kind, sid):
    if kind == "genericall":
        return [f"(A;;GA;;;{sid})"]
    if kind == "dcsync":
        return [f"(OA;;CR;{GETCHANGES};;{sid})", f"(OA;;CR;{GETCHANGES_ALL};;{sid})"]
    raise SystemExit(f"[acl] unknown ACE kind: {kind}")


def remove_trustee(db, sd, dn, sid):
    """Drop every ACE for this trustee from the object's DACL.

    Removing by trustee, not by matching a rebuilt ACE: Samba expands a
    `GA` right into an explicit right list on storage, so an exact-ACE delete
    would miss it. The seeded trustees hold no legitimate ACE on these tier-0
    objects, so removing all of theirs restores the default state exactly."""
    sddl = sd.get_sd_as_sddl(dn)
    head = sddl[:sddl.index("(")]
    aces_present = re.findall(r"\([^)]*\)", sddl[sddl.index("("):])
    kept = [a for a in aces_present if sid not in a]
    new_sddl = head + "".join(kept)
    desc = security.descriptor.from_sddl(new_sddl, security.dom_sid(db.get_domain_sid()))
    msg = ldb.Message()
    msg.dn = ldb.Dn(db, dn)
    msg["nTSecurityDescriptor"] = ldb.MessageElement(ndr_pack(desc), ldb.FLAG_MOD_REPLACE, "nTSecurityDescriptor")
    db.modify(msg, controls=["sd_flags:1:4"])  # DACL only
    return len(aces_present) - len(kept)


def main():
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    action, kind, trustee, target = sys.argv[1:5]
    db, sd = connect()
    sid = sid_of(db, trustee)
    dn = dn_of(db, target)
    if action == "add":
        for ace in aces(kind, sid):
            sd.dacl_add_ace(dn, ace)
    elif action == "remove":
        remove_trustee(db, sd, dn, sid)
    else:
        raise SystemExit(f"[acl] unknown action: {action}")
    print(f"[acl] {action} {kind} for {trustee} ({sid}) on {dn}")


if __name__ == "__main__":
    main()
