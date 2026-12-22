# revenant

An Active Directory lab that finds common misconfigurations, fixes them, and checks again.

It starts a Samba domain controller with weak settings and audits it from a low-privilege account. It then hardens the domain and repeats the audit. The first audit reports 8 findings and the second reports 0.

| Finding | Severity | Fix |
|---|---|---|
| Kerberoastable account | High | Remove the SPN and set a long random password |
| AS-REP roastable account | High | Require pre-authentication |
| Standard user in Domain Admins | Critical | Remove from the group |
| User with full control over Domain Admins | Critical | Remove the permission |
| User with DCSync rights | Critical | Remove the permissions |
| Weak password policy | Medium | At least 14 characters, with complexity |
| Unsigned LDAP accepted | High | Require strong authentication |

## Run

Requires Docker with Compose.

```bash
bash tests/run_gauntlet.sh
```

To explore the lab by hand:

```bash
docker compose up -d --build
docker compose exec attacker python3 /usr/local/bin/revenant_audit.py \
  --dc-ip 172.28.0.2 --domain GRAVELORD --realm GRAVELORD.LAB \
  --user solaire --password Password1
docker compose down -v
```

## Files

| Path | Contents |
|---|---|
| `dc/` | Domain controller and weak settings |
| `attacker/` | LDAP and Kerberos audit |
| `defense/` | Hardening script |
| `tests/` | Audit, harden, audit again |

## Limits

- It finds the misconfigurations but does not crack passwords or hashes.
- Samba is not Windows. Roastable accounts are detected, but tickets are not captured.
- Samba does not write Windows security events, so log detection is not covered.
- impacket is pinned to a commit, because version 0.12.0 cannot connect to Samba over LDAP.
- All passwords are lab values.

## License

[MIT](LICENSE)
