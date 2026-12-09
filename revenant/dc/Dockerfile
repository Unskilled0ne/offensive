# Samba Active Directory Domain Controller for the revenant gauntlet.
# Debian-based so the domain speaks real Kerberos / LDAP / SMB to attacker tooling.
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      samba samba-ad-provision samba-dsdb-modules samba-vfs-modules \
      smbclient ldb-tools krb5-user winbind acl attr \
      python3 procps iproute2 dnsutils ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Samba writes its own krb5.conf after provisioning; symlink so clients in this
# container use it.
RUN rm -f /etc/krb5.conf

COPY provision.sh /usr/local/bin/provision.sh
COPY seed.sh      /usr/local/bin/seed.sh
COPY acl.py       /usr/local/bin/acl.py
RUN chmod +x /usr/local/bin/provision.sh /usr/local/bin/seed.sh /usr/local/bin/acl.py

EXPOSE 53/tcp 53/udp 88/tcp 88/udp 135/tcp 139/tcp 389/tcp 389/udp 445/tcp 464/tcp 636/tcp 3268/tcp 3269/tcp

ENTRYPOINT ["/usr/local/bin/provision.sh"]
