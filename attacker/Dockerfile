# Attacker workstation for the revenant gauntlet: real offensive AD tooling
# (impacket, bloodhound-python) pointed at the Samba AD DC.
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv krb5-user ldap-utils \
      dnsutils iputils-ping netcat-openbsd ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Pin the offensive toolset so CI is reproducible. impacket is pinned to a
# specific master commit: the 0.12.0 release cannot complete an LDAP bind
# against Samba AD (its SASL bind PDU is rejected as an LDAP protocol error);
# this commit fixes that. ldap3 drives the unsigned-bind probe.
ARG IMPACKET_SHA=80e06f078c4265b36ec3f8470254f1094a2d4ac7
RUN python3 -m pip install --no-cache-dir --break-system-packages \
      "https://github.com/fortra/impacket/archive/${IMPACKET_SHA}.zip" \
      ldap3==2.9.1

COPY wait-for-dc.sh /usr/local/bin/wait-for-dc.sh
COPY revenant_audit.py /usr/local/bin/revenant_audit.py
RUN chmod +x /usr/local/bin/wait-for-dc.sh /usr/local/bin/revenant_audit.py

WORKDIR /attacks
# No ENTRYPOINT: the compose `command` (sleep infinity) keeps the box up so the
# gauntlet can exec audit runs into it; `docker run ... bash` still works.
CMD ["bash"]
