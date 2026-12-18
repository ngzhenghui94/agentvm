#!/bin/sh
# Install or update agentvm on a Debian host. Run as root from this folder.
set -eu
apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils seabios ipxe-qemu xorriso curl
id agentvm >/dev/null 2>&1 || useradd --system --home-dir /var/lib/agentvm --shell /usr/sbin/nologin agentvm
usermod -aG kvm agentvm
install -d -o agentvm -g agentvm -m 750 /var/lib/agentvm /var/lib/agentvm/base /var/lib/agentvm/vms /var/lib/agentvm/cache
install -d -m 755 /opt/agentvm
install -m 644 agentvm.py autounattend.xml firewall.nft /opt/agentvm/
install -d -m 750 -g agentvm /etc/agentvm
[ -s /etc/agentvm/token ] || (umask 027; openssl rand -hex 32 > /etc/agentvm/token)
chgrp agentvm /etc/agentvm/token && chmod 640 /etc/agentvm/token

# Listen on Tailscale only: the API can run commands inside every VM.
BIND="$(tailscale ip -4 | head -1):8730"
sed "s|@BIND@|$BIND|" agentvm.service > /etc/systemd/system/agentvm.service
systemctl daemon-reload
systemctl enable agentvm.service
systemctl restart agentvm.service
echo "agentvm API on http://$BIND (token: /etc/agentvm/token)"
