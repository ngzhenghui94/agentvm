#!/bin/sh
# Install or update deVisors on a Debian host. Run as root from this folder.
set -eu
apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils seabios ipxe-qemu xorriso curl
id devisors >/dev/null 2>&1 || useradd --system --home-dir /var/lib/devisors --shell /usr/sbin/nologin devisors
usermod -aG kvm devisors
install -d -o devisors -g devisors -m 750 /var/lib/devisors /var/lib/devisors/base /var/lib/devisors/vms /var/lib/devisors/cache
install -d -m 755 /opt/devisors
install -m 644 devisors.py autounattend.xml firewall.nft /opt/devisors/
install -d -m 750 -g devisors /etc/devisors
[ -s /etc/devisors/token ] || (umask 027; openssl rand -hex 32 > /etc/devisors/token)
chgrp devisors /etc/devisors/token && chmod 640 /etc/devisors/token

# Listen on Tailscale only: the API can run commands inside every VM.
BIND="$(tailscale ip -4 | head -1):8730"
sed "s|@BIND@|$BIND|" devisors.service > /etc/systemd/system/devisors.service
systemctl daemon-reload
systemctl enable devisors.service
systemctl restart devisors.service
echo "deVisors API on http://$BIND (token: /etc/devisors/token)"
