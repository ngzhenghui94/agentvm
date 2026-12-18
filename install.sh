#!/bin/sh
# Install or update agentvm on a Debian host. Run as root from this folder.
set -eu
fail() { echo "$*" >&2; exit 1; }
root=/var/lib/agentvm
pool=$root.ext4
size=${AGENTVM_POOL_GB:-40}
reserve=${AGENTVM_RESERVE_MB:-1024}
case $size$reserve in *[!0-9]*) fail 'Pool and memory sizes must be whole numbers';; esac
[ "$size" -ge 2 ] && [ "$reserve" -ge 1 ] || fail 'Invalid pool or memory reserve'
grep -qw memory /sys/fs/cgroup/cgroup.controllers || fail 'Requires cgroup v2 memory control'
limit=$(($(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo) - reserve))
[ "$limit" -ge 512 ] || fail 'Not enough host memory'
if ! mountpoint -q "$root" && [ -d "$root" ] && [ -n "$(ls -A "$root")" ]; then
    fail 'Existing data: follow the offline storage migration in README.md first'
fi
if [ ! -e "$pool" ]; then
    free=$(df -B1 --output=avail /var/lib | tail -1)
    [ "$free" -ge "$(((size + 15) * 1024 * 1024 * 1024))" ] || fail 'Pool would leave less than 15 GiB free on the host'
fi
ip=$(tailscale ip -4 | head -1)
[ -n "$ip" ] || fail 'Tailscale IPv4 address required'
apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils seabios ipxe-qemu xorriso curl nftables polkitd e2fsprogs openssl
id agentvm >/dev/null 2>&1 || useradd --system --home-dir "$root" --shell /usr/sbin/nologin agentvm
getent group agentvm-guest >/dev/null || groupadd --system agentvm-guest
usermod -aG agentvm-guest agentvm
if id -nG agentvm | grep -qw kvm; then gpasswd -d agentvm kvm; fi

# Reserve physical space up front. Never format or resize an existing pool.
if [ ! -e "$pool" ]; then
    tmp=$(mktemp "$pool.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    fallocate -l "${size}G" "$tmp"
    mkfs.ext4 -q -E nodiscard -m 0 "$tmp"
    free=$(df -B1 --output=avail /var/lib | tail -1)
    [ "$free" -ge 16106127360 ] || fail 'Insufficient host disk reserve after allocation'
    mv "$tmp" "$pool"
    trap - EXIT
fi
install -m 644 var-lib-agentvm.mount /etc/systemd/system/
systemctl daemon-reload
systemctl start var-lib-agentvm.mount
mountpoint -q "$root" || fail 'Storage pool not mounted'
[ "$(losetup -j "$pool" | cut -d: -f1)" = "$(findmnt -no SOURCE -M "$root")" ] || fail 'Unexpected storage mount'
install -d -o agentvm -g agentvm -m 750 "$root" "$root/base" "$root/vms" "$root/cache"

jail=/opt/agentvm/jail
install -d -m 755 "$jail"
for name in bin lib lib64; do ln -sfn "usr/$name" "$jail/$name"; done
install -m 644 agentvm.py autounattend.xml firewall.nft /opt/agentvm/
install -d -m 750 -g agentvm /etc/agentvm
[ -s /etc/agentvm/token ] || (umask 027; openssl rand -hex 32 > /etc/agentvm/token)
chgrp agentvm /etc/agentvm/token && chmod 640 /etc/agentvm/token
install -m 644 50-agentvm.rules /etc/polkit-1/rules.d/
install -m 644 agentvm-guest@.service agentvm-firewall.service /etc/systemd/system/
printf '[Slice]\nMemoryMax=%sM\nMemorySwapMax=0\n' "$limit" > /etc/systemd/system/agentvm.slice
sed -e "s|@BIND@|$ip:8730|" -e "s|@RESERVE@|$reserve|" agentvm.service > /etc/systemd/system/agentvm.service
systemctl daemon-reload
systemctl start agentvm-firewall.service
nft -f /opt/agentvm/firewall.nft
systemctl enable agentvm.service
systemctl restart agentvm.service
echo "agentvm API on http://$ip:8730 (token: /etc/agentvm/token)"
