# deVisors

A small KVM hypervisor for AI agents. It runs Linux (Debian 13 + Xfce) and Windows (Server 2022 eval) VMs on one
Debian host. Agents get an HTTP API to create VMs, run commands, see the screen, click and type, and take snapshots.

- Each VM is a copy-on-write overlay of a base image, so creating one is instant and uses little disk.
- Commands run through the QEMU guest agent (root on Linux, SYSTEM on Windows); no SSH and no inbound ports.
- Each VM has its own NAT network with outbound internet; VMs can't reach each other.
- `firewall.nft` (loaded by the service) blocks VMs from the host itself, private and link-local
  ranges, cloud metadata, Tailscale and the VPN. Only public internet and DNS get through.
- QEMU runs as the unprivileged `devisors` user with a seccomp sandbox and `NoNewPrivileges`.
- The API listens on Tailscale only and needs a bearer token (`/etc/devisors/token` on the host).
- It refuses to start a VM if the host would drop under 1 GiB free RAM (`DEVISORS_RESERVE_MB`)
  or has under 15 GiB free disk.

macOS is not supported: Apple licenses macOS VMs only on Apple hardware.

## Install (on the host, as root)

```sh
sh install.sh                                   # packages, user, token, systemd service
sudo -u devisors python3 /opt/devisors/devisors.py build linux     # ~5 min
sudo -u devisors python3 /opt/devisors/devisors.py build windows   # ~30-60 min, downloads ~6 GB
```

Rebuilding a base image needs its VMs deleted first. The Windows Administrator password is in
`/var/lib/devisors/base/windows.password`. The Server 2022 evaluation runs for 180 days; because VMs are reset from the base, rebuild before then.

## API

`http://<tailscale-ip>:8730`, header `Authorization: Bearer <token>`.

| Call | Body | Result |
|---|---|---|
| `GET /vms` | | list of VMs |
| `POST /vms` | `{"os": "linux"\|"windows", "cpus"?: 2, "mem"?: 2048}` | new VM, already booting |
| `GET /vms/{id}` | | one VM |
| `DELETE /vms/{id}` | | stops it and deletes its disk |
| `POST /vms/{id}/start`, `/stop` | | |
| `POST /vms/{id}/exec` | `{"cmd": "...", "timeout"?: 60}` | `{exit, stdout, stderr}`. Linux runs `sh -c`, Windows runs PowerShell |
| `GET /vms/{id}/screen` | | PNG |
| `POST /vms/{id}/input` | `{"type": "click", "x", "y", "button"?: "left", "count"?: 1}` | buttons: left, right, middle, wheel-up, wheel-down |
| | `{"type": "move", "x", "y"}` | |
| | `{"type": "type", "text": "hello\n"}` | US-keyboard ASCII |
| | `{"type": "key", "keys": ["ctrl", "alt", "delete"]}` | QEMU qcodes |
| `POST /vms/{id}/snapshot`, `/restore` | `{"name": "clean"}` | full snapshot of disk and RAM |

The guest agent needs about 30 s after boot (longer on Windows); until then `exec` returns 503.

```sh
T=$(cat /etc/devisors/token); API=http://100.121.183.83:8730
curl -H "Authorization: Bearer $T" -d '{"os":"linux"}' $API/vms
curl -H "Authorization: Bearer $T" -d '{"cmd":"uname -a"}' $API/vms/<id>/exec
curl -H "Authorization: Bearer $T" $API/vms/<id>/screen > screen.png
```

`python3 test_devisors.py` runs the self-checks.
