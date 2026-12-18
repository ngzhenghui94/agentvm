# agentvm

Lightweight, throwaway Linux and Windows VMs that AI agents spawn, test in and delete, behind a small HTTP API.

An agent asks for a VM, runs commands in it, looks at the screen, clicks and types, and deletes it when done.
Use it to test installers, run builds on another OS, or let an agent try risky things away from your machine.
It is one Python file plus QEMU/KVM on a Debian host, with no other dependencies.

- **Fast and cheap:** every VM is a copy-on-write copy of a base image, so a new one is ready in seconds and uses little disk.
- **No SSH needed:** commands run through the QEMU guest agent (root on Linux, SYSTEM on Windows).
- **Headless Linux:** Debian and Ubuntu VMs have no desktop, so they boot fast and run in 1 GiB of RAM.
- **Drives the Windows desktop:** screenshots, mouse and keyboard, so agents can test GUI apps.
- **Headless browser in every VM:** Google Chrome on Debian and Ubuntu, Microsoft Edge on Windows.
- **Snapshots:** save a VM (disk and RAM) and roll back to it.
- **Isolated:** VMs get public internet only (see [Security](#security)).

Guests: Debian 13 and Ubuntu 24.04 (headless, with Chrome, `curl`, `git` and `python3`), and Windows Server 2022 with a desktop
(180-day evaluation). macOS is not supported, because Apple only allows macOS VMs on Apple hardware.

## Requirements

- A Debian 12/13 x86_64 host with KVM (bare metal, or a VPS with nested virtualization).
- [Tailscale](https://tailscale.com) on the host: the API listens only on the host's Tailscale address.
- Enough room for your VMs: 1 GiB RAM per Linux VM and 4 GiB per Windows VM by default, plus disk for the base images
  (about 2.5-3.5 GiB per Linux image, 9 GiB for Windows).

## Install

On the host, as root:

```sh
git clone https://github.com/ngzhenghui94/agentvm && cd agentvm
sh install.sh                                                  # packages, user, token, systemd service
sudo -u agentvm python3 /opt/agentvm/agentvm.py build debian   # ~2 min
sudo -u agentvm python3 /opt/agentvm/agentvm.py build ubuntu   # optional; ~2 min
sudo -u agentvm python3 /opt/agentvm/agentvm.py build windows  # optional; ~30-60 min, downloads ~6 GB
```

`install.sh` prints the API address. The API token is in `/etc/agentvm/token`. Run `install.sh` again to update.

- The Windows Administrator password is in `/var/lib/agentvm/base/windows.password`.
- To rebuild a base image, delete the VMs that use it first.
- The Windows evaluation expires after 180 days. VMs are made from the base image, so rebuild the base before then.

## Using it from an agent

Give your agent the API address and token, plus this section. A typical session:

```sh
API=http://<host-tailscale-ip>:8730
AUTH="Authorization: Bearer <token>"

curl -H "$AUTH" -d '{"os":"ubuntu"}' $API/vms                     # -> {"id": "1a2b3c4d", ...}
curl -H "$AUTH" -d '{"cmd":"uname -a"}' $API/vms/1a2b3c4d/exec    # 503 until the guest agent is up; retry
curl -H "$AUTH" -d '{"name":"clean"}' $API/vms/1a2b3c4d/snapshot  # save a known-good state
curl -H "$AUTH" $API/vms/1a2b3c4d/screen > screen.png              # look at the screen (text console on Linux)
curl -H "$AUTH" -X DELETE $API/vms/1a2b3c4d                        # always clean up
```

Tips for agents:

- After creating a VM, poll `exec` until it stops returning 503: about 20 s on Linux, a few minutes on Windows.
- Linux commands run with `sh -c`; Windows commands run in PowerShell.
- Headless browser: `google-chrome --headless --no-sandbox --dump-dom https://example.com` on Linux
  (`--no-sandbox` because `exec` runs as root), and `& "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
  --headless --dump-dom https://example.com` on Windows. Add `--remote-debugging-port=9222` to drive it with
  Playwright or Puppeteer from inside the VM.
- To copy a file in, send it as base64 through `exec` and decode it in the guest, in chunks for large files.
- Take a snapshot before risky steps, then `restore` instead of starting over.
- Delete VMs when finished. Each one holds RAM until it is stopped.

## API

Every call needs `Authorization: Bearer <token>`. Bodies and results are JSON; errors are `{"error": "..."}`.

| Call | Body | Result |
|---|---|---|
| `GET /vms` | | list of VMs |
| `POST /vms` | `{"os": "debian"\|"ubuntu"\|"windows", "cpus"?: 2, "mem"?: 1024}` | new VM, already booting (mem default: 1024 Linux, 4096 Windows) |
| `GET /vms/{id}` | | one VM |
| `DELETE /vms/{id}` | | stops it and deletes its disk |
| `POST /vms/{id}/start`, `/stop` | | |
| `POST /vms/{id}/exec` | `{"cmd": "...", "timeout"?: 60}` | `{exit, stdout, stderr}` |
| `GET /vms/{id}/screen` | | PNG screenshot |
| `POST /vms/{id}/input` | `{"type": "click", "x", "y", "button"?: "left", "count"?: 1}` | buttons: left, right, middle, wheel-up, wheel-down |
| | `{"type": "move", "x", "y"}` | |
| | `{"type": "type", "text": "hello\n"}` | US-keyboard ASCII only |
| | `{"type": "key", "keys": ["ctrl", "alt", "delete"]}` | [QEMU qcodes](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#enum-QKeyCode) |
| `POST /vms/{id}/snapshot`, `/restore` | `{"name": "clean"}` | snapshot of disk and RAM |

Status codes: 400 bad request body, 401 bad token, 404 unknown VM, 409 VM not running or base image not built,
503 guest agent not ready yet, 507 host is short on RAM or disk.

## Security

The API can run anything inside every VM, so treat the token like a root password.

- The API listens only on Tailscale and checks the bearer token on every call.
- QEMU runs as the unprivileged `agentvm` user with a strict seccomp sandbox: it cannot start programs, fork,
  or gain privileges. Only the devices a VM needs are attached (`-nodefaults`).
- If a guest still broke out of QEMU, it lands in a locked-down systemd sandbox: no capabilities, a read-only
  host filesystem except `/var/lib/agentvm`, no home directories, only `/dev/kvm`, no new namespaces, no SUID,
  and no writable-executable memory.
- Each VM has its own NAT network, so VMs can't reach each other.
- `firewall.nft` stops VMs from reaching the host itself, private and link-local ranges, cloud metadata and
  Tailscale. They only get public internet and DNS.
- A VM won't start if the host would drop below 1 GiB free RAM or 15 GiB free disk.

## Settings

Environment variables for the service (set in `agentvm.service`):

| Variable | Default | Meaning |
|---|---|---|
| `AGENTVM_BIND` | set by `install.sh` | address and port to listen on |
| `AGENTVM_TOKEN_FILE` | `/etc/agentvm/token` | bearer token file |
| `AGENTVM_ROOT` | `/var/lib/agentvm` | base images, VMs and cache |
| `AGENTVM_RESERVE_MB` | `1024` | RAM always left free for the host |

## Development

`python3 test_agentvm.py` runs the self-checks.

## License

MIT
