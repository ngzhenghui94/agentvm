#!/usr/bin/env python3
"""agentvm: a small KVM hypervisor API for agent sandboxes (Linux and Windows guests).

  agentvm.py serve                  run the HTTP API (AGENTVM_BIND, token in AGENTVM_TOKEN_FILE)
  agentvm.py build debian|ubuntu|windows    build a base image; every VM is a copy-on-write overlay of it
"""
import base64, hmac, json, os, re, secrets, shutil, socket, struct, subprocess, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.environ.get("AGENTVM_ROOT", "/var/lib/agentvm")
BASE, VMS, CACHE = f"{ROOT}/base", f"{ROOT}/vms", f"{ROOT}/cache"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULTS = {"debian": (2, 1024), "ubuntu": (2, 1024), "windows": (2, 4096)}  # (cpus, MiB)
RESERVE_MB = int(os.environ.get("AGENTVM_RESERVE_MB", "1024"))  # RAM kept free for the host's own services
MIN_DISK_GB = 15
ID_RE, SNAP_RE, QCODE_RE = re.compile(r"^[a-f0-9]{8}$"), re.compile(r"^[A-Za-z0-9_-]{1,32}$"), re.compile(r"^[a-z0-9_]{1,24}$")
URLS = {
    "debian": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
    "ubuntu": "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",  # 24.04 LTS, qcow2
    "windows": "https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US",  # Server 2022 eval
    "virtio": "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso",
}
WIN_PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


class ApiError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


_locks, _locks_guard, _start_lock = {}, threading.Lock(), threading.Lock()


def lock(path):  # QMP and the guest agent serve one client at a time
    with _locks_guard:
        return _locks.setdefault(path, threading.RLock())


# ---------- QEMU ----------

def qemu_args(os_name, d, disk, cpus, mem):
    win = os_name == "windows"
    # -nodefaults: no default serial, parallel, monitor or CD-ROM devices; each device is guest-reachable attack surface
    return ["qemu-system-x86_64", "-nodefaults", "-name", f"dv-{os.path.basename(d)}", "-machine", "q35,accel=kvm",
            "-cpu", "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time" if win else "host",
            "-smp", str(cpus), "-m", str(mem),
            "-drive", f"file={disk},if=none,id=d0,format=qcow2",
            # Windows boots from the q35 SATA port: inbox driver, nothing to inject for the boot disk
            "-device", "ide-hd,drive=d0,bus=ide.0" if win else "virtio-blk-pci,drive=d0",
            "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
            "-device", "virtio-serial", "-chardev", f"socket,path={d}/qga.sock,server=on,wait=off,id=qga0",
            "-device", "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0",
            "-qmp", f"unix:{d}/qmp.sock,server=on,wait=off",
            "-device", "qemu-xhci", "-device", "usb-tablet", "-vga", "std", "-display", "none",
            # seccomp filter against a guest that exploits QEMU: no exec, fork, setuid or scheduler changes.
            # spawn=deny is why VMs are not started with -daemonize (it forks).
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]


def _reply(f):
    while True:
        line = f.readline()
        if not line:
            raise ApiError(503, "connection closed by QEMU")
        try:
            return json.loads(line.lstrip(b"\xff"))
        except ValueError:
            continue  # partial or stale line left by an earlier client


def qmp(d, *cmds):
    """Run (command, args) pairs in one QMP session; return the last result."""
    with lock(f"{d}/qmp.sock"), socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        try:
            s.connect(f"{d}/qmp.sock")
        except OSError:
            raise ApiError(409, "VM is not running")
        f = s.makefile("rwb")
        f.readline()  # greeting
        for name, args in (("qmp_capabilities", {}),) + cmds:
            f.write(json.dumps({"execute": name, "arguments": args}).encode() + b"\n")
            f.flush()
            r = _reply(f)
            while "event" in r:
                r = _reply(f)
            if "error" in r:
                raise ApiError(400, r["error"]["desc"])
        return r["return"]


def qga(d, name, timeout=10, **args):
    with lock(f"{d}/qga.sock"), socket.socket(socket.AF_UNIX) as s:
        s.settimeout(timeout)
        try:
            s.connect(f"{d}/qga.sock")
            f = s.makefile("rwb")
            sync = secrets.randbelow(2**31)
            # 0xFF resets the agent's parser; the sync id skips replies meant for an earlier client
            f.write(b"\xff" + json.dumps({"execute": "guest-sync-delimited", "arguments": {"id": sync}}).encode() + b"\n")
            f.flush()
            while _reply(f).get("return") != sync:
                pass
            f.write(json.dumps({"execute": name, "arguments": args}).encode() + b"\n")
            f.flush()
            r = _reply(f)
        except TimeoutError:
            raise ApiError(503, "guest agent not responding (still booting?)")
        except OSError:
            raise ApiError(409, "VM is not running")
        if "error" in r:
            raise ApiError(400, r["error"]["desc"])
        return r["return"]


# ---------- VMs ----------

def vdir(vm_id):
    return f"{VMS}/{vm_id}"


def load(vm_id):
    if not ID_RE.match(vm_id or ""):
        raise ApiError(404, "no such VM")
    try:
        with open(f"{vdir(vm_id)}/meta.json") as f:
            return json.load(f)
    except FileNotFoundError:
        raise ApiError(404, "no such VM")


def pid_of(vm_id):
    try:
        pid = int(open(f"{vdir(vm_id)}/pid").read())
        if f"dv-{vm_id}".encode() in open(f"/proc/{pid}/cmdline", "rb").read():  # guards against pid reuse
            return pid
    except (OSError, ValueError):
        pass


def info(vm):
    return {**vm, "running": bool(pid_of(vm["id"]))}


def all_vms():
    return [info(load(i)) for i in sorted(os.listdir(VMS)) if ID_RE.match(i) and os.path.exists(f"{vdir(i)}/meta.json")]


def need_mem(mb):
    avail = int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read())[1]) // 1024
    if avail < mb + RESERVE_MB:
        raise ApiError(507, f"not enough RAM: {avail} MiB free, VM needs {mb} + {RESERVE_MB} reserved for the host")
    free_gb = shutil.disk_usage(ROOT).free // 2**30
    if free_gb < MIN_DISK_GB:  # VM disks grow as guests write; keep the host's other services alive
        raise ApiError(507, f"not enough disk: {free_gb} GiB free, need {MIN_DISK_GB} GiB to start a VM")


def start(vm):
    d = vdir(vm["id"])
    with _start_lock:  # memory check and launch together, so two starts can't both pass the check
        if pid_of(vm["id"]):
            return
        need_mem(vm["mem"])
        for s in ("qmp.sock", "qga.sock"):
            if os.path.exists(f"{d}/{s}"):
                os.remove(f"{d}/{s}")
        with open(f"{d}/qemu.log", "wb") as log:
            p = subprocess.Popen(qemu_args(vm["os"], d, f"{d}/disk.qcow2", vm["cpus"], vm["mem"]) + ["-pidfile", f"{d}/pid"],
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        for _ in range(600):  # QMP answers only once QEMU has finished starting the machine
            if p.poll() is not None:
                err = open(f"{d}/qemu.log", errors="replace").read().strip()
                raise ApiError(500, err or f"QEMU exited with code {p.returncode}")
            try:
                qmp(d, ("query-status", {}))
                break
            except ApiError:
                time.sleep(0.1)
        else:
            p.kill()
            raise ApiError(500, "QEMU did not start within 60 s")
        threading.Thread(target=p.wait, daemon=True).start()  # reap it when the VM exits


def stop(vm):
    pid = pid_of(vm["id"])
    if not pid:
        return
    try:
        qmp(vdir(vm["id"]), ("quit", {}))
    except ApiError:
        os.kill(pid, 15)
    for _ in range(50):
        if not pid_of(vm["id"]):
            return
        time.sleep(0.1)
    os.kill(pid, 9)


def int_in(body, key, default, lo, hi):
    v = body.get(key, default)
    if type(v) is not int or not lo <= v <= hi:
        raise ApiError(400, f"{key} must be an integer from {lo} to {hi}")
    return v


def create(body):
    os_name = body.get("os")
    if os_name not in DEFAULTS:
        raise ApiError(400, "os must be 'debian', 'ubuntu' or 'windows'")
    base = f"{BASE}/{os_name}.qcow2"
    if not os.path.exists(base):
        raise ApiError(409, f"{os_name} base image not built yet (agentvm.py build {os_name})")
    cpus = int_in(body, "cpus", DEFAULTS[os_name][0], 1, os.cpu_count())
    mem = int_in(body, "mem", DEFAULTS[os_name][1], 512, 65536)
    vm = {"id": uuid.uuid4().hex[:8], "os": os_name, "cpus": cpus, "mem": mem, "created": int(time.time())}
    d = vdir(vm["id"])
    os.makedirs(d)
    try:
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, f"{d}/disk.qcow2"],
                       check=True, capture_output=True)
        with open(f"{d}/meta.json", "w") as f:
            json.dump(vm, f)
        start(vm)
    except Exception:
        shutil.rmtree(d, ignore_errors=True)
        raise
    return info(vm)


def guest_exec(vm, cmd, timeout):
    d = vdir(vm["id"])
    if vm["os"] == "windows":
        path, argv = WIN_PS, ["-NoProfile", "-NonInteractive", "-Command", cmd]
    else:
        path, argv = "/bin/sh", ["-c", cmd]
    pid = qga(d, "guest-exec", path=path, arg=argv, **{"capture-output": True})["pid"]
    end = time.time() + timeout
    while time.time() < end:
        st = qga(d, "guest-exec-status", pid=pid)
        if st["exited"]:
            out = lambda k: base64.b64decode(st.get(k, "")).decode(errors="replace")
            return {"exit": st.get("exitcode"), "stdout": out("out-data"), "stderr": out("err-data"),
                    "truncated": st.get("out-truncated", False) or st.get("err-truncated", False)}
        time.sleep(0.2)
    return {"exit": None, "timeout": True, "pid": pid}


def screenshot(d):
    with lock(f"{d}/qmp.sock"):  # one shared file per VM: hold the lock until it's read back
        qmp(d, ("screendump", {"filename": f"{d}/screen.png", "format": "png"}))
        return open(f"{d}/screen.png", "rb").read()


# QEMU qcodes for US-layout typing
QK = {" ": "spc", "\n": "ret", "\t": "tab", "-": "minus", "=": "equal", "[": "bracket_left", "]": "bracket_right",
      "\\": "backslash", ";": "semicolon", "'": "apostrophe", "`": "grave_accent", ",": "comma", ".": "dot", "/": "slash"}
SHIFTED = dict(zip('!@#$%^&*()_+{}|:"~<>?', "1234567890-=[]\\;'`,./"))


def char_keys(c):
    if c in "0123456789" or ("a" <= c <= "z"):
        return [c]
    if "A" <= c <= "Z":
        return ["shift", c.lower()]
    if c in QK:
        return [QK[c]]
    if c in SHIFTED:
        return ["shift", QK.get(SHIFTED[c], SHIFTED[c])]
    raise ApiError(400, f"cannot type {c!r}: only US-keyboard ASCII is supported")


def keys_cmd(keys):
    return ("send-key", {"keys": [{"type": "qcode", "data": k} for k in keys], "hold-time": 20})


def to_abs(v, size):
    return round(v * 32767 / max(size - 1, 1))


def do_input(d, b):
    t = b.get("type")
    if t == "type":
        text = b.get("text")
        if not isinstance(text, str) or not text:
            raise ApiError(400, "text must be a non-empty string")
        keys = [keys_cmd(char_keys(c)) for c in text]  # validate every char before typing any
        for i in range(0, len(keys), 8):
            if i:
                time.sleep(0.3)  # QEMU silently drops key events past ~50 queued: let the guest drain them
            qmp(d, *keys[i:i + 8])
    elif t == "key":
        keys = b.get("keys")
        if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and QCODE_RE.match(k) for k in keys):
            raise ApiError(400, "keys must be a list of QEMU qcodes, e.g. [\"ctrl\", \"alt\", \"delete\"]")
        qmp(d, keys_cmd(keys))
    elif t in ("move", "click"):
        w, h = struct.unpack(">II", screenshot(d)[16:24])  # PNG header; the guest can change resolution any time
        x, y = b.get("x"), b.get("y")
        if type(x) is not int or type(y) is not int or not (0 <= x < w and 0 <= y < h):
            raise ApiError(400, f"x, y must be integers inside the {w}x{h} screen")
        cmds = [("input-send-event", {"events": [{"type": "abs", "data": {"axis": "x", "value": to_abs(x, w)}},
                                                  {"type": "abs", "data": {"axis": "y", "value": to_abs(y, h)}}]})]
        if t == "click":
            button = b.get("button", "left")
            if button not in ("left", "right", "middle", "wheel-up", "wheel-down"):
                raise ApiError(400, "button must be left, right, middle, wheel-up or wheel-down")
            # separate events so the tablet reports down and up in different USB reports
            press = [("input-send-event", {"events": [{"type": "btn", "data": {"down": down, "button": button}}]})
                     for down in (True, False)]
            cmds += press * int_in(b, "count", 1, 1, 3)
        qmp(d, *cmds)
    else:
        raise ApiError(400, "type must be type, key, move or click")


def hmp(d, line):
    out = qmp(d, ("human-monitor-command", {"command-line": line}))
    if out.strip():  # HMP reports failures as text, not as a QMP error
        raise ApiError(400, out.strip())


# ---------- HTTP ----------

TOKEN = ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1 << 20:
            raise ApiError(413, "body too large")
        try:
            b = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise ApiError(400, "body must be JSON")
        if not isinstance(b, dict):
            raise ApiError(400, "body must be a JSON object")
        return b

    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_DELETE(self): self.route("DELETE")

    def route(self, method):
        try:
            b = self.body() if method == "POST" else {}  # always drain the body to keep the connection usable
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {TOKEN}".encode()):
                raise ApiError(401, "missing or wrong bearer token")
            p = self.path.split("?")[0].strip("/").split("/")
            if p[0] != "vms" or len(p) > 3:
                raise ApiError(404, "not found")
            if len(p) == 1:
                if method == "GET":
                    return self.send(200, all_vms())
                if method == "POST":
                    return self.send(201, create(b))
                raise ApiError(405, "use GET or POST")
            vm = load(p[1])
            d = vdir(vm["id"])
            action = (method, p[2] if len(p) == 3 else "")
            if action == ("GET", ""):
                return self.send(200, info(vm))
            if action == ("DELETE", ""):
                stop(vm)
                shutil.rmtree(d)
                return self.send(200, {"deleted": vm["id"]})
            if action == ("GET", "screen"):
                return self.send(200, screenshot(d), "image/png")
            if action == ("POST", "start"):
                start(vm)
            elif action == ("POST", "stop"):
                stop(vm)
            elif action == ("POST", "exec"):
                if not isinstance(b.get("cmd"), str) or not b["cmd"]:
                    raise ApiError(400, "cmd must be a non-empty string")
                return self.send(200, guest_exec(vm, b["cmd"], int_in(b, "timeout", 60, 1, 3600)))
            elif action == ("POST", "input"):
                do_input(d, b)
                return self.send(200, {"ok": True})
            elif action[0] == "POST" and action[1] in ("snapshot", "restore"):
                name = b.get("name")
                if not isinstance(name, str) or not SNAP_RE.match(name):
                    raise ApiError(400, "name must be 1-32 letters, digits, _ or -")
                hmp(d, f"{'savevm' if action[1] == 'snapshot' else 'loadvm'} {name}")
                return self.send(200, {"ok": True})
            else:
                raise ApiError(404, "not found")
            return self.send(200, info(vm))
        except ApiError as e:
            self.send(e.code, {"error": str(e)})
        except Exception as e:  # report, keep serving
            self.log_error("%r", e)
            self.send(500, {"error": str(e)})


def serve():
    global TOKEN
    TOKEN = open(os.environ.get("AGENTVM_TOKEN_FILE", "/etc/agentvm/token")).read().strip()
    if len(TOKEN) < 32:
        sys.exit("token file must hold at least 32 characters")
    host, port = os.environ.get("AGENTVM_BIND", "127.0.0.1:8730").rsplit(":", 1)
    os.makedirs(VMS, exist_ok=True)
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    srv.daemon_threads = True
    print(f"agentvm listening on {host}:{port}", flush=True)
    srv.serve_forever()


# ---------- base images ----------

LINUX_USER_DATA = """#cloud-config
users:
  - name: agent
    shell: /bin/bash
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
package_update: true
packages: [qemu-guest-agent, curl, git, python3]
runcmd:
  # headless browser; the same Google .deb works on Debian and Ubuntu (Ubuntu's chromium is a snap)
  - curl -fsSLo /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
  - apt-get install -y /tmp/chrome.deb
  - rm -f /tmp/chrome.deb
  # instances have no seed disk; without this cloud-init would stall every boot probing for one
  - touch /etc/cloud/cloud-init.disabled
power_state:
  mode: poweroff
"""


def run(*cmd):
    subprocess.run(cmd, check=True)


def fetch(url, name):
    path = f"{CACHE}/{name}"
    if not os.path.exists(path):
        run("curl", "-fL", "--retry", "3", "-C", "-", "-o", path + ".part", url)
        os.rename(path + ".part", path)
    return path


def build(os_name):
    if os_name not in DEFAULTS:
        sys.exit("usage: agentvm.py build debian|ubuntu|windows")
    for p in (CACHE, BASE, VMS):
        os.makedirs(p, exist_ok=True)
    if any(v["os"] == os_name for v in all_vms()):
        sys.exit(f"delete the existing {os_name} VMs first: they are overlays of the current base image")
    work = f"{ROOT}/build-{os_name}"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    disk = f"{work}/disk.qcow2"
    if os_name != "windows":
        shutil.copy(fetch(URLS[os_name], os.path.basename(URLS[os_name])), disk)
        run("qemu-img", "resize", "-q", disk, "20G")
        seed = f"{work}/seed"
        os.makedirs(seed)
        open(f"{seed}/user-data", "w").write(LINUX_USER_DATA)
        open(f"{seed}/meta-data", "w").write("instance-id: agentvm-base\nlocal-hostname: agentvm\n")
        run("xorriso", "-as", "mkisofs", "-quiet", "-J", "-r", "-V", "cidata", "-o", f"{work}/seed.iso", seed)
        cds = [f"{work}/seed.iso"]
    else:
        iso, virtio = fetch(URLS["windows"], "win2022-eval.iso"), fetch(URLS["virtio"], "virtio-win.iso")
        run("qemu-img", "create", "-q", "-f", "qcow2", disk, "40G")
        u = f"{work}/unattend"
        drv = f"{u}/$WinPEDriver$"  # Setup injects drivers from this folder on any attached disc
        # auto_chmod_on: the extracted ISO dirs are read-only, and the second extract writes into $WinPEDriver$
        run("xorriso", "-osirrox", "on:auto_chmod_on", "-indev", virtio,
            "-extract", "/vioserial/2k22/amd64", f"{drv}/vioserial",
            "-extract", "/NetKVM/2k22/amd64", f"{drv}/netkvm",
            "-extract", "/guest-agent/qemu-ga-x86_64.msi", f"{u}/qemu-ga-x86_64.msi")
        run("chmod", "-R", "u+w", u)
        password = "Dv!" + secrets.token_hex(12) + "a1"
        with open(f"{BASE}/windows.password", "w", opener=lambda p, fl: os.open(p, fl, 0o600)) as f:
            f.write(password + "\n")
        xml = open(f"{HERE}/autounattend.xml").read().replace("@PASSWORD@", password)
        open(f"{u}/autounattend.xml", "w").write(xml)
        run("xorriso", "-as", "mkisofs", "-quiet", "-J", "-r", "-V", "UNATTEND", "-o", f"{work}/unattend.iso", u)
        shutil.rmtree(u)  # holds the password in clear
        cds = [iso, f"{work}/unattend.iso"]
    cpus, mem = DEFAULTS[os_name]
    args = qemu_args(os_name, work, disk, cpus, mem)
    for i, cd in enumerate(cds):
        args += ["-drive", f"file={cd},media=cdrom,readonly=on,if=none,id=cd{i}", "-device", f"ide-cd,drive=cd{i},bus=ide.{i + 1}"]
    print(f"installing {os_name}; the guest powers itself off when done (watch with: screendump on {work}/qmp.sock)", flush=True)
    subprocess.run(args, check=True, timeout=4 * 3600)
    run("qemu-img", "convert", "-O", "qcow2", disk, f"{BASE}/{os_name}.qcow2.tmp")  # also compacts it
    os.replace(f"{BASE}/{os_name}.qcow2.tmp", f"{BASE}/{os_name}.qcow2")
    shutil.rmtree(work)
    print(f"{os_name} base image ready: {BASE}/{os_name}.qcow2", flush=True)


if __name__ == "__main__":
    cmd = sys.argv[1:2]
    if cmd == ["serve"]:
        serve()
    elif cmd == ["build"] and len(sys.argv) == 3:
        build(sys.argv[2])
    else:
        sys.exit(__doc__)
