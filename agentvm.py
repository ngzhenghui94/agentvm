#!/usr/bin/env python3
"""agentvm: a small KVM hypervisor API for agent sandboxes (Linux and Windows guests).

  agentvm.py serve                  run the HTTP API (AGENTVM_BIND, token in AGENTVM_TOKEN_FILE)
  agentvm.py build debian|ubuntu|windows    build a base image; every VM is a copy-on-write overlay of it
"""
import base64, hmac, json, os, re, secrets, shutil, socket, struct, subprocess, sys, threading, time, uuid
import errno, fcntl, grp, stat, weakref
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = "/var/lib/agentvm"
BASE, VMS, CACHE = f"{ROOT}/base", f"{ROOT}/vms", f"{ROOT}/cache"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULTS = {"debian": (2, 1024), "ubuntu": (2, 1024), "windows": (2, 4096)}  # (cpus, MiB)
RESERVE_MB = int(os.environ.get("AGENTVM_RESERVE_MB", "1024"))  # RAM kept free for the host's own services
GUEST_GROUP = "agentvm-guest"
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


_locks, _locks_guard = weakref.WeakValueDictionary(), threading.Lock()


def lock(path):  # QMP and the guest agent serve one client at a time
    with _locks_guard:
        return _locks.setdefault(path, threading.RLock())


@contextmanager
def host_lock(name, mode=fcntl.LOCK_EX):
    # The image builder is a separate process. Never unlink a lock file while it can be open.
    with open(f"{ROOT}/.{name}.lock", "a") as f:
        try:
            fcntl.flock(f, mode)
        except BlockingIOError:
            raise ApiError(409, f"{name} image is busy")
        yield


def require_pool():
    if not os.path.ismount(ROOT):
        sys.exit(f"{ROOT} storage pool is not mounted")


# ---------- QEMU ----------

def qemu_args(os_name, d, disk, cpus, mem):
    win = os_name == "windows"
    # -nodefaults: no default serial, parallel, monitor or CD-ROM devices; each device is guest-reachable attack surface
    return ["qemu-system-x86_64", "-nodefaults", "-machine", "q35,accel=kvm",
            "-cpu", "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time" if win else "host",
            "-smp", str(cpus), "-m", str(mem), "-mem-prealloc",
            "-drive", f"file={disk},if=none,id=d0,format=qcow2",
            # Windows boots from the q35 SATA port: inbox driver, nothing to inject for the boot disk
            "-device", "ide-hd,drive=d0,bus=ide.0" if win else "virtio-blk-pci,drive=d0",
            "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
            "-device", "virtio-serial", "-chardev", f"socket,path={d}/qga.sock,server=on,wait=off,id=qga0",
            "-device", "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0",
            "-qmp", f"unix:{d}/qmp.sock,server=on,wait=off",
            "-device", "qemu-xhci", "-device", "usb-tablet", "-vga", "std", "-display", "none",
            # seccomp filter against a guest that exploits QEMU: no exec, fork, setuid or scheduler changes.
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]


def guest():
    # Runs inside the guest unit's private root, not as the API user.
    with open("/vm/meta.json") as f:
        vm = json.load(f)
    args = qemu_args(vm["os"], "/vm/io", "/vm/disk.qcow2", vm["cpus"], vm["mem"])
    for i in range(vm.get("cds", 0)):
        args += ["-drive", f"file=/vm/cd{i}.iso,media=cdrom,readonly=on,if=none,id=cd{i}",
                 "-device", f"ide-cd,drive=cd{i},bus=ide.{i + 1}"]
    os.execv("/usr/bin/qemu-system-x86_64", args)


def connect(s, path):
    # A guest owns files in io/. Pin the socket without following a replacement symlink.
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        if not stat.S_ISSOCK(os.fstat(fd).st_mode):
            raise OSError("not a socket")
        s.connect(f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)


def _reply(f):
    while True:
        line = f.readline()
        if not line:
            raise ApiError(503, "connection closed by QEMU")
        try:
            return json.loads(line.lstrip(b"\xff"))
        except ValueError:
            continue  # partial or stale line left by an earlier client


def qmp(d, *cmds, timeout=60):
    """Run (command, args) pairs in one QMP session; return the last result."""
    with lock(f"{d}/qmp.sock"), socket.socket(socket.AF_UNIX) as s:
        s.settimeout(timeout)
        try:
            connect(s, f"{d}/io/qmp.sock")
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
            connect(s, f"{d}/io/qga.sock")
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
    if not ID_RE.fullmatch(vm_id or ""):
        raise ApiError(404, "no such VM")
    try:
        with open(f"{vdir(vm_id)}/meta.json") as f:
            return json.load(f)
    except FileNotFoundError:
        raise ApiError(404, "no such VM")


def unit(vm):
    return f"agentvm-guest@{vm['id']}.service"


def systemctl(vm, *args, timeout=20):
    try:
        return subprocess.run(["systemctl", "--no-ask-password", *args, unit(vm)],
                              check=True, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        raise ApiError(503, f"{unit(vm)}: systemctl {args[0]} failed; check the unit journal") from e


def state(vm):
    return systemctl(vm, "show", "-p", "ActiveState", "--value")


def info(vm):
    return {**vm, "running": state(vm) == "active"}


def metadata():
    for i in sorted(os.listdir(VMS)):
        if ID_RE.fullmatch(i):
            try:
                with open(f"{vdir(i)}/meta.json") as f:
                    yield json.load(f)
            except FileNotFoundError:
                continue  # creation or deletion in progress


def all_vms():
    return [info(vm) for vm in metadata()]


def need_mem(mb):
    with open("/proc/meminfo") as f:
        avail = int(re.search(r"MemAvailable:\s+(\d+)", f.read())[1]) // 1024
    if avail < mb + RESERVE_MB:
        raise ApiError(507, f"not enough RAM: {avail} MiB free, VM needs {mb} + {RESERVE_MB} reserved for the host")


def need_space():
    if shutil.disk_usage(ROOT).free < 1024**3:
        raise ApiError(507, "less than 1 GiB free in the VM storage pool")


def prepare(vm):
    d = vdir(vm["id"])
    gid = grp.getgrnam(GUEST_GROUP).gr_gid
    os.makedirs(f"{d}/base", exist_ok=True)
    os.makedirs(f"{d}/io", exist_ok=True)
    if "cds" not in vm:
        name = f"{vm['os']}.qcow2"
        if not os.path.exists(f"{d}/base/{name}"):
            os.link(f"{BASE}/{name}", f"{d}/base/{name}")
        os.chown(f"{d}/base/{name}", -1, gid)
        os.chmod(f"{d}/base/{name}", 0o640)
    for path, mode in ((d, 0o750), (f"{d}/io", 0o770), (f"{d}/disk.qcow2", 0o660),
                       (f"{d}/meta.json", 0o640), (f"{d}/base", 0o750)):
        os.chown(path, -1, gid)
        os.chmod(path, mode)
    for name in ("qmp.sock", "qga.sock", "screen.png"):
        try:
            os.unlink(f"{d}/io/{name}")
        except FileNotFoundError:
            pass


def start(vm):
    d = vdir(vm["id"])
    # Hold across processes until QEMU has faulted in all guest RAM (-mem-prealloc).
    with host_lock("start"):
        if state(vm) == "active":
            return
        need_mem(vm["mem"])
        need_space()
        prepare(vm)
        try:
            systemctl(vm, "start", timeout=60)
            end = time.monotonic() + 60
            while time.monotonic() < end:
                try:
                    qmp(d, ("query-status", {}), timeout=2)
                    return
                except (ApiError, OSError):
                    if state(vm) != "active":
                        raise ApiError(500, f"{unit(vm)} exited during startup; check its journal")
                    time.sleep(0.1)
            raise ApiError(503, "QEMU did not become ready within 60 s")
        except Exception:
            stop(vm)
            raise


def stop(vm):
    # A synchronous systemd stop waits for the entire control group, not just a PID file.
    systemctl(vm, "stop")
    if state(vm) not in ("inactive", "failed"):
        raise ApiError(503, "VM has not stopped")
    events = f"/sys/fs/cgroup/agentvm.slice/{unit(vm)}/cgroup.events"
    try:
        with open(events) as f:
            if "populated 1" in f.read():
                raise ApiError(503, "VM processes are still alive")
    except FileNotFoundError:
        pass


def int_in(body, key, default, lo, hi):
    v = body.get(key, default)
    if type(v) is not int or not lo <= v <= hi:
        raise ApiError(400, f"{key} must be an integer from {lo} to {hi}")
    return v


def create(body):
    os_name = body.get("os")
    if not isinstance(os_name, str) or os_name not in DEFAULTS:
        raise ApiError(400, "os must be 'debian', 'ubuntu' or 'windows'")
    need_space()
    with host_lock(os_name, fcntl.LOCK_SH | fcntl.LOCK_NB):
        return create_overlay(body, os_name)


def create_overlay(body, os_name):
    base = f"{BASE}/{os_name}.qcow2"
    if not os.path.exists(base):
        raise ApiError(409, f"{os_name} base image not built yet (agentvm.py build {os_name})")
    cpus = int_in(body, "cpus", DEFAULTS[os_name][0], 1, os.cpu_count())
    mem = int_in(body, "mem", DEFAULTS[os_name][1], 512, 65536)
    vm = {"id": uuid.uuid4().hex[:8], "os": os_name, "cpus": cpus, "mem": mem, "created": int(time.time())}
    d = vdir(vm["id"])
    with lock(d):
        os.mkdir(d)
        try:
            subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, f"{d}/disk.qcow2"],
                           check=True, capture_output=True)
            with open(f"{d}/meta.tmp", "w") as f:
                json.dump(vm, f)
            os.replace(f"{d}/meta.tmp", f"{d}/meta.json")
            start(vm)
        except Exception:
            stop(vm)
            shutil.rmtree(d)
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
        qmp(d, ("screendump", {"filename": "/vm/io/screen.png", "format": "png"}))
        fd = os.open(f"{d}/io/screen.png", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_size > 32 << 20:
                raise ApiError(500, "invalid screenshot")
            return f.read(32 << 20)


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


class Server(ThreadingHTTPServer):
    def __init__(self, address, handler, workers=16):
        self.slots = threading.BoundedSemaphore(workers)
        super().__init__(address, handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            try:
                request.send(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                             socket.MSG_DONTWAIT)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def handle(self):
        # A socket timeout alone won't stop a peer trickling one byte at a time.
        self.deadline = threading.Timer(self.timeout, self.expire)
        self.deadline.start()
        try:
            super().handle()
        finally:
            self.deadline.cancel()

    def expire(self):
        self.expired = True
        try:
            self.connection.shutdown(socket.SHUT_RD)
        except OSError:
            pass

    def send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        lengths = self.headers.get_all("Content-Length", ["0"])
        if "Transfer-Encoding" in self.headers or len(lengths) != 1 or not re.fullmatch("[0-9]{1,10}", lengths[0]):
            raise ApiError(400, "invalid request framing")
        n = int(lengths[0])
        if n > 1 << 20:
            raise ApiError(413, "body too large")
        if n and self.headers.get("Expect", "").lower() == "100-continue":
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        try:
            data = self.rfile.read(n)
        except TimeoutError:
            raise ApiError(408, "request timed out")
        if getattr(self, "expired", False):
            raise ApiError(408, "request timed out")
        if len(data) != n:
            raise ApiError(400, "incomplete request body")
        try:
            b = json.loads(data or b"{}")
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
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {TOKEN}".encode()):
                raise ApiError(401, "missing or wrong bearer token")
            b = self.body() if method == "POST" else {}
            self.deadline.cancel()
            p = self.path.split("?")[0].strip("/").split("/")
            if p[0] != "vms" or len(p) > 3:
                raise ApiError(404, "not found")
            if len(p) == 1:
                if method == "GET":
                    return self.send(200, all_vms())
                if method == "POST":
                    return self.send(201, create(b))
                raise ApiError(405, "use GET or POST")
            action = (method, p[2] if len(p) == 3 else "")
            d = vdir(p[1])
            with lock(d):
                vm = load(p[1])
                if action == ("GET", ""):
                    return self.send(200, info(vm))
                if action == ("DELETE", ""):
                    stop(vm)
                    shutil.rmtree(d)
                    return self.send(200, {"deleted": vm["id"]})
                if action in (("POST", "start"), ("POST", "stop")):
                    (start if action[1] == "start" else stop)(vm)
                    return self.send(200, info(vm))
                if action in (("POST", "snapshot"), ("POST", "restore")):
                    name = b.get("name")
                    if not isinstance(name, str) or not SNAP_RE.fullmatch(name):
                        raise ApiError(400, "name must be 1-32 letters, digits, _ or -")
                    hmp(d, f"{'savevm' if action[1] == 'snapshot' else 'loadvm'} {name}")
                    return self.send(200, {"ok": True})
            if action == ("GET", "screen"):
                return self.send(200, screenshot(d), "image/png")
            if action == ("POST", "exec"):
                if not isinstance(b.get("cmd"), str) or not b["cmd"]:
                    raise ApiError(400, "cmd must be a non-empty string")
                return self.send(200, guest_exec(vm, b["cmd"], int_in(b, "timeout", 60, 1, 3600)))
            elif action == ("POST", "input"):
                do_input(d, b)
                return self.send(200, {"ok": True})
            raise ApiError(404, "not found")
        except ApiError as e:
            self.send(e.code, {"error": str(e)})
        except Exception as e:  # report, keep serving
            if isinstance(e, OSError) and e.errno in (errno.ENOSPC, errno.EDQUOT):
                return self.send(507, {"error": "VM storage pool full"})
            self.log_error("%r", e)
            self.send(500, {"error": "internal error"})


def serve():
    global TOKEN
    require_pool()
    TOKEN = open(os.environ.get("AGENTVM_TOKEN_FILE", "/etc/agentvm/token")).read().strip()
    if len(TOKEN) < 32:
        sys.exit("token file must hold at least 32 characters")
    host, port = os.environ.get("AGENTVM_BIND", "127.0.0.1:8730").rsplit(":", 1)
    os.makedirs(VMS, exist_ok=True)
    srv = Server((host, int(port)), Handler)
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
    require_pool()
    with host_lock(os_name, fcntl.LOCK_EX | fcntl.LOCK_NB):
        if any(v["os"] == os_name for v in metadata()):
            sys.exit(f"delete the existing {os_name} VMs first: they are overlays of the current base image")
        build_image(os_name)


def build_image(os_name):
    cpus, mem = DEFAULTS[os_name]
    vm = {"id": f"build-{os_name}", "os": os_name, "cpus": cpus, "mem": mem}
    work = vdir(vm["id"])
    stop(vm)  # clean up an interrupted build before removing its disk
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
        with open(f"{work}/windows.password", "w", opener=lambda p, fl: os.open(p, fl, 0o600)) as f:
            f.write(password + "\n")
        xml = open(f"{HERE}/autounattend.xml").read().replace("@PASSWORD@", password)
        open(f"{u}/autounattend.xml", "w").write(xml)
        run("xorriso", "-as", "mkisofs", "-quiet", "-J", "-r", "-V", "UNATTEND", "-o", f"{work}/unattend.iso", u)
        shutil.rmtree(u)  # holds the password in clear
        cds = [iso, f"{work}/unattend.iso"]
    for i, cd in enumerate(cds):
        path = f"{work}/cd{i}.iso"
        os.link(cd, path)
        os.chown(path, -1, grp.getgrnam(GUEST_GROUP).gr_gid)
        os.chmod(path, 0o640)
    vm["cds"] = len(cds)
    with open(f"{work}/meta.json", "w") as f:
        json.dump(vm, f)
    print(f"installing {os_name}; waiting for the guest to power off", flush=True)
    start(vm)
    try:
        end = time.monotonic() + 4 * 3600
        while state(vm) == "active":
            if time.monotonic() >= end:
                sys.exit("image build timed out")
            time.sleep(2)
        if state(vm) != "inactive" or systemctl(vm, "show", "-p", "Result", "--value") != "success":
            sys.exit(f"image build failed; see journalctl -u {unit(vm)}")
    finally:
        stop(vm)
    run("qemu-img", "convert", "-O", "qcow2", disk, f"{BASE}/{os_name}.qcow2.tmp")  # also compacts it
    os.replace(f"{BASE}/{os_name}.qcow2.tmp", f"{BASE}/{os_name}.qcow2")
    if os_name == "windows":
        os.replace(f"{work}/windows.password", f"{BASE}/windows.password")
    shutil.rmtree(work)
    print(f"{os_name} base image ready: {BASE}/{os_name}.qcow2", flush=True)


if __name__ == "__main__":
    cmd = sys.argv[1:2]
    if cmd == ["serve"]:
        serve()
    elif cmd == ["guest"]:
        guest()
    elif cmd == ["build"] and len(sys.argv) == 3:
        try:
            build(sys.argv[2])
        except ApiError as e:
            sys.exit(str(e))
    else:
        sys.exit(__doc__)
