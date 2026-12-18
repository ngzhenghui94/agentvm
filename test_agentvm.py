import fcntl
import os
import socket
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

import agentvm as dv


def rejects(fn, *args):
    try:
        fn(*args)
    except dv.ApiError:
        return True


assert dv.char_keys("a") == ["a"] and dv.char_keys("7") == ["7"]
assert dv.char_keys("Q") == ["shift", "q"]
assert dv.char_keys("?") == ["shift", "slash"] and dv.char_keys(")") == ["shift", "0"]
assert dv.char_keys("_") == ["shift", "minus"] and dv.char_keys("\n") == ["ret"]
assert all(dv.char_keys(chr(c)) for c in range(32, 127))  # every printable ASCII char is typeable
assert rejects(dv.char_keys, "é") and rejects(dv.char_keys, "\x00")
assert dv.to_abs(0, 1280) == 0 and dv.to_abs(1279, 1280) == 32767
assert dv.int_in({}, "mem", 2048, 512, 4096) == 2048
assert all(rejects(dv.int_in, {"mem": v}, "mem", 0, 512, 4096) for v in (True, "2", 100000))

def request(endpoint, headers, body=b"", auth=True):
    with socket.create_connection(endpoint, timeout=2) as s:
        token = f"Authorization: Bearer {dv.TOKEN}\r\n" if auth else ""
        s.sendall(f"POST /vms HTTP/1.1\r\n{token}{headers}\r\n\r\n".encode() + body)
        return int(s.recv(1024).split()[1])


with tempfile.TemporaryDirectory() as root, patch.object(dv, "ROOT", root), patch.object(dv, "BASE", root):
    with dv.host_lock("debian", fcntl.LOCK_EX):
        # A builder owns Debian. An independent client must not touch its backing file.
        result = subprocess.run([sys.executable, "-c", """
import agentvm as dv, sys
dv.ROOT = sys.argv[1]
try:
    dv.create({"os": "debian"})
except dv.ApiError as e:
    assert e.code == 409 and "busy" in str(e)
else:
    raise AssertionError("overlay created during build")
""", root], cwd=os.path.dirname(os.path.abspath(__file__)))
        assert result.returncode == 0
        with dv.host_lock("ubuntu", fcntl.LOCK_SH | fcntl.LOCK_NB):
            pass
    with dv.host_lock("ubuntu", fcntl.LOCK_SH):
        try:
            with dv.host_lock("ubuntu", fcntl.LOCK_EX | fcntl.LOCK_NB):
                raise AssertionError("rebuild started during overlay creation")
        except dv.ApiError as e:
            assert e.code == 409

    with patch.object(dv, "TOKEN", os.urandom(32).hex()), dv.Server(("127.0.0.1", 0), dv.Handler, workers=2) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        endpoint = server.server_address
        try:
            assert request(endpoint, "Content-Length: 999", auth=False) == 401  # no body sent
            for length in ("-1", "a", "1\r\nContent-Length: 2"):
                assert request(endpoint, "Content-Length: " + length) == 400
            assert request(endpoint, "Transfer-Encoding: chunked") == 400
            assert request(endpoint, "Content-Length: 1048577") == 413
            assert request(endpoint, "Content-Length: 15", b'{"os":"debian"}') == 409
            with patch.object(dv.Handler, "timeout", 0.4):
                with socket.create_connection(endpoint, timeout=2) as a, socket.create_connection(endpoint, timeout=2) as b:
                    for s in (a, b):
                        s.sendall(f"POST /vms HTTP/1.1\r\nAuthorization: Bearer {dv.TOKEN}\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n".encode())
                        assert b"100 Continue" in s.recv(1024)
                    assert request(endpoint, "Content-Length: 0") == 503
                    for s in (a, b):
                        assert b"408 Request Timeout" in s.recv(1024)
            assert request(endpoint, "Content-Length: 0") == 400
        finally:
            server.shutdown()
            thread.join()

print("ok")
