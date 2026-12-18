import devisors as dv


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
print("ok")
