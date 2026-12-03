#!/usr/bin/env python3
"""Offline independent arithmetic oracle; accepts a locally built shared library."""
import ctypes
import random
import sys
from pathlib import Path
class BN(ctypes.Structure):
    _fields_ = [('word', ctypes.c_uint32 * 96)]
lib = ctypes.CDLL(sys.argv[1])
ptr = ctypes.POINTER(BN)
for name in ('recovery_bn_mod_add', 'recovery_bn_mod_sub', 'recovery_bn_mod_mul'):
    function = getattr(lib, name)
    function.argtypes = [ptr, ptr, ptr, ptr]
    function.restype = None
lib.recovery_bn_mod_pow.argtypes = [ptr, ptr, ctypes.c_void_p, ctypes.c_size_t, ptr]
lib.recovery_bn_mod_pow.restype = None
def bn(value):
    out = BN()
    for i in range(96):
        out.word[i] = (value >> (32 * i)) & 0xffffffff
    return out
def integer(value):
    return sum(int(word) << (32 * i) for i, word in enumerate(value.word))
# Read the independently extracted byte table, not the C arithmetic's representation.
import re
header = (Path(__file__).resolve().parents[1] / 'src/srp_group.h').read_text()
body = header.split('= {', 1)[1].split('}', 1)[0]
modulus = int.from_bytes(bytes(int(x, 16) for x in re.findall(r'0x([0-9a-f]{2})', body)), 'big')
rng = random.Random(81291)
pairs = [(0, 0), (1, modulus - 1), (modulus - 1, modulus - 1), (modulus // 2, modulus // 2 + 1)]
pairs += [(rng.randrange(modulus), rng.randrange(modulus)) for _ in range(32)]
for a, b in pairs:
    aa, bb, nn, out = bn(a), bn(b), bn(modulus), BN()
    for name, expected in [('add', (a+b) % modulus), ('sub', (a-b) % modulus), ('mul', (a*b) % modulus)]:
        function = getattr(lib, 'recovery_bn_mod_' + name)
        function(ctypes.byref(out), ctypes.byref(aa), ctypes.byref(bb), ctypes.byref(nn))
        assert integer(out) == expected, name
        alias = bn(a)
        function(ctypes.byref(alias), ctypes.byref(alias), ctypes.byref(bb), ctypes.byref(nn))
        assert integer(alias) == expected, name + ' alias'
for exponent in (0, 1, 2, 17, 65537):
    base = rng.randrange(modulus)
    aa, nn, out = bn(base), bn(modulus), BN()
    encoded = exponent.to_bytes(max(1, (exponent.bit_length()+7)//8), 'big')
    lib.recovery_bn_mod_pow(ctypes.byref(out), ctypes.byref(aa), encoded, len(encoded), ctypes.byref(nn))
    assert integer(out) == pow(base, exponent, modulus), 'pow'
print(f'Passed {len(pairs)*6} full-width arithmetic/alias checks and 5 independent modular exponentiation checks.')
