#!/usr/bin/env python3
"""Extract identified SRP constants from the supplied PE without executing it."""
from pathlib import Path
import hashlib
import struct
root = Path(__file__).resolve().parents[1]
data = (root / 'HertzRecoveryModeEraser.exe').read_bytes()
expected = '8a24121185e157fb5164886d686924c06c240d7c4b60fb6e0a36f6fdbaa423f2'
if hashlib.sha256(data).hexdigest() != expected:
    raise SystemExit('Input executable differs from analyzed version')
pe = struct.unpack_from('<I', data, 0x3c)[0]
count, optional_size = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
optional = pe + 24
base = struct.unpack_from('<Q', data, optional + 24)[0]
sections = optional + optional_size
def read_va(address, size):
    rva = address - base
    for i in range(count):
        offset = sections + i * 40
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from('<IIII', data, offset + 8)
        if virtual_address <= rva and rva + size <= virtual_address + raw_size:
            start = raw_offset + rva - virtual_address
            return data[start:start + size]
    raise ValueError(f'Unmapped VA {address:x}')
modulus = read_va(0x140013aa0, 384)
generator = read_va(0x140014010, 1)[0]
limbs = read_va(0x140013c20, 384)
assert int.from_bytes(modulus, 'big') == int.from_bytes(limbs, 'little')
assert generator == 5
lines = ['/* Extracted from supplied PE: N at VA 0x140013aa0; g at VA 0x140014010. */',
         '#ifndef RECOVERY_SRP_GROUP_H', '#define RECOVERY_SRP_GROUP_H', '#include <stdint.h>',
         'static const uint8_t recovery_srp_modulus[384] = {']
for i in range(0, len(modulus), 16):
    lines.append('    ' + ','.join(f'0x{x:02x}' for x in modulus[i:i+16]) + ',')
lines += ['};', f'#define RECOVERY_SRP_GENERATOR {generator}', '#endif', '']
(root / 'src/srp_group.h').write_text('\n'.join(lines))
print('Recovered 3072-bit modulus and generator; big-endian bytes match little-endian limb table.')
