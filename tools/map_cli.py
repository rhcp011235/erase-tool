#!/usr/bin/env python3
"""Map local Ghidra function dependencies; never execute the input PE."""
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
source = (root / 'recovered/HertzRecoveryModeEraser_decompiled.c').read_text()
pattern = re.compile(r'^/\* Function (\w+) @ ([0-9a-f]+) \*/', re.M)
markers = list(pattern.finditer(source))
functions = {}
for i, match in enumerate(markers):
    name, address = match.groups()
    body = source[match.end():markers[i+1].start() if i+1 < len(markers) else len(source)]
    functions[name] = {
        'address': address,
        'line': source.count('\n', 0, match.start()) + 1,
        'calls': sorted(set(re.findall(r'\b(FUN_[0-9a-f]+)\s*\(', body)) - {name}),
        'globals': sorted(set(re.findall(r'\b(?:DAT|PTR_DAT|PTR_FUN|LAB)_[0-9a-f]+\b', body))),
        'unresolved_registers': sorted(set(re.findall(r'\b(?:register0x\w+|extraout_\w+|unaff_\w+)\b', body))),
    }
seeds = ['FUN_1400077f0', 'FUN_1400079b0', 'FUN_140007160', 'FUN_1400073d0',
         'FUN_140008950', 'FUN_140007890', 'FUN_140007850']
pending = list(seeds)
reachable = set()
while pending:
    name = pending.pop()
    if name in reachable or name not in functions:
        continue
    reachable.add(name)
    pending.extend(functions[name]['calls'])
result = {'input': 'HertzRecoveryModeEraser_decompiled.c', 'entry_points': seeds,
          'limitation': 'Direct calls only; indirect callbacks and unrecognized function boundaries require manual disassembly review.',
          'functions': {name: functions[name] for name in sorted(reachable)}}
out = root / 'recovered/cli_dependencies.json'
out.write_text(json.dumps(result, indent=2) + '\n')
print(f'{len(reachable)} directly reachable functions mapped to {out}')
