#!/usr/bin/env python3
"""Package already-built binaries; never executes them."""
import hashlib
from pathlib import Path
import shutil
import sys
import zipfile
root=Path(__file__).resolve().parents[1]
if len(sys.argv)!=3:raise SystemExit('Usage: package.py WINDOWS_BUILD MACOS_BUILD')
dist=root/'dist'
for folder in ('windows-x64','macos'):(dist/folder).mkdir(parents=True,exist_ok=True)
shutil.copy2(Path(sys.argv[1])/'recovery_cli.exe',dist/'windows-x64/recovery_cli.exe')
shutil.copy2(Path(sys.argv[2])/'recovery_cli',dist/'macos/recovery_cli')
files=[root/name for name in ('CMakeLists.txt','README.md','VALIDATION.md')]
for name in ('src','tests','tools'):
 files.extend(p for p in (root/name).rglob('*') if p.is_file() and not p.name.startswith('._') and '__pycache__' not in p.parts)
with zipfile.ZipFile(dist/'recovery-cli-source.zip','w',zipfile.ZIP_DEFLATED) as archive:
 for p in sorted(files):archive.write(p,p.relative_to(root))
artifacts=[dist/name for name in ('recovery-cli-source.zip','windows-x64/recovery_cli.exe','macos/recovery_cli')]
(dist/'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+str(p.relative_to(dist))+'\n' for p in artifacts))
