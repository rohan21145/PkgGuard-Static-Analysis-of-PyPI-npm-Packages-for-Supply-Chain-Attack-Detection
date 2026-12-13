import os
import sys

from pkgguard.fetcher.pypi import fetch_pypi
from pkgguard.analyzers import install_script, build_config, obfuscation, credentials, payloads
from pkgguard.scoring import score

for arg in sys.argv[1:]:
    if os.path.isdir(arg):
        root, name = arg, os.path.basename(os.path.normpath(arg))
    else:
        root, version = fetch_pypi(arg)
        name = f"{arg} {version}"
    findings, scanned = [], set()
    for mod in (install_script, build_config, obfuscation, credentials, payloads):
        f, s = mod.analyze(root)
        findings += f
        scanned.update(s)
    pts, label = score(findings)
    print(f"{name}: {label} ({pts}/100) | {len(findings)} findings, {len(scanned)} files scanned")
    for x in sorted(findings, key=lambda f: -f.severity)[:5]:
        print(f"   [{x.severity}] {x.rule}: {x.detail} ({os.path.relpath(x.file, root)}:{x.line})")
