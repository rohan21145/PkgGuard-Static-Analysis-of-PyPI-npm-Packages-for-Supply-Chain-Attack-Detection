import sys

from pkgguard.fetcher.pypi import fetch_pypi
from pkgguard.analyzers import install_script, build_config, obfuscation

for name in sys.argv[1:]:
    root, version = fetch_pypi(name)
    findings, scanned = [], []
    for mod in (install_script, build_config, obfuscation):
        f, s = mod.analyze(root)
        findings += f
        scanned += s
    print(f"{name} {version}: {len(findings)} findings, {len(scanned)} files scanned")
    for x in findings:
        print("  ", x)