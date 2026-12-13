import collections
import csv
import json
import os
import random
import shutil
import sys
import urllib.request
import warnings
from pkgguard.analyzers import typosquat
warnings.filterwarnings("ignore")

from pkgguard.fetcher.pypi import fetch_pypi
from pkgguard.analyzers import install_script, build_config, obfuscation, credentials, payloads
from pkgguard.scoring import score

URL = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.json"
MODS = (install_script, build_config, obfuscation, credentials, payloads)


def main(n, seed):
    data = json.load(urllib.request.urlopen(URL, timeout=30))
    names = [r["project"] for r in data["rows"][1000:3000]]
    random.Random(seed).shuffle(names)
    names = names[:n]

    rows, rule_hits, failed = [], collections.Counter(), 0
    for i, name in enumerate(names, 1):
        try:
            root, version = fetch_pypi(name)
        except Exception as e:
            failed += 1
            print(f"{i}/{n} {name}: download failed")
            continue
        findings = []
        for mod in MODS:
            f, _ = mod.analyze(root)
            findings += f
            findings += typosquat.check_name(name)

        shutil.rmtree(os.path.dirname(root), ignore_errors=True)
        pts, label = score(findings)
        rules = sorted({f.rule for f in findings})
        rule_hits.update(rules)
        rows.append((name, pts, label, ";".join(rules)))
        print(f"{i}/{n} {name}: {label} ({pts})")
        if label != "Low":
            for x in sorted(findings, key=lambda f: -f.severity)[:3]:
                print(f"     [{x.severity}] {x.rule}: {x.detail}")

    total = len(rows)
    flagged = [r for r in rows if r[2] != "Low"]
    print("\n=== SAFE-SET RESULTS ===")
    print(f"scanned: {total}  (download failures: {failed})")
    if total:
        print(f"false positives (Medium or High): {len(flagged)}/{total} = {100 * len(flagged) / total:.1f}%")
    print("rules fired (packages):", dict(rule_hits.most_common()))
    print("flagged:", [r[0] for r in flagged])

    with open("results_safe.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["package", "score", "label", "rules"])
        w.writerows(rows)


if __name__ == "__main__":
    main(int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 1)
