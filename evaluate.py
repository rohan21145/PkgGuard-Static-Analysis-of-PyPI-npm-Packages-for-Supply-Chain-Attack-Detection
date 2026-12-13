import collections
import csv
import os
import random
import shutil
import subprocess
import sys
import tempfile

from pkgguard.analyzers import typosquat
from pkgguard.analyzers import install_script, build_config, obfuscation, credentials, payloads
from pkgguard.scoring import score

MODS = (install_script, build_config, obfuscation, credentials, payloads)



def scan_dir(root):
    findings = []
    for mod in MODS:
        f, _ = mod.analyze(root)
        findings += f
    return findings


def main(base, n, seed):
    zips = {}
    for dp, _, files in os.walk(base):
        for f in files:
            if f.endswith(".zip"):
                pkg = os.path.relpath(dp, base).split(os.sep)[0]
                zips.setdefault(pkg, os.path.join(dp, f))
    pkgs = sorted(zips)
    random.Random(seed).shuffle(pkgs)
    pkgs = pkgs[:n]

    rows, rule_hits, failed = [], collections.Counter(), 0
    for i, pkg in enumerate(pkgs, 1):
        tmp = tempfile.mkdtemp(prefix="eval_")
        try:
            r = subprocess.run(["unzip", "-o", "-q", "-P", "infected", zips[pkg], "-d", tmp],
                               capture_output=True, timeout=60)
            if r.returncode > 1:
                failed += 1
                continue
            findings = scan_dir(tmp)
            findings += typosquat.check_name(pkg)
        except Exception:
            failed += 1
            continue
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        pts, label = score(findings)
        rules = sorted({f.rule for f in findings})
        rule_hits.update(rules)
        rows.append((pkg, pts, label, ";".join(rules)))
        print(f"{i}/{len(pkgs)} {pkg}: {label} ({pts})")

    total = len(rows)
    detected = sum(1 for r in rows if r[2] != "Low")
    print("\n=== RESULTS ===")
    print(f"scanned: {total}  (extract failures: {failed})")
    if total:
        print(f"detected (Medium or High): {detected}/{total} = {100 * detected / total:.1f}%")
        for lab in ("High", "Medium", "Low"):
            print(f"  {lab}: {sum(1 for r in rows if r[2] == lab)}")
    print("rules fired (packages):", dict(rule_hits.most_common()))
    print("missed:", [r[0] for r in rows if r[2] == "Low"])

    with open("results_malicious.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["package", "score", "label", "rules"])
        w.writerows(rows)


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 1)
