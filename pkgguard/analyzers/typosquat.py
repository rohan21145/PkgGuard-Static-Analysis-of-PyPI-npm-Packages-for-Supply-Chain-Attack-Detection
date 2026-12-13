import functools
import os
import re

from pkgguard.models import Finding

DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "top_packages.txt")


def _norm(n):
    return re.sub(r"[-_.]+", "-", n.lower())


@functools.lru_cache(maxsize=1)
def _load():
    with open(DATA) as fh:
        return [_norm(line.strip()) for line in fh if line.strip()]


def distance_one(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    if len(a) > len(b):
        a, b = b, a
    return any(a == b[:i] + b[i + 1:] for i in range(len(b)))


def check_name(name):
    n = _norm(name)
    top = _load()
    if n in top:
        return []
    for p in top:
        if len(p) < 5 or not distance_one(n, p):
            continue
        # skip real projects that are a popular name plus digits (markdown2, py-cpuinfo2)
        if re.fullmatch(re.escape(p) + r"\d+", n) or re.fullmatch(re.escape(n) + r"\d+", p):
            continue
        return [Finding("typosquat", 6, name, 0,
                        f"Name is one edit away from popular package '{p}'")]
    return []
