import ast
import os
import re

from pkgguard.models import Finding

REMOTE_EXEC = re.compile(r"(exec|eval)\s*\(.{0,80}(urlopen|urlretrieve|requests\.get)", re.S)
POWERSHELL = re.compile(
    r"powershell.{0,120}(-enc(odedcommand)?\b|-w(indowstyle)?\s+hidden)"
    r"|downloadstring\s*\(",
    re.I | re.S,
)
FETCH_NAMES = {"urlopen", "urlretrieve"}


def _text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "ignore")
    return value if isinstance(value, str) else None


def _names(node):
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute):
            out.add(n.attr)
        elif isinstance(n, ast.Name):
            out.add(n.id)
    return out


def analyze_file(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            tree = ast.parse(fh.read())
    except (SyntaxError, ValueError):
        return []
    findings = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ("exec", "eval") and _names(node) & FETCH_NAMES):
            findings.append(Finding("remote_code_exec", 9, path, node.lineno,
                                    f"{node.func.id}() on downloaded data"))
        elif isinstance(node, ast.Constant):
            s = _text(node.value)
            if not s or len(s) > 5000:
                continue
            if REMOTE_EXEC.search(s):
                findings.append(Finding("remote_code_exec", 9, path, node.lineno,
                                        "String contains code that downloads and executes"))
            elif POWERSHELL.search(s):
                findings.append(Finding("powershell_payload", 8, path, node.lineno,
                                        "Hidden/encoded PowerShell command"))
    return findings


def analyze(root):
    findings, scanned = [], []
    for dirpath, _, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                p = os.path.join(dirpath, f)
                scanned.append(p)
                findings.extend(analyze_file(p))
    return findings, scanned
