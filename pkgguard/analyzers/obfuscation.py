import ast
import os
import re

from pkgguard.models import Finding

B64_BLOB = re.compile(r"^[A-Za-z0-9+/=\s]{200,}$")
DECODERS = {"b64decode", "decompress", "loads", "fromhex", "unhexlify", "decode"}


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
        if isinstance(node, ast.Call):
            f = node.func
            if (isinstance(f, ast.Name) and f.id in ("exec", "eval")
                    and _names(node) & DECODERS):
                findings.append(Finding("exec_decoded_data", 9, path, node.lineno,
                                        f"{f.id}() on decoded data"))
            elif (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Call)
                  and isinstance(f.value.func, ast.Name)
                  and f.value.func.id == "__import__"):
                findings.append(Finding("chained_dynamic_import", 7, path, node.lineno,
                                        "__import__(...).<call>() pattern"))
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
              and B64_BLOB.match(node.value)):
            findings.append(Finding("base64_blob", 5, path, node.lineno,
                                    "Long base64-like string literal"))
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