import ast
import os

from pkgguard.models import Finding

DANGEROUS_CALLS = {
    "os.system": 6, "os.popen": 6,
    "subprocess.run": 5, "subprocess.Popen": 5, "subprocess.call": 5,
    "subprocess.check_output": 5, "subprocess.check_call": 5,
    "exec": 8, "eval": 8,
    "urllib.request.urlopen": 6, "urllib.request.urlretrieve": 7,
    "requests.get": 6, "requests.post": 6,
    "socket.socket": 7,
    "base64.b64decode": 5,
}


def _aliases(tree):
    m = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    m[a.asname] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                m[a.asname or a.name] = f"{n.module}.{a.name}"
    return m


def _call_name(node, aliases=None):
    f = node.func
    parts = []
    while isinstance(f, ast.Attribute):
        parts.append(f.attr)
        f = f.value
    if isinstance(f, ast.Name):
        parts.append(f.id)
        name = ".".join(reversed(parts))
        if aliases:
            head, _, rest = name.partition(".")
            if head in aliases:
                name = aliases[head] + ("." + rest if rest else "")
        return name
    return None


def analyze_setup(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            tree = ast.parse(fh.read())
    except SyntaxError:
        return [Finding("unparseable_setup", 4, path, 0, "setup.py could not be parsed")]

    aliases = _aliases(tree)
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node, aliases)
        if name in DANGEROUS_CALLS:
            findings.append(Finding("install_script_call", DANGEROUS_CALLS[name],
                                    path, node.lineno, f"{name}() in setup.py"))
        for kw in node.keywords:
            if kw.arg == "cmdclass":
                findings.append(Finding("custom_install_command", 6, path, node.lineno,
                                        "setup() overrides install behavior via cmdclass"))
    return findings


def analyze(root):
    findings, scanned = [], []
    for dirpath, _, files in os.walk(root):
        if "setup.py" in files:
            p = os.path.join(dirpath, "setup.py")
            scanned.append(p)
            findings.extend(analyze_setup(p))
    return findings, scanned
