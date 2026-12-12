import ast
import ipaddress
import os
import re

from pkgguard.models import Finding
from pkgguard.analyzers.install_script import _call_name

CRED_PATHS = re.compile(
    r"\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|\.npmrc|\.pypirc"
    r"|\.kube[/\\]config|\.docker[/\\]config\.json|wallet\.dat|Login Data"
)
EXFIL = re.compile(
    r"pastebin\.com|discord(?:app)?\.com/api/webhooks|webhook\.site|ngrok"
    r"|requestbin|api\.telegram\.org/bot|transfer\.sh|oast\."
)
IP_URL = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})")


def _public_ip(s):
    for m in IP_URL.finditer(s):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if not (ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local):
            return m.group(1)
    return None


def _docstring_ids(tree):
    ids = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            b = n.body
            if (b and isinstance(b[0], ast.Expr) and isinstance(b[0].value, ast.Constant)
                    and isinstance(b[0].value.value, str)):
                ids.add(id(b[0].value))
    return ids


def analyze_file(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            tree = ast.parse(fh.read())
    except (SyntaxError, ValueError):
        return []
    docs = _docstring_ids(tree)
    findings, calls = [], set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name:
                calls.add(name)
            if name == "pty.spawn":
                findings.append(Finding("reverse_shell", 9, path, node.lineno,
                                        "pty.spawn() call"))
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
              and id(node) not in docs and len(node.value) < 500):
            s = node.value
            if CRED_PATHS.search(s):
                findings.append(Finding("credential_path", 7, path, node.lineno,
                                        f"Credential file path: {s[:60]}"))
            if EXFIL.search(s):
                findings.append(Finding("exfil_endpoint", 7, path, node.lineno,
                                        f"Exfiltration-style endpoint: {s[:60]}"))
            ip = _public_ip(s)
            if ip:
                findings.append(Finding("hardcoded_ip", 6, path, node.lineno,
                                        f"URL with hardcoded public IP: {ip}"))
    if "os.dup2" in calls and "socket.socket" in calls:
        findings.append(Finding("reverse_shell", 9, path, 1,
                                "socket + os.dup2 (reverse shell pattern)"))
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
