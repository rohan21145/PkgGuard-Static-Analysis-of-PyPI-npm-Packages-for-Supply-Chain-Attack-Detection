import re

TEST_DIRS = {"test", "tests", "testing", "examples", "docs", "doc"}
WEAK = {"custom_install_command", "base64_blob", "credential_path", "chained_dynamic_import","unknown_build_backend" }


def effective_severity(f):
    sev = f.severity
    if f.rule in WEAK:
        sev = 3
    elif f.rule == "install_script_call":
        name = f.detail.split("(")[0]
        if name.startswith("subprocess.") or name in ("exec", "eval"):
            sev = 3
    elif f.rule == "reverse_shell" and "pty.spawn" in f.detail:
        sev = 3
    if set(re.split(r"[\\/]", f.file.lower())) & TEST_DIRS:
        sev = min(sev, 3)
    return sev


def score(findings):
    if not findings:
        return 0, "Low"
    eff = [(effective_severity(f), f.rule) for f in findings]
    top = max(s for s, _ in eff)
    strong = {r for s, r in eff if s >= 5}
    extra = min(max(len(strong) - 1, 0), 4) * 5
    pts = min(top * 10 + extra, 100)
    label = "High" if pts >= 70 else "Medium" if pts >= 40 else "Low"
    return pts, label
