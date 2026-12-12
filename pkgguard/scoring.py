def score(findings):
    if not findings:
        return 0, "Low"
    top = max(f.severity for f in findings)
    extra = min(len({f.rule for f in findings}) - 1, 4) * 5
    pts = min(top * 10 + extra, 100)
    label = "High" if pts >= 70 else "Medium" if pts >= 40 else "Low"
    return pts, label
