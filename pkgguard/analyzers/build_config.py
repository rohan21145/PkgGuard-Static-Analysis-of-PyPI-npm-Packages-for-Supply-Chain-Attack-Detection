import os
import tomllib

from pkgguard.models import Finding

KNOWN_BACKENDS = {
    "setuptools.build_meta", "setuptools.build_meta:__legacy__",
    "flit_core.buildapi", "hatchling.build", "poetry.core.masonry.api",
    "mesonpy", "maturin", "scikit_build_core.build", "pdm.backend", "uv_build",
}


def analyze(root):
    findings, scanned = [], []
    for dirpath, _, files in os.walk(root):
        if "pyproject.toml" not in files:
            continue
        path = os.path.join(dirpath, "pyproject.toml")
        scanned.append(path)
        try:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
        except Exception:
            findings.append(Finding("unparseable_pyproject", 3, path, 0,
                                    "pyproject.toml could not be parsed"))
            continue
        bs = data.get("build-system", {})
        backend = bs.get("build-backend")
        if bs.get("backend-path"):
            findings.append(Finding("in_tree_build_backend", 7, path, 0,
                                    f"Build backend runs code from the package itself: {backend}"))
        elif backend and backend not in KNOWN_BACKENDS:
            findings.append(Finding("unknown_build_backend", 5, path, 0,
                                    f"Unrecognized build backend: {backend}"))
    return findings, scanned