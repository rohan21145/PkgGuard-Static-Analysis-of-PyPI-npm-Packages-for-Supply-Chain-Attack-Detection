import os
import tarfile
import tempfile
import zipfile

import requests
import time

MAX_BYTES = 30 * 1024 * 1024

def get_download_info(name):
    r = requests.get(f"https://pypi.org/pypi/{name}/json", timeout=10)
    r.raise_for_status()
    data = r.json()
    version = data["info"]["version"]
    files = data["urls"]
    # prefer sdist: setup.py is where install-time attacks live
    for f in files:
        if f["packagetype"] == "sdist":
            return f["url"], f["filename"], version
    return files[0]["url"], files[0]["filename"], version


def _inside(dest, path):
    return os.path.realpath(path).startswith(dest + os.sep)


def safe_extract(archive, dest):
    dest = os.path.realpath(dest)
    if archive.endswith((".zip", ".whl")):
        with zipfile.ZipFile(archive) as z:
            for n in z.namelist():
                if not _inside(dest, os.path.join(dest, n)):
                    raise ValueError(f"Unsafe path in archive: {n}")
            z.extractall(dest)
    else:
        with tarfile.open(archive) as t:
            for m in t.getmembers():
                if m.issym() or m.islnk():
                    raise ValueError(f"Link in archive: {m.name}")
                if not _inside(dest, os.path.join(dest, m.name)):
                    raise ValueError(f"Unsafe path in archive: {m.name}")
            t.extractall(dest)


def fetch_pypi(name):
    url, filename, version = get_download_info(name)
    workdir = tempfile.mkdtemp(prefix="pkgguard_")
    archive = os.path.join(workdir, filename)
    start = time.time()
    with requests.get(url, stream=True, timeout=30) as r:
        r.raise_for_status()
        with open(archive, "wb") as f:
            for chunk in r.iter_content(8192):
                f.write(chunk)
                if time.time() - start > 60:
                    raise TimeoutErro(f"{name}: download over 60s, skipped")
    dest = os.path.join(workdir, "src")
    os.makedirs(dest)
    safe_extract(archive, dest)
    return dest, version
