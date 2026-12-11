# PkgGuard-Static-Analysis-of-PyPI-npm-Packages-for-Supply-Chain-Attack-Detection

# PkgGuard

**Static analysis tool that detects malicious PyPI and npm packages before you install them.**

![status](https://img.shields.io/badge/status-in%20development-orange)
![python](https://img.shields.io/badge/python-3.10%2B-blue)

## Overview

Software supply-chain attacks are rising. Attackers publish malicious packages with
typosquatted names, obfuscated code, and hidden install scripts, and developers often
install them without checking. PkgGuard downloads a package **without installing or
executing it**, analyzes its contents, and returns a risk score with the evidence behind it.

## Motivation

- Package registries are open: anyone can publish.
- Install-time scripts (`setup.py`, `postinstall`) run automatically with the user's privileges.
- Manual code review of every dependency is not realistic.

PkgGuard gives developers a fast, explainable first check.

## Features (planned)

- Fetch packages from PyPI and npm without installing them
- Detect install-time script abuse
- Detect obfuscation (base64 blobs, `eval`/`exec`, high-entropy strings)
- Detect suspicious network activity (hardcoded IPs, unknown URLs, reverse-shell patterns)
- Detect credential and environment access (env vars, SSH keys, browser data)
- Detect typosquatting by name similarity to popular packages
- Risk score (Low / Medium / High) with matched evidence
- CLI first, optional web interface later

## How it works

```
Package name
     |
     v
 [ Fetcher ] -- downloads archive, extracts safely (no execution)
     |
     v
 [ Analyzers ]
   |- Install-script analyzer
   |- Obfuscation analyzer
   |- Network analyzer
   |- Credential-access analyzer
   |- Typosquatting analyzer
     |
     v
 [ Scoring engine ] -- weighted rules -> risk score
     |
     v
 Report (score + evidence)
```

## Detection rules (initial set)

| Category | Examples |
|---|---|
| Install scripts | Network calls or shell commands in `setup.py` / `postinstall` |
| Obfuscation | Long base64 strings, `eval(base64...)`, `exec(compile(...))` |
| Network | Hardcoded IPs, `requests`/`socket` calls at install time |
| Credential access | Reads of `~/.ssh`, `.aws/credentials`, env variables |
| Typosquatting | Edit distance to top popular package names |

## Tech stack

Python, `ast` module, regex rules, `requests`, `python-Levenshtein` (or similar), Flask (optional)

## Installation

Coming soon.

## Usage

Planned interface:

```
pkgguard scan <package-name> --registry pypi
```

## Project structure (planned)

```
pkgguard/
  fetcher/
  analyzers/
  scoring/
  cli.py
tests/
samples/
README.md
```

## Evaluation plan

- Test on known malicious packages from public research datasets and takedown reports
- Test on popular, legitimate packages to measure false positives
- Report detection rate, false positive rate, and scan time

Results will be added here once testing is done.

## Limitations

- Static analysis can be evaded by heavy obfuscation or runtime-only behavior
- Rule-based scoring will produce some false positives
- Not a replacement for sandboxing or dynamic analysis

## Roadmap

- [ ] Package fetcher (PyPI, npm)
- [ ] Rule-based analyzers
- [ ] Typosquatting detector
- [ ] Risk scoring engine
- [ ] CLI
- [ ] Evaluation on malicious vs safe packages
- [ ] ML-based classifier (optional)
- [ ] Web interface (optional)

## Disclaimer

For defensive and educational use only. Never execute suspicious packages outside an
isolated environment.
