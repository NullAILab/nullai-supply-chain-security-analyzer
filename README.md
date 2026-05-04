# Supply Chain Security Analyzer

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-42%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

A software supply chain security analyzer that scans dependency graphs for known CVEs, checksum tampering, typosquatting, unpinned versions, and license risks. Supports multi-ecosystem packages (PyPI, npm, Maven, Cargo) and transitive dependency traversal.

---

## Features

- **CVE matching** — compare packages against a vulnerability database with version range support (`< 2.0.0`, `<= 1.9.9`, etc.)
- **Checksum verification** — flag packages whose actual hash differs from the pinned expected value
- **Typosquatting detection** — regex patterns catch common typos on popular packages (`requsts`, `python-requests-evil`)
- **Unpinned version warnings** — flag `*`, `latest`, `^`, `~` version specifiers
- **License risk** — flag GPL/AGPL/SSPL/unknown licenses for commercial compatibility review
- **Dependency graph** — model direct + transitive dependencies, BFS traversal
- **Package URL (purl)** — standard identifier format per [PURL spec](https://github.com/package-url/purl-spec)

---

## Project Structure

```
67-supply-chain-security-analyzer/
├── src/
│   ├── package.py          # Package, DependencyGraph
│   ├── vulnerabilities.py  # VulnerabilityDatabase, version matching, sample DB
│   ├── checks.py           # 5 supply chain checks
│   └── analyzer.py         # SupplyChainAnalyzer, AnalysisReport
└── tests/
    └── test_analyzer.py
```

---

## Quick Start

```python
from src.package import Package, DependencyGraph
from src.analyzer import SupplyChainAnalyzer

analyzer = SupplyChainAnalyzer()

# Analyze a list of packages
packages = [
    Package("requests",   "2.27.0", ecosystem="pypi"),
    Package("log4j-core", "2.14.1", ecosystem="maven"),
    Package("lodash",     "4.17.20", ecosystem="npm"),
    Package("mylib",      "*",       ecosystem="pypi"),   # unpinned
]
report = analyzer.analyze_list(packages)

print(f"Scanned: {report.packages_scanned} packages")
print(f"Critical: {len(report.critical())}, High: {len(report.high())}")
print(f"Summary: {report.summary()}")
# → {'critical': 2, 'high': 2, 'low': 1}

for f in report.critical():
    print(f"  [{f.vuln_id}] {f.title}")
```

---

## Checks

| Check | Detects |
|-------|---------|
| `known-vulnerabilities` | CVEs from vulnerability database |
| `checksum-mismatch` | Tampered packages (hash differs from pinned) |
| `suspicious-name` | Typosquatting and dependency confusion |
| `unpinned-version` | `*`, `latest`, `^`, `~` version ranges |
| `license-risk` | GPL, AGPL, SSPL, missing license |

---

## Running Tests

```bash
python -m pytest tests/ -v
```

---

## References

- [SLSA — Supply-chain Levels for Software Artifacts](https://slsa.dev/)
- [OpenSSF Scorecard](https://github.com/ossf/scorecard)
- [Package URL (purl) specification](https://github.com/package-url/purl-spec)
- [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/)
