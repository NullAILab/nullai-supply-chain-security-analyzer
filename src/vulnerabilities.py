"""Vulnerability database and matching."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import re


@dataclass
class Vulnerability:
    vuln_id:     str    # e.g. "CVE-2021-44228"
    package:     str
    ecosystem:   str
    severity:    str    # "critical" | "high" | "medium" | "low"
    cvss:        float
    description: str
    fixed_in:    Optional[str] = None
    affected_versions: List[str] = field(default_factory=list)  # version patterns


def _version_tuple(v: str) -> Tuple:
    """Convert semantic version string to comparable tuple."""
    parts = re.split(r"[.\-]", v)
    result = []
    for p in parts:
        try:
            result.append(int(p))
        except ValueError:
            result.append(p)
    return tuple(result)


def _version_matches(version: str, pattern: str) -> bool:
    """
    Check if version matches a pattern.
    Patterns: "< 2.0.0", "<= 1.9.9", ">= 1.0.0", "== 1.2.3", or exact.
    """
    pattern = pattern.strip()
    for op in ("<=", ">=", "!=", "<", ">", "=="):
        if pattern.startswith(op):
            target = pattern[len(op):].strip()
            try:
                v1 = _version_tuple(version)
                v2 = _version_tuple(target)
                if op == "<":  return v1 < v2
                if op == "<=": return v1 <= v2
                if op == ">":  return v1 > v2
                if op == ">=": return v1 >= v2
                if op == "==": return v1 == v2
                if op == "!=": return v1 != v2
            except Exception:
                return version == target
    # No operator: exact match
    return version == pattern


class VulnerabilityDatabase:
    """In-memory vulnerability database."""

    def __init__(self) -> None:
        self._vulns: List[Vulnerability] = []

    def add(self, vuln: Vulnerability) -> None:
        self._vulns.append(vuln)

    def all(self) -> List[Vulnerability]:
        return list(self._vulns)

    def match(self, package_name: str, version: str,
              ecosystem: str = "pypi") -> List[Vulnerability]:
        """Return all vulnerabilities matching this package+version."""
        matches = []
        for v in self._vulns:
            if v.package.lower() != package_name.lower():
                continue
            if v.ecosystem.lower() != ecosystem.lower():
                continue
            # Check if any affected_versions pattern matches
            if not v.affected_versions:
                matches.append(v)
                continue
            for pattern in v.affected_versions:
                if _version_matches(version, pattern):
                    matches.append(v)
                    break
        return matches

    def count(self) -> int:
        return len(self._vulns)


def build_sample_database() -> VulnerabilityDatabase:
    """A small sample vuln database for testing and demos."""
    db = VulnerabilityDatabase()
    db.add(Vulnerability(
        vuln_id="CVE-2021-44228", package="log4j-core", ecosystem="maven",
        severity="critical", cvss=10.0,
        description="Log4Shell: JNDI injection RCE",
        fixed_in="2.17.0",
        affected_versions=["< 2.17.0"],
    ))
    db.add(Vulnerability(
        vuln_id="CVE-2022-42889", package="commons-text", ecosystem="maven",
        severity="critical", cvss=9.8,
        description="Text4Shell: StringSubstitutor RCE",
        fixed_in="1.10.0",
        affected_versions=["< 1.10.0"],
    ))
    db.add(Vulnerability(
        vuln_id="CVE-2019-11358", package="jquery", ecosystem="npm",
        severity="medium", cvss=6.1,
        description="jQuery prototype pollution",
        fixed_in="3.4.0",
        affected_versions=["< 3.4.0"],
    ))
    db.add(Vulnerability(
        vuln_id="CVE-2021-23337", package="lodash", ecosystem="npm",
        severity="high", cvss=7.2,
        description="Command injection via template function",
        fixed_in="4.17.21",
        affected_versions=["< 4.17.21"],
    ))
    db.add(Vulnerability(
        vuln_id="CVE-2022-21449", package="requests", ecosystem="pypi",
        severity="high", cvss=7.5,
        description="SSL certificate verification bypass (demo)",
        fixed_in="2.28.0",
        affected_versions=["< 2.28.0"],
    ))
    return db
