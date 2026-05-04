"""Supply chain security checks."""
from __future__ import annotations
import hashlib
import re
from dataclasses import dataclass, field
from typing import List, Optional
from .package import Package, DependencyGraph
from .vulnerabilities import VulnerabilityDatabase, Vulnerability


@dataclass
class CheckResult:
    check_name: str
    package:    str
    severity:   str
    title:      str
    detail:     str = ""
    vuln_id:    str = ""
    cvss:       float = 0.0


class SupplyChainCheck:
    name: str = ""

    def run(self, package: Package, db: VulnerabilityDatabase) -> List[CheckResult]:
        raise NotImplementedError


class VulnerabilityCheck(SupplyChainCheck):
    """Match package against vulnerability database."""
    name = "known-vulnerabilities"

    def run(self, package: Package, db: VulnerabilityDatabase) -> List[CheckResult]:
        matches = db.match(package.name, package.version, package.ecosystem)
        results = []
        for v in matches:
            results.append(CheckResult(
                check_name=self.name,
                package=package.purl,
                severity=v.severity,
                title=f"{v.vuln_id}: {v.description[:60]}",
                detail=f"Affected: {package.version}. Fixed in: {v.fixed_in or 'unknown'}",
                vuln_id=v.vuln_id,
                cvss=v.cvss,
            ))
        return results


class ChecksumCheck(SupplyChainCheck):
    """Verify package checksum matches expected value."""
    name = "checksum-mismatch"

    def run(self, package: Package, db: VulnerabilityDatabase) -> List[CheckResult]:
        if not package.checksum or not package.metadata.get("actual_checksum"):
            return []
        expected = package.checksum.lower()
        actual = package.metadata["actual_checksum"].lower()
        if expected != actual:
            return [CheckResult(
                check_name=self.name,
                package=package.purl,
                severity="critical",
                title="Checksum mismatch — possible tampering",
                detail=f"Expected: {expected[:16]}... Got: {actual[:16]}...",
                cvss=9.5,
            )]
        return []


class SuspiciousNameCheck(SupplyChainCheck):
    """Detect typosquatting and dependency confusion patterns."""
    name = "suspicious-name"

    # Known legitimate packages — flag names that look similar
    KNOWN_LEGIT = [
        "requests", "numpy", "pandas", "flask", "django",
        "boto3", "urllib3", "setuptools", "pip", "six",
        "react", "lodash", "express", "webpack",
    ]

    SUSPICIOUS_PATTERNS = [
        r"^(req|requ|request|requsts|requets)s?$",        # typos on 'requests'
        r"^(np|nump|numyp|nuumpy|nunmpy)y?$",             # typos on 'numpy'
        r"^(.+)-dev$",                                      # -dev suffix confusion
        r"^python-(.+)$",                                   # python- prefix spam
        r"^(.+)-python$",                                   # -python suffix
        r"^(flask|django|express)(js)?-[a-z]+$",           # common framework typos
    ]

    def run(self, package: Package, db: VulnerabilityDatabase) -> List[CheckResult]:
        name = package.name.lower()
        for pattern in self.SUSPICIOUS_PATTERNS:
            if re.match(pattern, name):
                # Only flag if it's NOT a known-legitimate name
                if name not in self.KNOWN_LEGIT:
                    return [CheckResult(
                        check_name=self.name,
                        package=package.purl,
                        severity="medium",
                        title=f"Suspicious package name: {package.name!r}",
                        detail="Name matches typosquatting/dependency confusion pattern.",
                        cvss=5.5,
                    )]
        return []


class PinnedVersionCheck(SupplyChainCheck):
    """Warn when a package version is unpinned (uses ranges or 'latest')."""
    name = "unpinned-version"

    UNPINNED_PATTERNS = [r"^\*$", r"^latest$", r"^\^", r"^~", r"^>", r"^<"]

    def run(self, package: Package, db: VulnerabilityDatabase) -> List[CheckResult]:
        version = package.version.strip()
        for pattern in self.UNPINNED_PATTERNS:
            if re.match(pattern, version, re.IGNORECASE):
                return [CheckResult(
                    check_name=self.name,
                    package=package.purl,
                    severity="low",
                    title=f"Unpinned dependency: {package.name}@{package.version}",
                    detail="Unpinned versions allow unexpected upgrades that may introduce vulnerabilities.",
                    cvss=3.1,
                )]
        return []


class LicenseCheck(SupplyChainCheck):
    """Flag packages with restrictive or unknown licenses."""
    name = "license-risk"

    RISKY_LICENSES = {"GPL-3.0", "GPL-2.0", "AGPL-3.0", "SSPL", "BUSL-1.1", ""}

    def run(self, package: Package, db: VulnerabilityDatabase) -> List[CheckResult]:
        license_id = package.license.strip()
        if license_id in self.RISKY_LICENSES:
            title = (f"Restrictive license: {license_id!r}" if license_id
                     else "Unknown/missing license")
            return [CheckResult(
                check_name=self.name,
                package=package.purl,
                severity="medium" if license_id else "low",
                title=title,
                detail="Review license compatibility before use in commercial products.",
                cvss=0.0,
            )]
        return []
