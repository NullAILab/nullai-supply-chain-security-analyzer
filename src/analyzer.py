"""Supply chain security analyzer — orchestrates checks across dependency graphs."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from .package import Package, DependencyGraph
from .vulnerabilities import VulnerabilityDatabase, build_sample_database
from .checks import (
    CheckResult, SupplyChainCheck,
    VulnerabilityCheck, ChecksumCheck, SuspiciousNameCheck,
    PinnedVersionCheck, LicenseCheck,
)


@dataclass
class AnalysisReport:
    packages_scanned: int = 0
    findings: List[CheckResult] = field(default_factory=list)

    def by_severity(self, severity: str) -> List[CheckResult]:
        return [f for f in self.findings if f.severity == severity]

    def critical(self) -> List[CheckResult]:
        return self.by_severity("critical")

    def high(self) -> List[CheckResult]:
        return self.by_severity("high")

    def medium(self) -> List[CheckResult]:
        return self.by_severity("medium")

    def low(self) -> List[CheckResult]:
        return self.by_severity("low")

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def by_check(self, check_name: str) -> List[CheckResult]:
        return [f for f in self.findings if f.check_name == check_name]


class SupplyChainAnalyzer:
    """
    Analyzes packages and dependency graphs for supply chain risks.
    """

    def __init__(self, db: Optional[VulnerabilityDatabase] = None) -> None:
        self._db = db or build_sample_database()
        self._checks: List[SupplyChainCheck] = [
            VulnerabilityCheck(),
            ChecksumCheck(),
            SuspiciousNameCheck(),
            PinnedVersionCheck(),
            LicenseCheck(),
        ]

    def add_check(self, check: SupplyChainCheck) -> None:
        self._checks.append(check)

    def analyze_package(self, package: Package) -> List[CheckResult]:
        results = []
        for check in self._checks:
            try:
                results.extend(check.run(package, self._db))
            except Exception:
                pass
        return results

    def analyze_graph(self, graph: DependencyGraph) -> AnalysisReport:
        report = AnalysisReport()
        for pkg in graph.all_packages():
            findings = self.analyze_package(pkg)
            report.findings.extend(findings)
            report.packages_scanned += 1
        return report

    def analyze_list(self, packages: List[Package]) -> AnalysisReport:
        report = AnalysisReport()
        for pkg in packages:
            findings = self.analyze_package(pkg)
            report.findings.extend(findings)
            report.packages_scanned += 1
        return report
