"""Tests for supply chain security analyzer."""
from __future__ import annotations
import unittest
from src.package import Package, DependencyGraph
from src.vulnerabilities import (
    Vulnerability, VulnerabilityDatabase, build_sample_database,
    _version_matches,
)
from src.checks import (
    CheckResult, VulnerabilityCheck, ChecksumCheck, SuspiciousNameCheck,
    PinnedVersionCheck, LicenseCheck,
)
from src.analyzer import SupplyChainAnalyzer, AnalysisReport


def make_pkg(name="mylib", version="1.0.0", ecosystem="pypi", **kwargs) -> Package:
    return Package(name=name, version=version, ecosystem=ecosystem, **kwargs)


class TestPackage(unittest.TestCase):
    def test_purl(self):
        pkg = make_pkg("requests", "2.27.0", "pypi")
        self.assertEqual(pkg.purl, "pkg:pypi/requests@2.27.0")

    def test_equality(self):
        p1 = make_pkg("a", "1.0")
        p2 = make_pkg("a", "1.0")
        self.assertEqual(p1, p2)

    def test_inequality_version(self):
        p1 = make_pkg("a", "1.0")
        p2 = make_pkg("a", "2.0")
        self.assertNotEqual(p1, p2)

    def test_hash_consistent(self):
        p1 = make_pkg("x", "1")
        p2 = make_pkg("x", "1")
        self.assertEqual(hash(p1), hash(p2))


class TestDependencyGraph(unittest.TestCase):
    def setUp(self):
        self.root = make_pkg("app", "1.0")
        self.dep1 = make_pkg("requests", "2.27.0")
        self.dep2 = make_pkg("urllib3", "1.26.0")
        self.graph = DependencyGraph(root=self.root)
        self.graph.add_dependency(self.root, self.dep1)
        self.graph.add_dependency(self.root, self.dep2)

    def test_dependencies_of_root(self):
        deps = self.graph.dependencies_of(self.root)
        self.assertIn(self.dep1, deps)
        self.assertIn(self.dep2, deps)

    def test_all_packages(self):
        pkgs = self.graph.all_packages()
        names = [p.name for p in pkgs]
        self.assertIn("app", names)
        self.assertIn("requests", names)
        self.assertIn("urllib3", names)

    def test_transitive_dependencies(self):
        sub = make_pkg("certifi", "2022.6.15")
        self.graph.add_dependency(self.dep1, sub)
        transitive = self.graph.transitive_dependencies(self.root)
        trans_names = [p.name for p in transitive]
        self.assertIn("certifi", trans_names)

    def test_no_duplicate_edges(self):
        self.graph.add_dependency(self.root, self.dep1)  # add again
        deps = self.graph.dependencies_of(self.root)
        count = sum(1 for d in deps if d.name == "requests")
        self.assertEqual(count, 1)


class TestVersionMatching(unittest.TestCase):
    def test_less_than(self):
        self.assertTrue(_version_matches("1.0.0", "< 2.0.0"))
        self.assertFalse(_version_matches("2.0.0", "< 2.0.0"))
        self.assertFalse(_version_matches("3.0.0", "< 2.0.0"))

    def test_less_than_or_equal(self):
        self.assertTrue(_version_matches("2.0.0", "<= 2.0.0"))
        self.assertFalse(_version_matches("2.0.1", "<= 2.0.0"))

    def test_exact_match(self):
        self.assertTrue(_version_matches("1.2.3", "== 1.2.3"))
        self.assertFalse(_version_matches("1.2.4", "== 1.2.3"))

    def test_no_op_exact(self):
        self.assertTrue(_version_matches("1.0", "1.0"))
        self.assertFalse(_version_matches("1.1", "1.0"))


class TestVulnerabilityDatabase(unittest.TestCase):
    def setUp(self):
        self.db = VulnerabilityDatabase()
        self.db.add(Vulnerability(
            vuln_id="CVE-TEST-1", package="vuln-lib", ecosystem="pypi",
            severity="high", cvss=8.0,
            description="Test vuln",
            affected_versions=["< 2.0.0"],
        ))

    def test_match_affected_version(self):
        matches = self.db.match("vuln-lib", "1.5.0", "pypi")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].vuln_id, "CVE-TEST-1")

    def test_no_match_fixed_version(self):
        matches = self.db.match("vuln-lib", "2.0.0", "pypi")
        self.assertEqual(len(matches), 0)

    def test_no_match_different_package(self):
        matches = self.db.match("other-lib", "1.0.0", "pypi")
        self.assertEqual(len(matches), 0)

    def test_no_match_different_ecosystem(self):
        matches = self.db.match("vuln-lib", "1.0.0", "npm")
        self.assertEqual(len(matches), 0)

    def test_count(self):
        self.assertEqual(self.db.count(), 1)

    def test_sample_database_nonempty(self):
        db = build_sample_database()
        self.assertGreater(db.count(), 0)

    def test_sample_database_log4j(self):
        db = build_sample_database()
        matches = db.match("log4j-core", "2.14.1", "maven")
        self.assertGreater(len(matches), 0)


class TestVulnerabilityCheck(unittest.TestCase):
    def setUp(self):
        self.check = VulnerabilityCheck()
        self.db = build_sample_database()

    def test_detects_vulnerable_package(self):
        pkg = make_pkg("requests", "2.27.0", "pypi")
        results = self.check.run(pkg, self.db)
        self.assertGreater(len(results), 0)

    def test_no_finding_for_safe_package(self):
        pkg = make_pkg("requests", "2.28.0", "pypi")
        results = self.check.run(pkg, self.db)
        self.assertEqual(results, [])

    def test_result_has_vuln_id(self):
        pkg = Package(name="log4j-core", version="2.14.1", ecosystem="maven")
        results = self.check.run(pkg, self.db)
        vuln_ids = [r.vuln_id for r in results]
        self.assertIn("CVE-2021-44228", vuln_ids)


class TestChecksumCheck(unittest.TestCase):
    def setUp(self):
        self.check = ChecksumCheck()
        self.db = VulnerabilityDatabase()

    def test_mismatch_detected(self):
        pkg = make_pkg(checksum="aabbcc", metadata={"actual_checksum": "ddeeff"})
        results = self.check.run(pkg, self.db)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].severity, "critical")

    def test_match_no_finding(self):
        pkg = make_pkg(checksum="aabbcc", metadata={"actual_checksum": "aabbcc"})
        results = self.check.run(pkg, self.db)
        self.assertEqual(results, [])

    def test_no_checksum_skipped(self):
        pkg = make_pkg()
        results = self.check.run(pkg, self.db)
        self.assertEqual(results, [])


class TestSuspiciousNameCheck(unittest.TestCase):
    def setUp(self):
        self.check = SuspiciousNameCheck()
        self.db = VulnerabilityDatabase()

    def test_detects_typosquat(self):
        pkg = make_pkg("requsts")
        results = self.check.run(pkg, self.db)
        self.assertGreater(len(results), 0)

    def test_known_legit_not_flagged(self):
        pkg = make_pkg("requests")
        results = self.check.run(pkg, self.db)
        self.assertEqual(results, [])

    def test_python_prefix_flagged(self):
        pkg = make_pkg("python-requests-evil")
        results = self.check.run(pkg, self.db)
        self.assertGreater(len(results), 0)


class TestPinnedVersionCheck(unittest.TestCase):
    def setUp(self):
        self.check = PinnedVersionCheck()
        self.db = VulnerabilityDatabase()

    def test_unpinned_star(self):
        results = self.check.run(make_pkg(version="*"), self.db)
        self.assertGreater(len(results), 0)

    def test_unpinned_caret(self):
        results = self.check.run(make_pkg(version="^1.0.0"), self.db)
        self.assertGreater(len(results), 0)

    def test_unpinned_latest(self):
        results = self.check.run(make_pkg(version="latest"), self.db)
        self.assertGreater(len(results), 0)

    def test_pinned_ok(self):
        results = self.check.run(make_pkg(version="1.2.3"), self.db)
        self.assertEqual(results, [])


class TestLicenseCheck(unittest.TestCase):
    def setUp(self):
        self.check = LicenseCheck()
        self.db = VulnerabilityDatabase()

    def test_gpl_flagged(self):
        pkg = make_pkg(license="GPL-3.0")
        results = self.check.run(pkg, self.db)
        self.assertGreater(len(results), 0)

    def test_agpl_flagged(self):
        pkg = make_pkg(license="AGPL-3.0")
        results = self.check.run(pkg, self.db)
        self.assertGreater(len(results), 0)

    def test_mit_ok(self):
        pkg = make_pkg(license="MIT")
        results = self.check.run(pkg, self.db)
        self.assertEqual(results, [])

    def test_no_license_flagged(self):
        pkg = make_pkg(license="")
        results = self.check.run(pkg, self.db)
        self.assertGreater(len(results), 0)


class TestSupplyChainAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = SupplyChainAnalyzer()

    def test_analyze_vulnerable_package(self):
        pkg = make_pkg("requests", "2.27.0", "pypi")
        findings = self.analyzer.analyze_package(pkg)
        self.assertGreater(len(findings), 0)

    def test_analyze_safe_package(self):
        pkg = make_pkg("mypkg", "1.0.0", "pypi", license="MIT")
        findings = self.analyzer.analyze_package(pkg)
        self.assertEqual(findings, [])

    def test_analyze_list(self):
        pkgs = [
            make_pkg("requests", "2.27.0", "pypi"),
            make_pkg("safe-pkg", "1.0.0", "pypi"),
        ]
        report = self.analyzer.analyze_list(pkgs)
        self.assertEqual(report.packages_scanned, 2)
        self.assertGreater(len(report.findings), 0)

    def test_analyze_graph(self):
        graph = DependencyGraph()
        root = make_pkg("app", "1.0.0")
        vuln_dep = Package(name="log4j-core", version="2.14.1", ecosystem="maven")
        graph.root = root
        graph.add_dependency(root, vuln_dep)
        report = self.analyzer.analyze_graph(graph)
        self.assertGreater(len(report.critical()), 0)

    def test_report_summary(self):
        pkgs = [make_pkg("requests", "2.27.0", "pypi")]
        report = self.analyzer.analyze_list(pkgs)
        summary = report.summary()
        self.assertIsInstance(summary, dict)

    def test_report_by_check(self):
        pkgs = [make_pkg("requests", "2.27.0", "pypi")]
        report = self.analyzer.analyze_list(pkgs)
        vuln_findings = report.by_check("known-vulnerabilities")
        self.assertGreater(len(vuln_findings), 0)


if __name__ == "__main__":
    unittest.main()
