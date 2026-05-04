"""Package and dependency model."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Package:
    name:     str
    version:  str
    ecosystem: str = "pypi"   # "pypi", "npm", "maven", "cargo", etc.
    checksum:  str = ""       # expected SHA-256 hex
    source_url: str = ""
    license:   str = ""
    metadata:  Dict[str, str] = field(default_factory=dict)

    @property
    def purl(self) -> str:
        """Package URL (purl) identifier."""
        return f"pkg:{self.ecosystem}/{self.name}@{self.version}"

    def __hash__(self):
        return hash((self.name, self.version, self.ecosystem))

    def __eq__(self, other):
        if not isinstance(other, Package):
            return False
        return (self.name, self.version, self.ecosystem) == (other.name, other.version, other.ecosystem)


@dataclass
class DependencyGraph:
    """Directed dependency graph: package → list of dependencies."""
    root: Optional[Package] = None
    _edges: Dict[str, List[Package]] = field(default_factory=dict)

    def add_dependency(self, parent: Package, child: Package) -> None:
        key = parent.purl
        if key not in self._edges:
            self._edges[key] = []
        if child not in self._edges[key]:
            self._edges[key].append(child)

    def dependencies_of(self, package: Package) -> List[Package]:
        return list(self._edges.get(package.purl, []))

    def all_packages(self) -> List[Package]:
        """Return all unique packages in the graph."""
        seen = set()
        result = []
        if self.root:
            result.append(self.root)
            seen.add(self.root.purl)
        for deps in self._edges.values():
            for dep in deps:
                if dep.purl not in seen:
                    result.append(dep)
                    seen.add(dep.purl)
        return result

    def transitive_dependencies(self, package: Package) -> List[Package]:
        """BFS transitive closure of dependencies."""
        visited = set()
        queue = [package]
        result = []
        while queue:
            current = queue.pop(0)
            for dep in self.dependencies_of(current):
                if dep.purl not in visited:
                    visited.add(dep.purl)
                    result.append(dep)
                    queue.append(dep)
        return result
