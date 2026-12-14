"""Registry mapping stable command-line tool identifiers to scanner classes."""

from typing import ClassVar

from app.scanners.base import BaseScanner
from app.scanners.dirsearch import DirsearchScanner
from app.scanners.nmap import NmapScanner
from app.scanners.nuclei import NucleiScanner
from app.scanners.subfinder import SubfinderScanner


class ScannerRegistry:
    """Process-wide scanner-class registry populated by concrete integrations."""

    _scanners: ClassVar[dict[str, type[BaseScanner]]] = {}

    @classmethod
    def register(cls, tool_name: str, scanner_class: type[BaseScanner]) -> None:
        cls._scanners[tool_name] = scanner_class

    @classmethod
    def get(cls, tool_name: str) -> type[BaseScanner]:
        try:
            return cls._scanners[tool_name]
        except KeyError as exc:
            raise KeyError(f"unknown scanner: {tool_name}") from exc


ScannerRegistry.register("subfinder", SubfinderScanner)
ScannerRegistry.register("nmap", NmapScanner)
ScannerRegistry.register("dirsearch", DirsearchScanner)
ScannerRegistry.register("nuclei", NucleiScanner)

__all__ = ["ScannerRegistry"]
