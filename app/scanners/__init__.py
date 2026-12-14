"""Scanner abstraction and concrete-tool registry."""

from app.scanners.base import BaseScanner
from app.scanners.registry import ScannerRegistry

__all__ = ["BaseScanner", "ScannerRegistry"]
