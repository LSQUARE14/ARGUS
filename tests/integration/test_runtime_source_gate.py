"""Source gate: application code contains no mock imports or dry-run branches."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
APP_ROOT = ROOT / "app"

_TEXT_MARKERS = (
    ("mock-marker", re.compile(r"(?i)(?<![a-z0-9])mock(?:[-_ ]?mode)?(?![a-z0-9])")),
    (
        "dry-run-marker",
        re.compile(r"(?i)(?<![a-z0-9])dry(?:[-_ ]?run)?(?:[-_ ]?mode)?(?![a-z0-9])"),
    ),
)
_IDENTIFIER_TOKEN_PATTERN = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|[A-Z]+|\d+")
_MOCK_TOKENS = frozenset({"mock", "mockmode"})
_DRY_RUN_TOKENS = frozenset({"dry", "dryrun", "dryrunmode"})


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    code: str
    message: str


def _is_mock_module(module: str | None) -> bool:
    if not module:
        return False
    return module == "mock" or module.startswith("mock.") or _is_unittest_mock(module)


def _is_unittest_mock(module: str) -> bool:
    return module == "unittest.mock" or module.startswith("unittest.mock.")


def _import_violations(tree: ast.AST, relative: str) -> list[Violation]:
    violations: list[Violation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            violations.extend(
                Violation(
                    relative,
                    node.lineno,
                    "mock-import",
                    f"forbidden mock import {alias.name!r}",
                )
                for alias in node.names
                if _is_mock_module(alias.name)
            )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if _is_mock_module(module):
                violations.append(
                    Violation(
                        relative,
                        node.lineno,
                        "mock-import",
                        f"forbidden mock import from {module!r}",
                    )
                )
            elif module == "unittest" and any(alias.name == "mock" for alias in node.names):
                violations.append(
                    Violation(
                        relative,
                        node.lineno,
                        "mock-import",
                        "forbidden mock import from 'unittest'",
                    )
                )
    return violations


def _iter_identifiers(tree: ast.AST) -> list[tuple[str, int]]:
    identifiers: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            identifiers.append((node.id, node.lineno))
        elif isinstance(node, ast.Attribute):
            identifiers.append((node.attr, node.lineno))
        elif isinstance(node, ast.arg):
            identifiers.append((node.arg, node.lineno))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            identifiers.append((node.name, node.lineno))
        elif isinstance(node, ast.keyword) and node.arg is not None:
            identifiers.append((node.arg, node.lineno))
    return identifiers


def _identifier_violations(tree: ast.AST, relative: str) -> list[Violation]:
    violations: list[Violation] = []
    for identifier, line in _iter_identifiers(tree):
        tokens = [token.lower() for token in _IDENTIFIER_TOKEN_PATTERN.findall(identifier)]
        violations.extend(
            Violation(
                relative,
                line,
                "mock-identifier",
                f"forbidden identifier token {token!r} in {identifier!r}",
            )
            for token in tokens
            if token in _MOCK_TOKENS
        )
        violations.extend(
            Violation(
                relative,
                line,
                "dry-run-identifier",
                f"forbidden identifier token {token!r} in {identifier!r}",
            )
            for token in tokens
            if token in _DRY_RUN_TOKENS
        )
    return violations


def _marker_violations(source: str, tree: ast.AST, relative: str) -> list[Violation]:
    violations: list[Violation] = []
    for code, pattern in _TEXT_MARKERS:
        for match in pattern.finditer(source):
            line = source.count("\n", 0, match.start()) + 1
            violations.append(
                Violation(
                    relative,
                    line,
                    code,
                    f"forbidden marker {match.group(0)!r}",
                )
            )
    violations.extend(_identifier_violations(tree, relative))
    return violations


def _dedupe(violations: list[Violation]) -> list[Violation]:
    seen: set[tuple[str, int, str]] = set()
    unique: list[Violation] = []
    for violation in violations:
        key = (violation.path, violation.line, violation.code)
        if key not in seen:
            seen.add(key)
            unique.append(violation)
    return unique


def scan_file(path: Path, root: Path) -> list[Violation]:
    relative = path.relative_to(root).as_posix()
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=relative)
    violations = _import_violations(tree, relative) + _marker_violations(source, tree, relative)
    return _dedupe(violations)


def scan_tree(root: Path) -> list[Violation]:
    violations: list[Violation] = []
    for path in sorted(root.rglob("*.py")):
        if path.is_file():
            violations.extend(scan_file(path, root))
    return sorted(violations, key=lambda item: (item.path, item.line, item.code))


def _format(violations: list[Violation]) -> str:
    return "\n".join(f"{item.path}:{item.line}: {item.code}: {item.message}" for item in violations)


def test_runtime_source_gate_passes_for_application_sources() -> None:
    scanned = sorted(APP_ROOT.rglob("*.py"))
    assert scanned, "expected application Python sources to scan"
    violations = scan_tree(APP_ROOT)
    assert violations == [], _format(violations)


@pytest.mark.parametrize(
    ("source", "expected_code"),
    [
        ("import mock\n", "mock-import"),
        ("from unittest import mock\n", "mock-import"),
        ("from unittest.mock import patch\n", "mock-import"),
        (
            "def scan(*, dry_run: bool):\n    if dry_run:\n        return []\n    return [1]\n",
            "dry-run-marker",
        ),
        (
            'def scan(mode):\n    if mode == "dry-run":\n        return []\n    return [1]\n',
            "dry-run-marker",
        ),
        (
            'def scan(mode):\n    if mode == "mock":\n        return []\n    return [1]\n',
            "mock-marker",
        ),
        (
            "def scan(mode):\n    return [] if mode == 'mock_mode' else [1]\n",
            "mock-marker",
        ),
        ('MODE = "mockmode"\n', "mock-marker"),
        ('MODE = "dryrunmode"\n', "dry-run-marker"),
        ("class MockScanner:\n    pass\n", "mock-identifier"),
    ],
)
def test_source_gate_rejects_planted_violation(
    tmp_path: Path,
    source: str,
    expected_code: str,
) -> None:
    app_root = tmp_path / "app"
    app_root.mkdir()
    (app_root / "planted.py").write_text(source, encoding="utf-8")
    violations = scan_tree(app_root)
    assert violations, f"source gate missed planted violation: {source!r}"
    assert any(
        violation.path == "planted.py" and violation.code == expected_code
        for violation in violations
    ), _format(violations)


def test_source_gate_accepts_clean_source_and_ignores_non_python_files(tmp_path: Path) -> None:
    app_root = tmp_path / "app"
    nested = app_root / "scanners"
    nested.mkdir(parents=True)
    (app_root / "clean.py").write_text(
        "def scan(targets):\n    return list(targets)\n", encoding="utf-8"
    )
    (nested / "also_clean.py").write_text("VALUE = 1\n", encoding="utf-8")
    (app_root / "words.py").write_text(
        "def wash(laundry, drying, hammock):\n    return laundry, drying, hammock\n",
        encoding="utf-8",
    )
    (app_root / "notes.txt").write_text("dry_run mock\n", encoding="utf-8")
    assert scan_tree(app_root) == []


def test_source_gate_recursively_reports_nested_planted_file(tmp_path: Path) -> None:
    app_root = tmp_path / "app"
    nested = app_root / "scanners"
    nested.mkdir(parents=True)
    (nested / "bad.py").write_text("def execute(use_mock_mode):\n    return []\n", encoding="utf-8")
    violations = scan_tree(app_root)
    assert {(violation.path, violation.code) for violation in violations} >= {
        ("scanners/bad.py", "mock-marker")
    }
