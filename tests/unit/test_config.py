"""Stdlib-only scaffold contract checks for approved Phase 1 row 1.1."""

from __future__ import annotations

import ast
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = ROOT / "pyproject.toml"
ENV_EXAMPLE = ROOT / ".env.example"
GITIGNORE = ROOT / ".gitignore"
CONFIG = ROOT / "app" / "config.py"
MAIN = ROOT / "app" / "main.py"

# Exact SPEC.md Tech Stack constraints (SPEC.md:18-23), one entry per required dependency.
EXPECTED_DEPENDENCIES = {
    "fastapi>=0.115,<1.0",
    "uvicorn[standard]>=0.32",
    "jinja2>=3.1",
    "python-multipart>=0.0.12",
    "sse-starlette>=2.1",
    "sqlalchemy[asyncio]>=2.0",
    "asyncpg>=0.30",
    "alembic>=1.14",
    "pydantic>=2.9",
    "pydantic-settings>=2.6",
    "httpx>=0.28",
    "pandas>=2.2",
    "numpy>=2.1",
    "matplotlib>=3.9",
    "pytest>=8.3",
    "pytest-asyncio>=0.24",
    "ruff>=0.8",
    "mypy>=1.13",
}

# Row 1.1 contract: every Settings field with its pinned default.
EXPECTED_SETTINGS = {
    "DATABASE_URL": "postgresql+asyncpg://recon:recon@db:5432/recon",
    "TEST_DATABASE_URL": "postgresql+asyncpg://recon:recon@db:5432/recon_test",
    "WORDLISTS_DIR": "/opt/wordlists",
    "NUCLEI_TEMPLATES_DIR": "/opt/nuclei-templates",
    "CHARTS_DIR": "/var/lib/recon/charts",
    "BATCH_COMMIT_MS": 250,
    "FINDINGS_PAGE_SIZE": 50,
    "CHART_THROTTLE_SECONDS": 2.0,
    "CHART_THROTTLE_FINDINGS": 10,
    "STOP_GRACE_SECONDS": 5.0,
    "MAX_PARALLEL_STEPS": 4,
    "STREAM_READER_LIMIT": 1048576,
    "LOG_LEVEL": "INFO",
}

REQUIRED_RUFF_RULES = {"E", "W", "F", "I", "UP", "B", "ASYNC", "RUF", "N", "PTH"}


def _default_value(node: ast.expr | None) -> object:
    """Extract a literal Settings default, including Path("...") and negative numbers."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "Path"
        and node.args
    ):
        return _default_value(node.args[0])
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        operand = _default_value(node.operand)
        if isinstance(operand, (int, float)):
            return -operand
    return None


class ScaffoldContractTests(unittest.TestCase):
    """Assert the row 1.1 scaffold from source, with no third-party imports."""

    @classmethod
    def setUpClass(cls) -> None:
        with PYPROJECT.open("rb") as handle:
            cls.pyproject = tomllib.load(handle)
        cls.config_tree = ast.parse(CONFIG.read_text(encoding="utf-8"), filename=str(CONFIG))
        cls.main_tree = ast.parse(MAIN.read_text(encoding="utf-8"), filename=str(MAIN))
        cls.env_values: dict[str, str] = {}
        for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key, separator, value = stripped.partition("=")
            if not separator:
                raise ValueError(f"Malformed .env.example line: {line!r}")
            cls.env_values[key.strip()] = value.strip()

    def test_pyproject_pins_every_spec_dependency(self) -> None:
        deps = self.pyproject["project"]["dependencies"]
        self.assertEqual(set(deps), EXPECTED_DEPENDENCIES, "SPEC dependency pins changed")
        self.assertEqual(len(deps), len(EXPECTED_DEPENDENCIES), "duplicate dependency entry")

    def test_strict_ruff_configuration(self) -> None:
        ruff = self.pyproject["tool"]["ruff"]
        self.assertEqual(ruff["target-version"], "py312")
        self.assertLessEqual(ruff["line-length"], 100)
        lint = ruff["lint"]
        self.assertEqual(lint["ignore"], [], "ruff must not suppress any rules")
        self.assertTrue(
            REQUIRED_RUFF_RULES.issubset(set(lint["select"])),
            "strict ruff rule families missing",
        )
        self.assertIn("app", lint["isort"]["known-first-party"])

    def test_strict_mypy_configuration(self) -> None:
        mypy = self.pyproject["tool"]["mypy"]
        self.assertIs(mypy["strict"], True)
        self.assertIs(mypy["warn_unreachable"], True)
        self.assertEqual(mypy["python_version"], "3.12")

    def test_pytest_asyncio_auto_mode(self) -> None:
        ini = self.pyproject["tool"]["pytest"]["ini_options"]
        self.assertEqual(ini["asyncio_mode"], "auto")
        self.assertIs(ini["xfail_strict"], True)

    def test_settings_defines_every_required_field_with_defaults(self) -> None:
        imports = {
            alias.name
            for node in ast.walk(self.config_tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        self.assertIn("BaseSettings", imports)
        self.assertIn("SettingsConfigDict", imports)
        fields: dict[str, object] = {}
        for node in ast.walk(self.config_tree):
            if isinstance(node, ast.ClassDef) and node.name == "Settings":
                for statement in node.body:
                    if isinstance(statement, ast.AnnAssign) and isinstance(
                        statement.target, ast.Name
                    ):
                        fields[statement.target.id] = _default_value(statement.value)
        self.assertEqual(set(fields), set(EXPECTED_SETTINGS), "Settings fields changed")
        self.assertEqual(fields, EXPECTED_SETTINGS, "Settings defaults changed")
        self.assertTrue(str(EXPECTED_SETTINGS["TEST_DATABASE_URL"]).endswith("_test"))
        functions = {
            node.name
            for node in ast.walk(self.config_tree)
            if isinstance(node, ast.FunctionDef)
        }
        self.assertIn("get_settings", functions)

    def test_env_example_documents_every_settings_key(self) -> None:
        self.assertEqual(set(self.env_values), set(EXPECTED_SETTINGS), "env keys changed")
        for key, expected in EXPECTED_SETTINGS.items():
            self.assertEqual(self.env_values[key], str(expected), f"{key} value mismatch")
        self.assertTrue(self.env_values["TEST_DATABASE_URL"].endswith("_test"))
        self.assertNotEqual(
            self.env_values["TEST_DATABASE_URL"], self.env_values["DATABASE_URL"]
        )

    def test_main_exposes_create_app_and_health(self) -> None:
        functions = [
            node
            for node in ast.walk(self.main_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        create_app = [func for func in functions if func.name == "create_app"]
        self.assertEqual(len(create_app), 1, "create_app() missing")
        self.assertEqual(ast.unparse(create_app[0].returns), "FastAPI")
        apps = [
            node
            for node in self.main_tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "app" for target in node.targets)
        ]
        self.assertEqual(len(apps), 1, "module-level app missing")
        self.assertEqual(ast.unparse(apps[0].value), "create_app()")
        health_routes = [
            func
            for func in functions
            if any(
                isinstance(decorator, ast.Call)
                and isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr == "get"
                and decorator.args
                and isinstance(decorator.args[0], ast.Constant)
                and decorator.args[0].value == "/health"
                for decorator in func.decorator_list
            )
        ]
        self.assertEqual(len(health_routes), 1, "GET /health route missing")
        returns = [
            node.value for node in ast.walk(health_routes[0]) if isinstance(node, ast.Return)
        ]
        self.assertEqual(len(returns), 1)
        self.assertEqual(ast.literal_eval(returns[0]), {"status": "ok"})

    def test_ui_files_match_approved_phase3_frontend(self) -> None:
        """Phase 3 owns real UI trees while backend code adds no generated artifacts."""
        expected = {
            "app/templates": {
                "base.html",
                "components/project_record_form.html",
                "components/reporting.html",
                "components/template_form.html",
                "pages/dashboard.html",
                "pages/project_detail.html",
                "pages/projects.html",
                "pages/task_detail.html",
                "pages/templates.html",
                "partials/charts_panel.html",
                "partials/findings_table.html",
                "partials/task_controls.html",
            },
            "app/static": {
                "css/app.css",
                "favicon.svg",
                "js/project-records.js",
                "js/reporting.js",
                "js/task-live.js",
                "js/template-forms.js",
                "js/theme.js",
                "vendor/HTMX-LICENSE",
                "vendor/README.md",
                "vendor/htmx-2.0.4.min.js",
            },
        }
        for relative, expected_files in expected.items():
            directory = ROOT / relative
            actual_files = {
                path.relative_to(directory).as_posix()
                for path in directory.rglob("*")
                if path.is_file()
            }
            self.assertEqual(actual_files, expected_files, f"unexpected UI files under {relative}")

    def test_gitignore_excludes_local_env_and_keeps_example(self) -> None:
        patterns = {
            line.strip()
            for line in GITIGNORE.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        self.assertIn(".env", patterns)
        self.assertIn("!.env.example", patterns)
        self.assertIn("__pycache__/", patterns)


if __name__ == "__main__":
    unittest.main()
