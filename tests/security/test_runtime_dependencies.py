"""Milestone 3.3: every third-party package imported by src/miku is a direct dependency."""

import ast
import re
import sys
import tomllib
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def declared_runtime_dependencies() -> set[str]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    names = set()
    for requirement in project["project"]["dependencies"]:
        match = _NAME.match(requirement)
        assert match is not None, requirement
        names.add(normalize(match.group(0)))
    return names


def imported_distributions() -> dict[str, set[str]]:
    """Map each third-party distribution imported by runtime source to its importers."""
    providers = metadata.packages_distributions()
    found: dict[str, set[str]] = {}
    for path in (ROOT / "src" / "miku").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules = [node.module]
            else:
                continue
            for module in modules:
                top = module.split(".")[0]
                if top == "miku" or top in sys.stdlib_module_names:
                    continue
                distributions = providers.get(top)
                assert distributions, f"{module} is provided by no installed distribution"
                for distribution in distributions:
                    found.setdefault(normalize(distribution), set()).add(path.name)
    return found


def test_every_runtime_import_is_declared_directly():
    imported = imported_distributions()
    missing = set(imported) - declared_runtime_dependencies()
    assert not missing, {name: sorted(imported[name]) for name in missing}


def test_audited_transitive_imports_are_declared():
    declared = declared_runtime_dependencies()
    assert {"anyio", "starlette", "uvicorn", "httpx2", "mcp", "pydantic", "cedarpy"} <= declared


def test_lockfile_records_the_direct_dependencies():
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    (miku,) = [package for package in lock["package"] if package["name"] == "miku-gateway"]
    locked = {normalize(requirement["name"]) for requirement in miku["metadata"]["requires-dist"]}
    assert locked == declared_runtime_dependencies()
