"""Regression guard for the prohibition on unvalidated Pydantic model copies."""

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PRODUCTION_SRC = ROOT / "src" / "miku"


def _is_permitted_copy_call(node: ast.Call) -> bool:
    """True only for direct ``model_copy()`` or literal ``deep=True/False`` calls."""
    if node.args:
        return False
    if not node.keywords:
        return True
    if len(node.keywords) != 1:
        return False
    keyword = node.keywords[0]
    return (
        keyword.arg == "deep"
        and isinstance(keyword.value, ast.Constant)
        and type(keyword.value.value) is bool
    )


def prohibited_calls(source: str) -> list[tuple[int, str]]:
    """Return ``(line, rule)`` for validation-bypassing Pydantic attribute references.

    ``model_construct`` always bypasses validation, so every attribute reference is
    prohibited, including aliases, partials and references passed to other functions.
    ``model_copy`` is prohibited in the same way except when the attribute is the
    function object of one direct safe-copy call: no replacement ``update``, no
    dynamic keywords, and no arguments other than a literal ``deep=True`` or
    ``deep=False``. This conservative syntactic guard is not a Python sandbox:
    reflection or dynamically constructed attribute access can evade it.
    """
    tree = ast.parse(source)
    permitted_copy_references: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "model_copy"
            and _is_permitted_copy_call(node)
        ):
            permitted_copy_references.add(id(node.func))

    findings: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        if node.attr == "model_construct":
            findings.append((node.lineno, "model_construct"))
        elif node.attr == "model_copy" and id(node) not in permitted_copy_references:
            findings.append((node.lineno, "model_copy(update=...)"))
    return sorted(findings)


def production_violations(production_src: Path, root: Path) -> list[str]:
    """Return all prohibited references beneath a production source tree."""
    violations: list[str] = []
    for path in sorted(production_src.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for line, rule in prohibited_calls(source):
            violations.append(f"{path.relative_to(root).as_posix()}:{line}: {rule}")
    return violations


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("obj.model_copy(update={'x': 1})", [(1, "model_copy(update=...)")]),
        ("obj.model_copy(update=None)", [(1, "model_copy(update=...)")]),
        ("obj.model_construct(x=1)", [(1, "model_construct")]),
        ("fn = obj.model_copy", [(1, "model_copy(update=...)")]),
        (
            "fn = obj.model_copy\nfn(update={'x': 1})",
            [(1, "model_copy(update=...)")],
        ),
        (
            "from functools import partial\nfn = partial(obj.model_copy, update={'x': 1})",
            [(2, "model_copy(update=...)")],
        ),
        (
            "from functools import partial\nfn = partial(obj.model_construct, x=1)",
            [(2, "model_construct")],
        ),
        ("obj.model_copy(**{'update': {'x': 1}})", [(1, "model_copy(update=...)")]),
        ("register(obj.model_copy)", [(1, "model_copy(update=...)")]),
        ("register(obj.model_construct)", [(1, "model_construct")]),
        ("obj.model_construct", [(1, "model_construct")]),
    ],
)
def test_guard_rejects_prohibited_and_indirect_references(source, expected):
    assert prohibited_calls(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "obj.model_copy()",
        "obj.model_copy(deep=True)",
        "obj.model_copy(deep=False)",
        "# obj.model_copy(update={'x': 1})\n# obj.model_construct(x=1)",
        'text = "obj.model_copy(update={\'x\': 1})"\nother = "obj.model_construct(x=1)"',
        "obj.copy(update={'x': 1})",
    ],
)
def test_guard_allows_safe_copies_and_avoids_false_positives(source):
    assert prohibited_calls(source) == []


def test_tree_scan_reports_injected_prohibited_file(tmp_path):
    root = tmp_path
    production_src = root / "src" / "miku"
    production_src.mkdir(parents=True)
    (production_src / "bad.py").write_text(
        "fn = obj.model_copy\nfn(update={'x': 1})\n", encoding="utf-8"
    )
    assert production_violations(production_src, root) == [
        "src/miku/bad.py:1: model_copy(update=...)"
    ]


def test_tree_scan_allows_injected_safe_copy(tmp_path):
    root = tmp_path
    production_src = root / "src" / "miku"
    production_src.mkdir(parents=True)
    (production_src / "safe.py").write_text("copy = obj.model_copy(deep=True)\n", encoding="utf-8")
    assert production_violations(production_src, root) == []


def test_tree_scan_malformed_python_fails(tmp_path):
    root = tmp_path
    production_src = root / "src" / "miku"
    production_src.mkdir(parents=True)
    (production_src / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    with pytest.raises(SyntaxError):
        production_violations(production_src, root)


def test_production_source_does_not_bypass_model_validation():
    assert production_violations(PRODUCTION_SRC, ROOT) == []
