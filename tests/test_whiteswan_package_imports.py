"""The whiteswan package must load the v3.5 kernel on its own.

pyproject.toml ships only ``whiteswan*``, so an installed copy of the package
has none of the repository's top-level modules (kernel_v34.py, app_v35.py,
...). These tests copy the package to an empty folder, the same files a wheel
holds, and import it from there, so a stray top-level import fails here
instead of only after ``pip install``.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = REPO_ROOT / "whiteswan"

# Third-party modules the package may import: the dependencies declared in
# pyproject.toml, plus pydantic, which fastapi brings with it.
DECLARED_DEPENDENCIES = {"fastapi", "pydantic", "nacl", "uvicorn", "httpx"}


def _run_from_installed_copy(tmp_path: Path, code: str) -> subprocess.CompletedProcess:
    """Run ``code`` with only a copy of the whiteswan package importable."""
    site = tmp_path / "site"
    shutil.copytree(PACKAGE_DIR, site / "whiteswan", ignore=shutil.ignore_patterns("__pycache__"))
    workdir = tmp_path / "work"
    workdir.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = str(site)
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_installed_package_loads_v35_kernel(tmp_path):
    code = """
import sys
from whiteswan import kernel_v35, whiteswan_governance_kernel_v3_4

assert kernel_v35.k34 is whiteswan_governance_kernel_v3_4
assert "kernel_v34" not in sys.modules, "kernel_v35 imported a top-level module"

kernel = kernel_v35.WhiteSwanKernel35(db_file=":memory:", key_file="ws35.key")
try:
    checks = kernel.check_invariants()
    assert checks["all_invariants_hold"], checks
    assert kernel.full_health()["schema"] == kernel_v35.SCHEMA_VERSION
finally:
    kernel.close()
print("OK")
"""
    result = _run_from_installed_copy(tmp_path, code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("OK")


def test_installed_package_loads_v35_api(tmp_path):
    pytest.importorskip("fastapi")
    code = """
import sys
from whiteswan import kernel_v35, whiteswan_api_v35

assert whiteswan_api_v35.k35 is kernel_v35
assert "kernel_v34" not in sys.modules, "the API imported a top-level module"
assert whiteswan_api_v35.app.title
print("OK")
"""
    result = _run_from_installed_copy(tmp_path, code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("OK")


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


@pytest.mark.parametrize("module_path", sorted(PACKAGE_DIR.glob("*.py")), ids=lambda p: p.name)
def test_package_modules_import_only_package_stdlib_or_dependencies(module_path):
    allowed = set(sys.stdlib_module_names) | DECLARED_DEPENDENCIES | {"whiteswan", "__future__"}
    stray = sorted(_top_level_imports(module_path) - allowed)
    assert not stray, (
        f"{module_path.name} imports {stray}, which the installed package does not ship"
    )


def test_root_kernel_v34_shim_still_reexports_the_package_kernel():
    """``import kernel_v34`` from the repo root keeps working for old callers."""
    spec = importlib.util.spec_from_file_location("kernel_v34_shim", REPO_ROOT / "kernel_v34.py")
    shim = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shim)
    from whiteswan import whiteswan_governance_kernel_v3_4 as k34

    assert shim.Governor is k34.Governor
    assert shim._json_canon is k34._json_canon
