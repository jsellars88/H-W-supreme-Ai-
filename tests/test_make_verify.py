"""Checks for `make verify` and `python main.py verify --no-report`.

Each test copies the A.R.T. files into a temporary folder, runs both
scenarios there to produce fresh ledgers, and verifies them, so the
ledgers and report in the repository are never touched.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FILES = ["main.py", "white_swan_art.py", "governance_ledger.py", "hws_ledger.py", "Makefile"]
LEDGERS = ["art_tornado_ledger.json", "rescuechain_ledger.json"]


@pytest.fixture
def workdir(tmp_path):
    for name in FILES:
        shutil.copy(REPO / name, tmp_path / name)
    for op in ("tornado", "rescuechain"):
        subprocess.run(
            [sys.executable, "main.py", op, "--no-report"],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
    for ledger in LEDGERS:
        assert (tmp_path / ledger).exists()
    return tmp_path


def _tamper(path):
    doc = json.loads(path.read_text())
    doc["entries"][0]["payload"]["tampered"] = True
    path.write_text(json.dumps(doc, indent=2))


def _verify(cwd):
    return subprocess.run(
        [sys.executable, "main.py", "verify", "--no-report"],
        cwd=cwd,
        capture_output=True,
        text=True,
    )


def test_verify_passes_on_fresh_ledgers_without_writing_report(workdir):
    result = _verify(workdir)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.count("✓ PASS") == 2
    assert not (workdir / "OPERATIONS_REPORT.json").exists()


def test_verify_fails_on_tampered_ledger(workdir):
    _tamper(workdir / "rescuechain_ledger.json")
    result = _verify(workdir)
    assert result.returncode == 1
    assert "rescuechain_ledger.json: ✗ FAIL" in result.stdout


@pytest.mark.skipif(shutil.which("make") is None, reason="make not installed")
@pytest.mark.skipif(shutil.which("python") is None, reason="Makefile calls `python`")
def test_make_verify(workdir):
    ok = subprocess.run(["make", "verify"], cwd=workdir, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "✓ Verification complete" in ok.stdout

    _tamper(workdir / "art_tornado_ledger.json")
    bad = subprocess.run(["make", "verify"], cwd=workdir, capture_output=True, text=True)
    assert bad.returncode != 0
    assert "art_tornado_ledger.json: ✗ FAIL" in bad.stdout
