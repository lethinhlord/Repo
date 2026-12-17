"""A03 regression on synthetic labelled records: measurement only, never lab evidence."""

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("sklearn")
pytest.importorskip("xgboost")

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def harness():
    spec = importlib.util.spec_from_file_location(
        "evaluate_synthetic", ROOT / "docs/reliability-eval/evaluate_synthetic.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_benign_console_logon_pair_is_flagged_outside_development_support(harness):
    """Two 4624 type 2 within a second (A03) extrapolate attempt_rate; OOD must catch it."""
    rows = [
        r for r in harness.account_rows(3, "regression")
        if r["scenario"].startswith(("B01", "B02"))
    ]
    assert rows and all(r["label"] == 0 for r in rows)
    for row in rows:
        assert row["features"]["failed_login_count"] == 0
        assert row["features"]["attempt_rate_per_minute"] >= 60
        assert "attempt_rate_per_minute" in row["ood_enrolled"]


def test_training_like_cases_stay_inside_support(harness):
    rows = [r for r in harness.account_rows(3, "regression") if r["scenario"].startswith("B05")]
    assert rows and all(not r["ood_enrolled"] and r["alert"] == 0 for r in rows)
