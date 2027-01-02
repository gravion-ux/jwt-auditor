"""Pin the report contract: risk score, finding order and exit codes."""

import json

import pytest
from test_checks import NOW, healthy_payload, mint

from jwt_auditor.checks import audit_token
from jwt_auditor.cli import main
from jwt_auditor.decode import decode_token
from jwt_auditor.report import build_report

STRONG_KEY = b"k" * 40


def _clean():
    return mint({"alg": "HS256"}, healthy_payload(), key=STRONG_KEY)


def _single_medium():
    header = {"alg": "HS256", "kid": "../../dev/null"}
    return mint(header, healthy_payload(), key=STRONG_KEY)


def _critical():
    return mint({"alg": "HS256"}, healthy_payload(), key=b"secret")


def _medium_and_critical():
    header = {"alg": "HS256", "kid": "../../dev/null"}
    return mint(header, healthy_payload(), key=b"secret")


CASES = [
    pytest.param(_clean(), [], 0, "clean", 0, id="clean"),
    pytest.param(_single_medium(), ["medium"], 7, "low", 0, id="single-medium"),
    pytest.param(_critical(), ["critical"], 25, "moderate", 1, id="critical"),
]


@pytest.fixture(autouse=True)
def fixed_now(monkeypatch):
    monkeypatch.setattr("jwt_auditor.checks.time.time", lambda: NOW)


@pytest.mark.parametrize(("token", "severities", "score", "grade", "exit_code"), CASES)
def test_score_grade_and_exit_code(token, severities, score, grade, exit_code, capsys):
    assert main(["audit", token, "--format", "json"]) == exit_code
    report = json.loads(capsys.readouterr().out)
    assert [f["severity"] for f in report["findings"]] == severities
    assert report["risk_score"] == score
    assert report["grade"] == grade


@pytest.mark.parametrize(("fail_on", "exit_code"), [("medium", 1), ("high", 0)])
def test_fail_on_moves_the_exit_code_of_a_medium_finding(fail_on, exit_code):
    assert main(["audit", _single_medium(), "--fail-on", fail_on]) == exit_code


def test_usage_error_exits_2():
    with pytest.raises(SystemExit) as excinfo:
        main(["audit"])
    assert excinfo.value.code == 2


def test_most_severe_finding_comes_first():
    token = decode_token(_medium_and_critical())
    findings = sorted(audit_token(token, now=NOW), key=lambda f: f.severity, reverse=True)
    assert [f.severity for f in findings] == ["medium", "critical"]
    report = build_report(token, findings)
    assert [f["severity"] for f in report["findings"]] == ["critical", "medium"]
    assert report["risk_score"] == 32
