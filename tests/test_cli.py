"""End-to-end CLI tests: exit codes, formats, input routes."""

import base64
import json
from pathlib import Path

import pytest

from jwt_auditor.cli import main
from jwt_auditor.report import json_safe

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _example(name):
    return (EXAMPLES / name).read_text(encoding="utf-8").strip()


def test_audit_weak_secret_exits_1(capsys):
    assert main(["audit", _example("weak-secret.txt")]) == 1
    out = capsys.readouterr().out
    assert "weak-hmac-secret" in out


def test_audit_alg_none_exits_1():
    assert main(["audit", _example("alg-none.txt")]) == 1


def test_audit_healthy_token_exits_0(capsys):
    # Exit 0 under the default --fail-on (high): nothing at high/critical.
    # (The static example token may be expired by the time the test runs;
    # expiry is a low finding and must not change this verdict.)
    assert main(["audit", _example("healthy.txt")]) == 0
    assert "jwt-auditor report" in capsys.readouterr().out


def test_audit_json_format(capsys):
    assert main(["audit", "--format", "json", _example("weak-secret.txt")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["tool"] == "jwt-auditor"
    assert report["summary"]["critical"] >= 1
    assert report["token"]["alg"] == "HS256"


def test_audit_fail_on_threshold(capsys):
    # The weak-secret finding is critical, so it trips even --fail-on
    # critical; the healthy token has nothing at high or above, so it
    # passes the default threshold (checked in the test above).
    assert main(["audit", "--fail-on", "critical", _example("weak-secret.txt")]) == 1
    capsys.readouterr()
    assert main(["audit", "--fail-on", "info", _example("weak-secret.txt")]) == 1


def test_audit_malformed_token_exits_2(capsys):
    assert main(["audit", "not-a-jwt"]) == 2
    assert "malformed" in capsys.readouterr().err


def test_audit_from_file(tmp_path):
    path = tmp_path / "token.txt"
    path.write_text(_example("alg-none.txt"), encoding="utf-8")
    assert main(["audit", "--file", str(path)]) == 1


def test_decode_command(capsys):
    assert main(["decode", _example("healthy.txt")]) == 0
    decoded = json.loads(capsys.readouterr().out)
    assert decoded["header"]["alg"] == "HS256"
    assert decoded["payload"]["sub"] == "1234567890"


def test_audit_nan_exp_example_flags_non_finite_number(capsys):
    # exp is NaN, so the finding is high and the default --fail-on high
    # fails the run.
    assert main(["audit", "--format", "json", _example("nan-exp.txt")]) == 1
    report = json.loads(capsys.readouterr().out)
    hit = next(f for f in report["findings"]
               if f["check_id"] == "non-finite-json-number")
    assert hit["severity"] == "high"
    assert "exp = NaN" in hit["detail"]


def _reject_constant(name):
    raise ValueError("non-strict JSON constant in output: %s" % name)


def strict_loads(text):
    """json.loads that refuses NaN/Infinity, like RFC 8259 parsers do."""
    return json.loads(text, parse_constant=_reject_constant)


def _non_finite_token():
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    header = b'{"alg":"HS256","kid":NaN,"typ":-1e400}'
    payload = (b'{"sub":"1","iat":1700000000,"exp":Infinity,'
               b'"n":1e400,"deep":{"x":[-Infinity]},"s":"NaN"}')
    return ".".join([b64(header), b64(payload), b64(b"sig")])


def test_audit_json_output_is_strict_json(capsys, tmp_path):
    assert main(["audit", "--format", "json", _non_finite_token()]) == 1
    report = strict_loads(capsys.readouterr().out)
    assert report["token"]["kid"] == "NaN"
    assert report["token"]["typ"] == "-Infinity"
    out = tmp_path / "report.json"
    main(["audit", "--format", "json", "--output", str(out), _non_finite_token()])
    capsys.readouterr()
    assert strict_loads(out.read_text(encoding="utf-8"))["token"]["kid"] == "NaN"


def test_decode_output_is_strict_json(capsys):
    assert main(["decode", _non_finite_token()]) == 0
    decoded = strict_loads(capsys.readouterr().out)
    assert decoded["header"]["kid"] == "NaN"
    assert decoded["payload"]["exp"] == "Infinity"
    assert decoded["payload"]["n"] == "Infinity"
    assert decoded["payload"]["deep"] == {"x": ["-Infinity"]}
    assert decoded["payload"]["iat"] == 1700000000


def test_strict_loads_rejects_bare_constants():
    # Guard for the helper above: it must actually be strict.
    with pytest.raises(ValueError):
        strict_loads('{"exp": NaN}')


def _token_for(payload_text):
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    return ".".join([b64(b'{"alg":"HS256"}'), b64(payload_text.encode()),
                     b64(b"sig")])


def _skip_unless_json_nests(text, indent_dump=False):
    """Skip when this Python's own json module cannot handle the nesting
    (older json.loads and the pure-Python indent encoder recurse); that
    limit is outside jwt-auditor, which must not add one of its own."""
    try:
        data = json.loads(text)
        if indent_dump:
            json.dumps(data, indent=2)
    except RecursionError:
        pytest.skip("this Python's json module cannot nest this deep")


DEEP = 2000
DEEP_PAYLOADS = {
    "list": '{"a":' + "[" * DEEP + "1e400" + "]" * DEEP + "}",
    "object": '{"a":' + '{"b":' * DEEP + "1e400" + "}" * DEEP + "}",
    "list-and-nan-exp": '{"exp":NaN,"a":' + "[" * DEEP + "1e400" + "]" * DEEP + "}",
}


@pytest.mark.parametrize("name, expected_exit", [
    ("list", 0), ("object", 0), ("list-and-nan-exp", 1)])
def test_audit_deeply_nested_payload(capsys, name, expected_exit):
    # A nested non-finite value is medium (exit 0 under --fail-on high); a
    # top-level NaN exp makes it high (exit 1). Never a traceback.
    text = DEEP_PAYLOADS[name]
    _skip_unless_json_nests(text)
    assert main(["audit", "--format", "json", _token_for(text)]) == expected_exit
    report = strict_loads(capsys.readouterr().out)
    [hit] = [f for f in report["findings"]
             if f["check_id"] == "non-finite-json-number"]
    assert "more...]" in hit["detail"]


@pytest.mark.parametrize("name", ["list", "object"])
def test_decode_deeply_nested_payload(capsys, name):
    text = DEEP_PAYLOADS[name]
    _skip_unless_json_nests(text, indent_dump=True)
    assert main(["decode", _token_for(text)]) == 0
    value = strict_loads(capsys.readouterr().out)["payload"]["a"]
    for _ in range(DEEP):
        value = value[0] if name == "list" else value["b"]
    assert value == "Infinity"


def test_audit_deep_payload_with_many_values_keeps_output_small(capsys):
    text = ('{"a":' + '{"b":' * 5000 + "{"
            + ",".join('"k%d":NaN' % i for i in range(200)) + "}"
            + "}" * 5000 + "}")
    _skip_unless_json_nests(text)
    assert main(["audit", _token_for(text)]) == 0
    assert len(capsys.readouterr().out) < 20_000
    assert main(["audit", "--format", "json", _token_for(text)]) == 0
    assert len(capsys.readouterr().out) < 20_000


def test_json_safe_handles_deep_nesting():
    value = [float("inf"), {"n": float("nan")}]
    for _ in range(5000):
        value = {"x": [value, (1, -float("inf"))]}
    safe = json_safe(value)
    for _ in range(5000):
        assert safe["x"][1] == [1, "-Infinity"]
        safe = safe["x"][0]
    assert safe == ["Infinity", {"n": "NaN"}]
