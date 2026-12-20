"""Tests for every audit check family."""

import base64
import hashlib
import hmac
import json

from jwt_auditor.checks import audit_token
from jwt_auditor.decode import Token, _SegmentScanner, decode_token
from jwt_auditor.report import build_report, render_json, render_markdown

NOW = 1_800_000_000  # fixed "now" so lifetime checks are deterministic


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def mint(header, payload, key=None, digest=hashlib.sha256):
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(json.dumps(payload, separators=(",", ":")).encode())
    if key is None:
        return f"{h}.{p}."
    sig = hmac.new(key, f"{h}.{p}".encode(), digest).digest()
    return f"{h}.{p}.{b64(sig)}"


def ids(findings):
    return {f.check_id for f in findings}


def healthy_payload(**overrides):
    payload = {"sub": "1", "iat": NOW - 60, "exp": NOW + 3600}
    payload.update(overrides)
    return payload


def test_alg_none_is_critical():
    token = decode_token(mint({"alg": "none"}, healthy_payload()))
    findings = audit_token(token, now=NOW)
    assert "alg-none" in ids(findings)
    assert next(f for f in findings if f.check_id == "alg-none").severity == "critical"


def test_empty_signature_with_real_alg_is_high():
    token = decode_token(mint({"alg": "RS256"}, healthy_payload()))
    assert "empty-signature" in ids(audit_token(token, now=NOW))


def test_missing_alg_is_high():
    token = decode_token(mint({"typ": "JWT"}, healthy_payload(), key=b"x" * 40))
    assert "alg-missing" in ids(audit_token(token, now=NOW))


def test_weak_secret_dictionary_hit_is_critical():
    token = decode_token(mint({"alg": "HS256"}, healthy_payload(), key=b"secret"))
    findings = audit_token(token, now=NOW)
    hit = next(f for f in findings if f.check_id == "weak-hmac-secret")
    assert hit.severity == "critical"
    assert "'secret'" in hit.detail


def test_weak_secret_keyboard_cat_is_cracked():
    token = decode_token(mint({"alg": "HS256"}, healthy_payload(), key=b"keyboard cat"))
    findings = audit_token(token, now=NOW)
    hit = next(f for f in findings if f.check_id == "weak-hmac-secret")
    assert hit.severity == "critical"
    assert "'keyboard cat'" in hit.detail


def test_weak_secret_your_jwt_secret_key_is_cracked():
    token = decode_token(mint({"alg": "HS256"}, healthy_payload(), key=b"your_jwt_secret_key"))
    findings = audit_token(token, now=NOW)
    hit = next(f for f in findings if f.check_id == "weak-hmac-secret")
    assert hit.severity == "critical"
    assert "'your_jwt_secret_key'" in hit.detail


def test_long_random_secret_is_not_cracked():
    token = decode_token(mint(
        {"alg": "HS256"}, healthy_payload(),
        key=b"7d9e2a4c-1b5f-48a3-9c6d-2e8f0a1b3c5d"))
    assert "weak-hmac-secret" not in ids(audit_token(token, now=NOW))


def test_strong_secret_is_not_cracked():
    token = decode_token(mint(
        {"alg": "HS256"}, healthy_payload(),
        key=b"9f2c7a41-b8d3-4e6f-a1c5-77d209e83b4f"))
    assert "weak-hmac-secret" not in ids(audit_token(token, now=NOW))


def test_wordlist_secret_is_cracked():
    token = decode_token(mint(
        {"alg": "HS256"}, healthy_payload(), key=b"corp-signing-2024"))
    findings = audit_token(token, extra_secrets=["corp-signing-2024"], now=NOW)
    assert "weak-hmac-secret" in ids(findings)


def test_asymmetric_alg_is_not_dictionary_attacked():
    token = decode_token(mint({"alg": "RS256"}, healthy_payload(), key=b"secret"))
    assert "weak-hmac-secret" not in ids(audit_token(token, now=NOW))


def test_embedded_key_params_flagged():
    token = decode_token(mint(
        {"alg": "RS256", "jku": "https://evil.example/keys.json"},
        healthy_payload(), key=b"x" * 40))
    assert "embedded-key-material" in ids(audit_token(token, now=NOW))


def test_kid_injection_pattern_flagged():
    token = decode_token(mint(
        {"alg": "HS256", "kid": "../../dev/null"},
        healthy_payload(), key=b"x" * 40))
    assert "kid-injection-pattern" in ids(audit_token(token, now=NOW))


def test_duplicate_keys_flagged():
    header = b64(b'{"alg":"HS256","alg":"HS256"}')
    payload = b64(json.dumps(healthy_payload()).encode())
    token = decode_token(f"{header}.{payload}.{b64(b'sig')}")
    assert "duplicate-json-keys" in ids(audit_token(token, now=NOW))


def test_missing_expiry_flagged():
    payload = healthy_payload()
    del payload["exp"]
    token = decode_token(mint({"alg": "HS256"}, payload, key=b"x" * 40))
    assert "missing-expiry" in ids(audit_token(token, now=NOW))


def test_expired_token_flagged_low():
    token = decode_token(mint(
        {"alg": "HS256"}, healthy_payload(exp=NOW - 10, iat=NOW - 4000),
        key=b"x" * 40))
    findings = audit_token(token, now=NOW)
    hit = next(f for f in findings if f.check_id == "token-expired")
    assert hit.severity == "low"


def test_long_lived_token_flagged():
    token = decode_token(mint(
        {"alg": "HS256"},
        healthy_payload(exp=NOW + 90 * 86400),
        key=b"x" * 40))
    assert "long-lived-token" in ids(audit_token(token, now=NOW))


def test_sensitive_claims_flagged():
    token = decode_token(mint(
        {"alg": "HS256"}, healthy_payload(password="hunter2"), key=b"x" * 40))
    assert "sensitive-claims" in ids(audit_token(token, now=NOW))


def test_sensitive_claim_substrings_are_not_flagged():
    """A claim that merely contains a sensitive fragment is not sensitive."""
    for claim in ("shipping_address", "assignment_count", "secretary_name"):
        token = decode_token(mint(
            {"alg": "HS256"}, healthy_payload(**{claim: "x"}), key=b"x" * 40))
        assert "sensitive-claims" not in ids(audit_token(token, now=NOW)), claim


def test_sensitive_claim_compounds_are_still_flagged():
    """A compound claim name still matches when it is a real sensitive name."""
    for claim in ("user_pin", "pin_code", "user_social_security_number"):
        token = decode_token(mint(
            {"alg": "HS256"}, healthy_payload(**{claim: "x"}), key=b"x" * 40))
        assert "sensitive-claims" in ids(audit_token(token, now=NOW)), claim


def test_healthy_token_has_no_findings():
    token = decode_token(mint(
        {"alg": "HS256", "typ": "JWT", "kid": "2026-key-1"},
        healthy_payload(), key=b"x" * 40))
    assert audit_token(token, now=NOW) == []

def test_missing_iat_flagged():
    payload = healthy_payload()
    del payload["iat"]
    token = decode_token(mint({"alg": "HS256"}, payload, key=b"x" * 40))
    findings = audit_token(token, now=NOW)
    assert ids(findings) == {"missing-issued-at"}
    hit = next(f for f in findings if f.check_id == "missing-issued-at")
    assert hit.severity == "low"


def test_missing_iat_keeps_token_low_risk():
    from jwt_auditor.report import grade, risk_score

    payload = healthy_payload()
    del payload["iat"]
    token = decode_token(mint({"alg": "HS256"}, payload, key=b"x" * 40))
    findings = audit_token(token, now=NOW)
    assert risk_score(findings) == 3
    assert grade(risk_score(findings)) == "low"


def test_healthy_token_with_iat_has_no_missing_iat_finding():
    token = decode_token(mint({"alg": "HS256"}, healthy_payload(), key=b"x" * 40))
    findings = audit_token(token, now=NOW)
    assert "missing-issued-at" not in ids(findings)


def mint_raw(header_json, payload_json, key=b"x" * 40):
    """Like mint(), but from JSON text, for numbers json.dumps cannot
    write (1e400 overflows a double; json.dumps would print Infinity)."""
    h = b64(header_json.encode())
    p = b64(payload_json.encode())
    sig = hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64(sig)}"


def non_finite_hits(token):
    return [f for f in audit_token(token, now=NOW)
            if f.check_id == "non-finite-json-number"]


def test_nan_and_infinity_in_payload_flagged_with_claim_names():
    token = decode_token(mint(
        {"alg": "HS256"},
        healthy_payload(score=float("inf"), floor=float("-inf"), ratio=float("nan")),
        key=b"x" * 40))
    [hit] = non_finite_hits(token)
    assert hit.severity == "medium"
    assert "payload" in hit.title
    assert "score = Infinity, floor = -Infinity, ratio = NaN" in hit.detail


def test_nan_exp_is_high():
    # NaN exp: every comparison is false, so check_lifetime raises nothing
    # and verifiers may never expire the token. Must trip --fail-on high.
    token = decode_token(mint(
        {"alg": "HS256"}, healthy_payload(exp=float("nan")), key=b"x" * 40))
    findings = audit_token(token, now=NOW)
    [hit] = [f for f in findings if f.check_id == "non-finite-json-number"]
    assert hit.severity == "high"
    assert "exp = NaN" in hit.detail
    assert "Time claim(s) exp are non-finite" in hit.detail
    assert not {"token-expired", "long-lived-token"} & ids(findings)


def test_non_finite_nbf_and_iat_are_high():
    token = decode_token(mint(
        {"alg": "HS256"},
        healthy_payload(nbf=float("-inf"), iat=float("inf")), key=b"x" * 40))
    [hit] = non_finite_hits(token)
    assert hit.severity == "high"
    assert "Time claim(s) iat, nbf are non-finite" in hit.detail


def test_overflowing_exp_literal_is_high():
    token = decode_token(mint_raw(
        '{"alg":"HS256"}', '{"sub":"1","iat":%d,"exp":1e400}' % (NOW - 60)))
    [hit] = non_finite_hits(token)
    assert hit.severity == "high"
    assert "exp = Infinity" in hit.detail


def test_overflowing_literals_in_header_and_payload_flagged():
    token = decode_token(mint_raw(
        '{"alg":"HS256","ver":-1e400}',
        '{"sub":"1","iat":%d,"exp":%d,"big":1e400}' % (NOW - 60, NOW + 3600)))
    hits = {f.title: f for f in non_finite_hits(token)}
    header = hits["NaN/Infinity value in the token header"]
    payload = hits["NaN/Infinity value in the token payload"]
    assert "ver = -Infinity" in header.detail
    assert "big = Infinity" in payload.detail
    assert header.severity == payload.severity == "medium"


def test_nested_non_finite_values_are_named_and_stay_medium():
    # Only top-level exp/nbf/iat are time claims; a nested "exp" is data.
    token = decode_token(mint_raw(
        '{"alg":"HS256"}',
        '{"sub":"1","iat":%d,"exp":%d,"ctx":{"exp":NaN,"lim":[1,1e400]}}'
        % (NOW - 60, NOW + 3600)))
    [hit] = non_finite_hits(token)
    assert hit.severity == "medium"
    assert "ctx.exp = NaN, ctx.lim[1] = Infinity" in hit.detail


def test_time_claim_names_in_header_are_not_escalated():
    token = decode_token(mint(
        {"alg": "HS256", "exp": float("nan")}, healthy_payload(), key=b"x" * 40))
    [hit] = non_finite_hits(token)
    assert "header" in hit.title
    assert hit.severity == "medium"


def test_infinity_in_header_flagged():
    token = decode_token(mint(
        {"alg": "HS256", "ver": float("inf")}, healthy_payload(), key=b"x" * 40))
    hits = non_finite_hits(token)
    assert len(hits) == 1
    assert "header" in hits[0].title
    assert "ver = Infinity" in hits[0].detail


def test_nan_and_infinity_inside_strings_are_not_flagged():
    """Only bare JSON constants count; the same words as string values,
    keys or substrings are ordinary text."""
    token = decode_token(mint(
        {"alg": "HS256", "kid": "Infinity"},
        healthy_payload(note="NaN", NaN="-Infinity", desc='x":NaN,"y'),
        key=b"x" * 40))
    assert "non-finite-json-number" not in ids(audit_token(token, now=NOW))


def test_finding_lists_at_most_20_values_then_counts_the_rest():
    token = decode_token(mint_raw(
        '{"alg":"HS256"}',
        '{"sub":"1","iat":%d,"exp":%d,"a":[%s]}'
        % (NOW - 60, NOW + 3600, ",".join(["NaN"] * 25))))
    [hit] = non_finite_hits(token)
    assert hit.severity == "medium"
    assert "a[18] = NaN, a[19] = NaN, and 5 more." in hit.detail
    assert "a[20]" not in hit.detail


def test_top_level_exp_after_many_nested_values_is_still_high():
    # exp is the 31st value, so it is not listed, but severity comes from
    # every value, not just the listed ones.
    token = decode_token(mint_raw(
        '{"alg":"HS256"}',
        '{"sub":"1","iat":%d,"a":[%s],"exp":NaN}'
        % (NOW - 60, ",".join(["NaN"] * 30))))
    [hit] = non_finite_hits(token)
    assert hit.severity == "high"
    assert "exp = NaN" not in hit.detail
    assert "and 11 more." in hit.detail
    assert "Time claim(s) exp are non-finite" in hit.detail


def test_deep_payload_with_many_values_keeps_report_small():
    # 200 NaNs 5000 objects deep: a 32 KB payload. Built through the hook
    # bottom-up, as json.loads would, so it runs on every Python.
    scanner = _SegmentScanner()
    value = scanner.hook([("k%d" % i, float("nan")) for i in range(200)])
    for _ in range(5000):
        value = scanner.hook([("b", value)])
    payload = scanner.hook([("sub", "1"), ("iat", NOW - 60),
                            ("exp", NOW + 3600), ("a", value)])
    token = Token(raw="", header={"alg": "HS256"}, payload=payload,
                  signature=b"", signing_input=b"",
                  payload_non_finite=scanner.non_finite(payload))
    assert len(token.payload_non_finite) == 200
    [hit] = non_finite_hits(token)
    assert hit.severity == "medium"
    assert "a.b.b.b.b.b.b.b[...4986 more...].b.b.b.b.b.b.b.k0 = NaN" in hit.detail
    assert "and 180 more." in hit.detail
    report = build_report(token, audit_token(token, now=NOW))
    assert len(render_json(report)) < 20_000
    assert len(render_markdown(report)) < 20_000
