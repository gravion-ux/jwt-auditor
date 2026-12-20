"""Tests for JWT decoding and malformed-input handling."""

import base64
import json

import pytest

from jwt_auditor.decode import TokenError, _SegmentScanner, decode_token


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(header, payload, signature=b"sig"):
    return ".".join([
        b64(json.dumps(header).encode()),
        b64(json.dumps(payload).encode()),
        b64(signature),
    ])


def test_decode_round_trip():
    token = decode_token(make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}))
    assert token.alg == "HS256"
    assert token.payload == {"sub": "1"}
    assert token.signature == b"sig"


def test_decode_strips_bearer_prefix_and_whitespace():
    raw = make_token({"alg": "HS256"}, {"sub": "1"})
    assert decode_token("  Bearer " + raw + "\n").payload == {"sub": "1"}


def test_decode_rejects_wrong_segment_count():
    with pytest.raises(TokenError, match="3 dot-separated"):
        decode_token("only.two")
    with pytest.raises(TokenError, match="3 dot-separated"):
        decode_token("a.b.c.d")


def test_decode_rejects_empty_and_garbage():
    with pytest.raises(TokenError):
        decode_token("")
    with pytest.raises(TokenError):
        decode_token("!!!.@@@.###")


def test_decode_rejects_non_object_header():
    raw = ".".join([b64(b'["not", "an", "object"]'), b64(b"{}"), b64(b"x")])
    with pytest.raises(TokenError, match="must be a JSON object"):
        decode_token(raw)


def test_decode_detects_duplicate_keys():
    header = b64(b'{"alg": "HS256", "alg": "none"}')
    payload = b64(b'{"sub": "1", "sub": "2"}')
    token = decode_token(".".join([header, payload, b64(b"sig")]))
    assert token.header_duplicates == ["alg"]
    assert token.payload_duplicates == ["sub"]


def test_decode_empty_signature_is_allowed_to_parse():
    raw = make_token({"alg": "none"}, {"sub": "1"}, signature=b"")
    token = decode_token(raw)
    assert token.signature == b""


def _non_finite(values):
    return [(v.dotted, v.value) for v in values]


def test_decode_records_non_finite_constants():
    header = b64(b'{"alg": "HS256", "x": -Infinity}')
    payload = b64(b'{"sub": "1", "a": NaN, "b": Infinity, "c": [NaN], "d": "NaN"}')
    token = decode_token(".".join([header, payload, b64(b"sig")]))
    assert _non_finite(token.header_non_finite) == [("x", "-Infinity")]
    assert _non_finite(token.payload_non_finite) == [
        ("a", "NaN"), ("b", "Infinity"), ("c[0]", "NaN")]
    assert token.payload["d"] == "NaN"


def test_decode_records_overflowing_literals_in_header_and_payload():
    # 1e400 is valid JSON syntax, but too large for a double: Python yields
    # inf without calling parse_constant, so only a value scan catches it.
    header = b64(b'{"alg": "HS256", "v": -1e400}')
    payload = b64(b'{"sub": "1", "exp": 1e400, "n": -1E+400}')
    token = decode_token(".".join([header, payload, b64(b"sig")]))
    assert _non_finite(token.header_non_finite) == [("v", "-Infinity")]
    assert _non_finite(token.payload_non_finite) == [
        ("exp", "Infinity"), ("n", "-Infinity")]


def test_decode_records_nested_non_finite_paths():
    payload = b64(b'{"ctx": {"limits": [1, NaN, {"max": 1e400}]}, '
                  b'"rows": [[2, -Infinity]]}')
    token = decode_token(".".join([b64(b'{"alg": "HS256"}'), payload, b64(b"sig")]))
    assert _non_finite(token.payload_non_finite) == [
        ("ctx.limits[1]", "NaN"),
        ("ctx.limits[2].max", "Infinity"),
        ("rows[0][1]", "-Infinity"),
    ]
    assert token.payload_non_finite[0].path == ("ctx", "limits", 1)


def test_claim_paths_quote_ambiguous_and_control_character_keys():
    payload = b64(b'{"a.b": [{"[0]": NaN}], "": Infinity, '
                  b'"x\\u001b[31m\\ny": -Infinity, "ok_key-1": {"n": NaN}}')
    token = decode_token(".".join([b64(b'{"alg": "HS256"}'), payload, b64(b"sig")]))
    assert _non_finite(token.payload_non_finite) == [
        ('["a.b"][0]["[0]"]', "NaN"),
        ('[""]', "Infinity"),
        ('["x\\u001b[31m\\ny"]', "-Infinity"),
        ("ok_key-1.n", "NaN"),
    ]


def test_decode_records_non_finite_value_shadowed_by_duplicate_key():
    # Python keeps the last exp, but a first-wins parser would read NaN.
    payload = b64(b'{"exp": NaN, "exp": 1800000000}')
    token = decode_token(".".join([b64(b'{"alg": "HS256"}'), payload, b64(b"sig")]))
    assert token.payload["exp"] == 1800000000
    assert token.payload_duplicates == ["exp"]
    assert _non_finite(token.payload_non_finite) == [("exp", "NaN")]


def test_nested_duplicate_keys_list_a_non_finite_path_once():
    payload = b64(b'{"a": {"x": NaN}, "a": {"x": NaN, "y": [Infinity]}}')
    token = decode_token(".".join([b64(b'{"alg": "HS256"}'), payload, b64(b"sig")]))
    assert _non_finite(token.payload_non_finite) == [
        ("a.x", "NaN"), ("a.y[0]", "Infinity")]


def _nest(value, levels):
    for _ in range(levels):
        value = [value]
    return value


def test_scanner_walks_deep_nesting_without_recursion():
    # Feed the hook bottom-up the way json.loads does, so this runs on every
    # Python whatever depth its own json parser accepts.
    scanner = _SegmentScanner()
    value = float("nan")
    for _ in range(5000):
        value = scanner.hook([("b", [value])])
    top = scanner.hook([("exp", 1), ("a", value), ("l", _nest(float("-inf"), 5000))])
    first, second = scanner.non_finite(top)
    assert first.value == "NaN"
    assert first.depth == 10001
    assert first.path == ("a",) + ("b", 0) * 5000
    assert first.abbreviated() == (
        "a.b[0].b[0].b[0].b[...9985 more...].b[0].b[0].b[0].b[0]")
    assert second.value == "-Infinity"
    assert second.path == ("l",) + (0,) * 5000


def test_abbreviated_elides_only_deep_paths():
    scanner = _SegmentScanner()
    short = scanner.hook([("v", _nest(float("nan"), 15))])
    [hit] = scanner.non_finite(short)
    assert len(hit.path) == 16
    assert hit.abbreviated() == hit.dotted == "v" + "[0]" * 15
    scanner = _SegmentScanner()
    deeper = scanner.hook([("v", _nest(float("nan"), 16))])
    [hit] = scanner.non_finite(deeper)
    assert hit.abbreviated() == "v" + "[0]" * 7 + "[...1 more...]" + "[0]" * 8


def test_non_finite_value_repr_shows_path_and_value():
    token = decode_token(".".join([b64(b'{"alg":"HS256"}'),
                                   b64(b'{"c":[NaN],"d":NaN}'), b64(b"sig")]))
    assert repr(token.payload_non_finite[1]) == (
        "NonFiniteValue(path=('d',), value='NaN')")


def test_decode_deeply_nested_payload_does_not_crash():
    depth = 2000
    text = '{"a":' + "[" * depth + "1e400" + "]" * depth + "}"
    try:
        json.loads(text)
    except RecursionError:
        pytest.skip("this Python's json parser cannot nest 2000 levels")
    token = decode_token(".".join(
        [b64(b'{"alg": "HS256"}'), b64(text.encode()), b64(b"sig")]))
    [hit] = token.payload_non_finite
    assert hit.value == "Infinity"
    assert hit.path == ("a",) + (0,) * depth


def test_decode_strict_json_has_no_non_finite_constants():
    token = decode_token(make_token(
        {"alg": "HS256"}, {"sub": "NaN", "n": 1.5, "big": 1e300, "huge": 10 ** 400}))
    assert token.header_non_finite == []
    assert token.payload_non_finite == []
