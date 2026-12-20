"""JWT decoding (no signature verification -- this is an auditor, not a
validator). Parsing is strict: anything malformed raises TokenError so the
CLI can report it as a usage error instead of auditing garbage."""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from dataclasses import dataclass, field


class TokenError(ValueError):
    """Raised when a string is not a well-formed JWT."""


def _b64url_decode(segment: str, what: str) -> bytes:
    if not segment:
        raise TokenError(f"{what} segment is empty")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise TokenError(f"{what} segment is not valid base64url: {exc}") from exc


def non_finite_name(value):
    """'NaN', 'Infinity' or '-Infinity' for a non-finite float, else None.

    These are the spellings Python's json module (and JavaScript) use, so
    reports name the values the way a token author would have written them.
    """
    if not isinstance(value, float) or math.isfinite(value):
        return None
    if math.isnan(value):
        return "NaN"
    return "Infinity" if value > 0 else "-Infinity"


# Keys printed bare in a claim path; anything else is quoted (see dotted).
_PLAIN_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")

# abbreviated() keeps this many path parts at each end of a deep path.
_BRIEF_PARTS = 8


def _path_text(parts, continued=False):
    """Render path parts as exp, ctx.limits[1], ctx["a.b"] (see dotted)."""
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        elif _PLAIN_KEY_RE.fullmatch(part):
            out += f".{part}" if out or continued else part
        else:
            out += f"[{json.dumps(part)}]"
    return out


class _Node:
    """One JSON object or array that holds non-finite numbers.

    entries lists, in document order, the (key, name) pairs of non-finite
    values held directly and the _Node of each child container that holds
    some. parent and key point at the enclosing container, so a value's
    path is only built when something asks for it. Nothing is copied from
    level to level, which keeps the scan linear however deep the nesting.
    """

    __slots__ = ("parent", "key", "entries")

    def __init__(self):
        self.parent = None
        self.key = None
        self.entries = []

    def add_child(self, key, child):
        child.parent = self
        child.key = key
        self.entries.append(child)


class NonFiniteValue:
    """A non-finite number found in a decoded segment.

    path is the tuple of object keys / array indices leading to the value,
    e.g. ("exp",) or ("ctx", "limits", 1); depth is len(path); value is its
    non_finite_name(). The path is built on request from parent links, so
    recording a value deep inside a nested payload costs nothing extra.
    """

    __slots__ = ("_node", "_key", "value", "depth")

    def __init__(self, node, key, value, depth):
        self._node = node
        self._key = key
        self.value = value
        self.depth = depth

    @property
    def path(self) -> tuple:
        parts = [self._key]
        node = self._node
        while node.parent is not None:
            parts.append(node.key)
            node = node.parent
        return tuple(reversed(parts))

    @property
    def dotted(self) -> str:
        """The path as text: exp, ctx.limits[1], ctx["a.b"].

        Plain keys are joined with dots. Any other key (empty, or holding
        dots, brackets, spaces, control or non-ASCII characters) is written
        as a quoted JSON string in brackets, so the path stays unambiguous
        and a crafted key cannot put escape sequences or line breaks into
        the report.
        """
        return _path_text(self.path)

    def abbreviated(self) -> str:
        """dotted, with the middle of a very deep path elided.

        Paths up to 2 * _BRIEF_PARTS parts are returned as dotted gives
        them. Deeper ones keep _BRIEF_PARTS parts at each end around a
        [...N more...] marker, so a payload nested thousands of levels deep
        cannot blow up the report.
        """
        path = self.path
        if len(path) <= 2 * _BRIEF_PARTS:
            return _path_text(path)
        skipped = len(path) - 2 * _BRIEF_PARTS
        return (_path_text(path[:_BRIEF_PARTS])
                + f"[...{skipped} more...]"
                + _path_text(path[-_BRIEF_PARTS:], continued=True))

    def __repr__(self):
        return f"NonFiniteValue(path={self.path!r}, value={self.value!r})"


class _SegmentScanner:
    """object_pairs_hook that records duplicate keys and non-finite numbers.

    Non-finite numbers reach the decoded data two ways: bare NaN / Infinity
    / -Infinity constants (not valid JSON per RFC 8259 section 6, accepted
    by Python and other lenient parsers) and number literals too large for
    a double, such as 1e400, which Python silently turns into infinity
    without calling parse_constant. So instead of a parse_constant hook the
    scanner checks every decoded value with math.isfinite.

    The scan runs inside object_pairs_hook, bottom-up, because the hook is
    the only place that still sees every pair: a NaN shadowed by a later
    duplicate key ({"exp": NaN, "exp": 1}) is gone from the final dict, yet
    a first-wins parser elsewhere would use it. Only number values are
    inspected, so text such as {"note": "NaN"} is never recorded.

    Every walk here uses an explicit stack rather than recursion, so a
    payload nested thousands of levels deep cannot raise RecursionError.
    """

    def __init__(self):
        self.duplicates = []
        # id(dict returned by hook) -> its _Node. Entries are popped when
        # the parent object consumes them, while the child dict is still
        # alive, so an id is never reused under us.
        self._pending = {}

    def _scan(self, parent, key, value):
        """Record the non-finite numbers of value, held under key in parent."""
        name = non_finite_name(value)
        if name is not None:
            parent.entries.append((key, name))
        elif isinstance(value, dict):
            child = self._pending.pop(id(value), None)
            if child is not None:
                parent.add_child(key, child)
        elif isinstance(value, list):
            # (owner, key in owner, node for this list, its remaining items)
            stack = [(parent, key, _Node(), iter(enumerate(value)))]
            while stack:
                owner, owner_key, node, items = stack[-1]
                for index, item in items:
                    name = non_finite_name(item)
                    if name is not None:
                        node.entries.append((index, name))
                    elif isinstance(item, dict):
                        child = self._pending.pop(id(item), None)
                        if child is not None:
                            node.add_child(index, child)
                    elif isinstance(item, list):
                        stack.append((node, index, _Node(), iter(enumerate(item))))
                        break
                else:
                    stack.pop()
                    if node.entries:
                        owner.add_child(owner_key, node)

    def hook(self, pairs):
        obj = {}
        node = _Node()
        for key, value in pairs:
            if key in obj and key not in self.duplicates:
                self.duplicates.append(key)
            obj[key] = value
            self._scan(node, key, value)
        if node.entries:
            self._pending[id(obj)] = node
        return obj

    def non_finite(self, data):
        """Non-finite values of the top-level object, in document order.

        A path and value seen twice (possible only through duplicate keys)
        is listed once. Paths are compared by interned ids, one per
        container, so this stays linear in the size of the payload.
        """
        root = self._pending.pop(id(data), None)
        if root is None:
            return []
        found = []
        seen = set()
        interned = {}  # (parent container id, key) -> container id
        # (node, its interned id, its depth, its remaining entries)
        stack = [(root, 0, 0, iter(root.entries))]
        while stack:
            node, node_id, depth, entries = stack[-1]
            for entry in entries:
                if isinstance(entry, _Node):
                    child_id = interned.setdefault(
                        (node_id, entry.key), len(interned) + 1)
                    stack.append((entry, child_id, depth + 1, iter(entry.entries)))
                    break
                key, name = entry
                if (node_id, key, name) not in seen:
                    seen.add((node_id, key, name))
                    found.append(NonFiniteValue(node, key, name, depth + 1))
            else:
                stack.pop()
        return found


def _decode_json_segment(segment: str, what: str):
    """Return (data, duplicate keys, non-finite values) for one segment."""
    raw = _b64url_decode(segment, what)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TokenError(f"{what} segment is not UTF-8 JSON: {exc}") from exc
    scanner = _SegmentScanner()
    try:
        data = json.loads(text, object_pairs_hook=scanner.hook)
    except json.JSONDecodeError as exc:
        raise TokenError(f"{what} segment is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise TokenError(f"{what} segment must be a JSON object")
    return data, scanner.duplicates, scanner.non_finite(data)


@dataclass(frozen=True)
class Token:
    raw: str
    header: dict
    payload: dict
    signature: bytes
    signing_input: bytes  # the ASCII "header.payload" the signature covers
    header_duplicates: list = field(default_factory=list)
    payload_duplicates: list = field(default_factory=list)
    # NonFiniteValue entries (NaN / Infinity / -Infinity, wherever nested).
    header_non_finite: list = field(default_factory=list)
    payload_non_finite: list = field(default_factory=list)

    @property
    def alg(self) -> str:
        alg = self.header.get("alg")
        return alg if isinstance(alg, str) else ""


def decode_token(text: str) -> Token:
    """Decode a JWT string into a Token. Raises TokenError if malformed."""
    if text is None:
        raise TokenError("token is empty")
    token = str(text).strip()
    if not token:
        raise TokenError("token is empty")
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError(
            f"a JWT has exactly 3 dot-separated segments, got {len(parts)}"
        )
    header, header_dups, header_nf = _decode_json_segment(parts[0], "header")
    payload, payload_dups, payload_nf = _decode_json_segment(parts[1], "payload")
    signature = b""
    if parts[2]:
        signature = _b64url_decode(parts[2], "signature")
    return Token(
        raw=token,
        header=header,
        payload=payload,
        signature=signature,
        signing_input=".".join(parts[:2]).encode("ascii"),
        header_duplicates=header_dups,
        payload_duplicates=payload_dups,
        header_non_finite=header_nf,
        payload_non_finite=payload_nf,
    )
