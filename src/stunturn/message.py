"""STUN message shape and TURN attribute accounting.

A message names its class, its method, its transaction identifier, its magic
cookie and its attribute lengths.  The walk is parse, type, length, address and
emit: parsing closes the message shape and the attribute list, the type stage
packs the class and the method into the fourteen bit field, the length stage
pads every attribute to a four byte boundary, the address stage closes the
XOR mapped address length against its family, and emit publishes the code, the
padded length and the attribute count.  A refusal stops at its own stage,
keeps the stages already walked and hands the caller's counters back
untouched.
"""

from __future__ import annotations

import re

ERROR = "invalid stun message"
STAGES = ("parse", "type", "length", "address", "emit")
METHODS = {
    "bind": 1,
    "allocate": 3,
    "refresh": 4,
    "send": 6,
    "data": 7,
    "createpermission": 8,
    "channelbind": 9,
}
CLASSES = {"request": 0, "indication": 1, "success": 2, "error": 3}
MESSAGE_FIELDS = ("cls", "method", "tx", "cookie", "attrs")
COOKIE = "2112a442"
MAX_ATTRS = 12
MAX_ATTR_LEN = 1024
MAX_MESSAGE = 65535
HEX4 = re.compile(r"[0-9a-f]{4}")
TXID = re.compile(r"[0-9a-f]{24}")
DIGITS = re.compile(r"[0-9]+")
BODY = re.compile(r"[0-9a-f]{4}:[0-9]{1,4}")
XOR_ADDRESS = "0020"


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _int(value, low, high):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _summary(value):
    return dict(value) if isinstance(value, dict) else {}


def parse_message(text):
    """Decode one STUN message into its class, method, attributes and id."""
    body = _text(text, 8192)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or name not in MESSAGE_FIELDS or name in fields or not value:
            raise ValueError(ERROR)
        fields[name] = value
    for name in MESSAGE_FIELDS:
        if name not in fields:
            raise ValueError(ERROR)
    if fields["cls"] not in CLASSES:
        raise ValueError(ERROR)
    if fields["method"] not in METHODS:
        raise ValueError(ERROR)
    if not TXID.fullmatch(fields["tx"]):
        raise ValueError(ERROR)
    if fields["cookie"] != COOKIE:
        raise ValueError(ERROR)
    attrs = []
    seen = set()
    for token in fields["attrs"].split(","):
        if not BODY.fullmatch(token):
            raise ValueError(ERROR)
        kind, _, size = token.partition(":")
        if not 0x0001 <= int(kind, 16) <= 0x7FFF:
            raise ValueError(ERROR)
        if kind in seen:
            raise ValueError(ERROR)
        seen.add(kind)
        attrs.append({"type": kind, "size": _int(size, 0, MAX_ATTR_LEN)})
    if not 1 <= len(attrs) <= MAX_ATTRS:
        raise ValueError(ERROR)
    return {
        "cls": fields["cls"],
        "method": fields["method"],
        "tx": fields["tx"],
        "cookie": fields["cookie"],
        "attrs": tuple(attrs),
    }


def encode_type(method, cls):
    """Pack one method and one class into the fourteen bit message type."""
    if method not in METHODS or cls not in CLASSES:
        raise ValueError(ERROR)
    code = METHODS[method]
    klass = CLASSES[cls]
    return (
        ((code & 0x0F80) << 2)
        | ((code & 0x0070) << 1)
        | (code & 0x000F)
        | ((klass & 0x2) << 7)
        | ((klass & 0x1) << 4)
    )


def decode_type(code):
    """Unpack a fourteen bit message type into its method and class."""
    if not 0 <= code <= 0x3FFF:
        raise ValueError(ERROR)
    method = ((code & 0x3E00) >> 2) | ((code & 0x00E0) >> 1) | (code & 0x000F)
    klass = ((code & 0x0100) >> 7) | ((code & 0x0010) >> 4)
    return {"method": method, "cls": klass}


def attr_padding(size):
    """Return the zero padding that follows one attribute value."""
    return (4 - size % 4) % 4


def message_length(attrs):
    """Total the padded attribute blocks of one message."""
    return sum(4 + item["size"] + attr_padding(item["size"]) for item in attrs)


def check_address(attrs):
    """Close the XOR mapped address length against its family."""
    for item in attrs:
        if item["type"] != XOR_ADDRESS:
            continue
        if item["size"] not in (8, 20):
            return {"state": "rejected", "reason": "address_shape"}
    return {"state": "ok", "reason": ""}


def _reject(result, stage, reason, state):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        code=0,
        length=0,
        count=0,
        next_state=_summary(state),
    )
    return result


def process_message(text, policy=None, state=None):
    """Walk parse, type, length, address and emit for one message."""
    policy = dict(policy or {})
    state = _summary(state)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "code": 0,
        "length": 0,
        "count": 0,
        "next_state": _summary(state),
    }
    try:
        message = parse_message(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_message", state)
    try:
        code = encode_type(message["method"], message["cls"])
    except (TypeError, ValueError):
        return _reject(result, "type", "bad_type", state)
    total = message_length(message["attrs"])
    try:
        ceiling = _int(policy.get("max_len", MAX_MESSAGE), 4, MAX_MESSAGE)
    except (TypeError, ValueError):
        return _reject(result, "length", "bad_policy", state)
    if total > ceiling:
        return _reject(result, "length", "length_exceeded", state)
    shaped = check_address(message["attrs"])
    if shaped["state"] != "ok":
        return _reject(result, "address", shaped["reason"], state)
    next_state = {
        "code": code,
        "length": total,
        "count": len(message["attrs"]),
        "messages": int(state.get("messages", 0)) + 1,
    }
    result.update(
        state="accepted",
        stage="emit",
        reason="",
        stages=list(STAGES),
        code=code,
        length=total,
        count=len(message["attrs"]),
        next_state=next_state,
    )
    return result