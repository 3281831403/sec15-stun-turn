"""Public smoke tests for STUN message accounting."""

from __future__ import annotations

import pytest

from stunturn import (
    STAGES,
    attr_padding,
    check_address,
    decode_type,
    encode_type,
    message_length,
    parse_message,
    process_message,
)

TX = "00112233445566778899aabb"
MSG = "cls=request;method=bind;tx=%s;cookie=2112a442;attrs=0006:8,0009:5" % TX
XOR = "cls=success;method=allocate;tx=%s;cookie=2112a442;attrs=0020:8" % TX
ATTRS12 = ",".join("%04x:%d" % (1 + index, index) for index in range(12))


def test_message_shape_is_closed() -> None:
    message = parse_message(MSG)
    assert message["cls"] == "request"
    assert message["method"] == "bind"
    assert message["attrs"] == ({"type": "0006", "size": 8}, {"type": "0009", "size": 5})
    with pytest.raises(ValueError):
        parse_message(
            "cls=request;method=bind;tx=%s;cookie=0000a442;attrs=0006:8" % TX
        )
    with pytest.raises(ValueError):
        parse_message(
            "cls=request;method=bind;tx=%s;cookie=2112a442;attrs=0006:8,0006:4" % TX
        )


def test_type_field_packs_both_axes() -> None:
    assert encode_type("bind", "request") == 1
    assert encode_type("allocate", "success") == 259
    assert encode_type("send", "indication") == 22
    assert encode_type("data", "error") == 279
    assert decode_type(259) == {"method": 3, "cls": 2}
    assert decode_type(279) == {"method": 7, "cls": 3}


def test_attribute_padding_feeds_the_length() -> None:
    assert [attr_padding(size) for size in (0, 1, 3, 4, 5)] == [0, 3, 1, 0, 3]
    assert message_length(parse_message(MSG)["attrs"]) == 24
    assert message_length(({"type": "0006", "size": 5},)) == 12
    assert message_length(({"type": "0006", "size": 4},)) == 8


def test_attribute_bounds_are_exact() -> None:
    assert len(
        parse_message(
            "cls=request;method=bind;tx=%s;cookie=2112a442;attrs=%s" % (TX, ATTRS12)
        )["attrs"]
    ) == 12
    assert parse_message(
        "cls=request;method=bind;tx=%s;cookie=2112a442;attrs=0006:1024" % TX
    )["attrs"][0]["size"] == 1024
    with pytest.raises(ValueError):
        parse_message(
            "cls=request;method=bind;tx=%s;cookie=2112a442;attrs=0006:1025" % TX
        )
    with pytest.raises(ValueError):
        parse_message(
            "cls=request;method=bind;tx=%s;cookie=2112a442;attrs=%s,0100:1"
            % (TX, ATTRS12)
        )


def test_message_walk_publishes_and_stops() -> None:
    outcome = process_message(MSG, {}, {})
    assert outcome["state"] == "accepted"
    assert outcome["stages"] == list(STAGES)
    assert outcome["code"] == 1
    assert outcome["length"] == 24
    assert outcome["count"] == 2
    assert outcome["next_state"] == {
        "code": 1,
        "length": 24,
        "count": 2,
        "messages": 1,
    }
    assert process_message(XOR, {}, {})["next_state"]["code"] == 259
    assert check_address(({"type": "0020", "size": 20},))["state"] == "ok"
    denied = process_message(MSG, {"max_len": 20}, {})
    assert denied["stage"] == "length"
    assert denied["reason"] == "length_exceeded"
    assert denied["stages"] == ["parse", "type", "length"]