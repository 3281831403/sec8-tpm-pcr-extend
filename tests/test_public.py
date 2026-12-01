"""Public contract tests for TPM PCR extend log replay."""

from __future__ import annotations

import hashlib

import pytest

from pcrext import (
    advance_replay,
    apply_reset,
    check_event,
    extend_value,
    open_replay,
    parse_bank,
    replay_events,
    verify_log,
)

ZERO = "00" * 32


def _event(pcr, data, bank="sha256"):
    return {
        "pcr": pcr,
        "bank": bank,
        "data": data,
        "digest": hashlib.new(bank, bytes.fromhex(data)).hexdigest(),
    }


def _extend(current, data, bank="sha256"):
    return hashlib.new(bank, bytes.fromhex(current) + bytes.fromhex(data)).hexdigest()


def make_log():
    return [
        _event(0, "aa"),
        _event(0, "bb"),
        {"pcr": 17, "bank": "sha256", "reset": True},
        _event(17, "cc"),
    ]


def make_expected():
    pcr0 = _extend(_extend(ZERO, "aa"), "bb")
    pcr17 = _extend(ZERO, "cc")
    return {0: {"sha256": pcr0}, 17: {"sha256": pcr17}}


def test_banks_and_extends() -> None:
    assert parse_bank("sha256") == ("sha256", 32)
    assert parse_bank("sha1") == ("sha1", 20)
    assert parse_bank("sha384") == ("sha384", 48)
    with pytest.raises(ValueError):
        parse_bank("sha512")
    first = _extend(ZERO, "aa")
    assert extend_value("sha256", ZERO, "aa") == first
    assert extend_value("sha1", "00" * 20, "aa") == hashlib.sha1(
        bytes.fromhex("00" * 20) + b"\xaa"
    ).hexdigest()
    with pytest.raises(ValueError):
        extend_value("sha256", ZERO, "a")
    with pytest.raises(ValueError):
        extend_value("sha256", "00" * 20, "aa")


def test_replay_follows_event_order() -> None:
    events = [{"data": "aa"}, {"data": "bb"}]
    assert replay_events("sha256", events) == _extend(_extend(ZERO, "aa"), "bb")
    reset = [{"reset": True}, {"data": "bb"}]
    assert replay_events("sha256", reset) == _extend(ZERO, "bb")
    assert replay_events("sha256", []) == ZERO


def test_event_digests_and_ranges() -> None:
    event = _event(0, "aa")
    assert check_event(event)["pcr"] == 0
    assert check_event({"pcr": 17, "bank": "sha256", "reset": True})["reset"] is True
    with pytest.raises(ValueError):
        check_event({**_event(0, "aa"), "digest": ZERO})
    with pytest.raises(ValueError):
        check_event(_event(24, "aa"))
    with pytest.raises(ValueError):
        check_event(_event(-1, "aa"))
    with pytest.raises(ValueError):
        check_event({"pcr": 17, "bank": "sha256", "reset": True, "data": "aa"})
    with pytest.raises(ValueError):
        check_event({**_event(0, "aa"), "extra": 1})


def test_reset_values_are_restricted() -> None:
    assert apply_reset(16, "sha256") == ZERO
    assert apply_reset(23, "sha1") == "00" * 20
    with pytest.raises(ValueError):
        apply_reset(15, "sha256")
    with pytest.raises(ValueError):
        apply_reset(24, "sha256")
    with pytest.raises(ValueError):
        check_event({"pcr": 4, "bank": "sha256", "reset": True})


def test_replay_pipeline_is_ordered_and_atomic() -> None:
    log = make_log()
    expected = make_expected()
    session = open_replay(log, expected)
    with pytest.raises(ValueError):
        advance_replay(session, "extended")
    parsed = advance_replay(session, "parsed")
    with pytest.raises(ValueError):
        advance_replay(parsed, "compared")
    extended = advance_replay(parsed, "extended")
    compared = advance_replay(extended, "compared")
    verified = advance_replay(compared, "verified")
    assert verified["verified"] is True
    assert session["stage"] == "received"
    assert session["parsed"] is None
    result = verify_log(log, expected)
    assert result["verified"] is True
    assert result["pcrs"] == [0, 17]
    assert result["banks"] == ["sha256"]
    assert result["digests"]["0"]["sha256"] == expected[0]["sha256"]
    broken = make_expected()
    broken[0]["sha256"] = ZERO
    with pytest.raises(ValueError):
        verify_log(log, broken)
    with pytest.raises(ValueError):
        verify_log(log, {0: {"sha256": expected[0]["sha256"]}})