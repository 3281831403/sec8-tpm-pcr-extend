"""TPM2 PCR extend logs: bank selection, event digests, replay from the reset
value, reset events and the replay stage machine.

A replay walks ``received -> parsed -> extended -> compared -> verified`` and a
failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import hashlib

STAGES = ("received", "parsed", "extended", "compared", "verified")
BANKS = {"sha1": 20, "sha256": 32, "sha384": 48}
RESETTABLE = range(16, 24)
MAX_PCR = 23

_HEX = set("0123456789abcdef")
_SESSION_KEYS = {"stage", "log", "expected", "parsed", "computed", "banks", "verified"}


def _hex_bytes(value, what, size=None):
    if not isinstance(value, str) or not value:
        raise ValueError("%s must be lowercase hex" % what)
    if any(char not in _HEX for char in value):
        raise ValueError("%s must be lowercase hex" % what)
    if len(value) % 2:
        raise ValueError("%s must contain whole bytes" % what)
    if size is not None and len(value) != size * 2:
        raise ValueError("%s must be %d bytes" % (what, size))
    return bytes.fromhex(value)


def parse_bank(text):
    """Validate a PCR bank name and return it with its digest size."""
    if not isinstance(text, str) or text not in BANKS:
        raise ValueError("unknown PCR bank %r" % (text,))
    return text, BANKS[text]


def extend_value(bank, current, data):
    """Extend one PCR value with an event payload."""
    name, size = parse_bank(bank)
    value = _hex_bytes(current, "PCR value", size)
    payload = _hex_bytes(data, "event data")
    return hashlib.new(name, value + payload).hexdigest()


def replay_events(bank, events):
    """Replay the events of one PCR from its reset value."""
    name, size = parse_bank(bank)
    current = bytes(size)
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("events must be mappings")
        if event.get("reset"):
            current = bytes(size)
            continue
        payload = _hex_bytes(event.get("data"), "event data")
        current = hashlib.new(name, current + payload).digest()
    return current.hex()


def check_event(event):
    """Validate one extend log event and its event digest."""
    if not isinstance(event, dict):
        raise ValueError("events must be mappings")
    if set(event) - {"pcr", "bank", "digest", "data", "reset"}:
        raise ValueError("event has unknown fields")
    pcr = event.get("pcr")
    if not isinstance(pcr, int) or isinstance(pcr, bool):
        raise ValueError("PCR index must be an integer")
    if not 0 <= pcr <= MAX_PCR:
        raise ValueError("PCR index is out of range")
    name, size = parse_bank(event.get("bank"))
    reset = event.get("reset", False)
    if not isinstance(reset, bool):
        raise ValueError("reset flag must be a boolean")
    if reset:
        if "data" in event or "digest" in event:
            raise ValueError("a reset event carries no digest")
        if pcr not in RESETTABLE:
            raise ValueError("PCR %d cannot be reset" % pcr)
        return {"pcr": pcr, "bank": name, "reset": True}
    data = event.get("data")
    payload = _hex_bytes(data, "event data")
    digest = _hex_bytes(event.get("digest"), "event digest", size)
    if hashlib.new(name, payload).digest() != digest:
        raise ValueError("event digest must be the digest of the payload")
    return {"pcr": pcr, "bank": name, "digest": event["digest"], "data": data, "reset": False}


def apply_reset(pcr, bank):
    """Return the reset value of a PCR."""
    if not isinstance(pcr, int) or isinstance(pcr, bool):
        raise ValueError("PCR index must be an integer")
    if pcr not in RESETTABLE:
        raise ValueError("PCR %d cannot be reset" % pcr)
    name, size = parse_bank(bank)
    return bytes(size).hex()


def _check_log_order(parsed):
    """Enforce non-decreasing PCR indices and the reset placement rules."""
    last = 0
    first = True
    resets = set()
    positions = {}
    for event in parsed:
        pcr = event["pcr"]
        if first:
            first = False
        elif pcr < last:
            raise ValueError("PCR indices must be non-decreasing in the log")
        last = pcr
        positions.setdefault(pcr, 0)
        if event["reset"]:
            if pcr in resets:
                raise ValueError("PCR %d is reset more than once" % pcr)
            if positions[pcr] != 0:
                raise ValueError("a reset must be the first event of its PCR")
            resets.add(pcr)
        positions[pcr] += 1


def _validate_expected(expected):
    """Validate the expected mapping and return it unchanged."""
    if not isinstance(expected, dict):
        raise ValueError("expected PCR values must be a mapping")
    for pcr, values in expected.items():
        if not isinstance(pcr, int) or isinstance(pcr, bool):
            raise ValueError("expected PCR keys must be integers")
        if not isinstance(values, dict):
            raise ValueError("expected PCR values must be mappings")
        for bank, digest in values.items():
            _name, size = parse_bank(bank)
            _hex_bytes(digest, "expected PCR value", size)
    return expected


def open_replay(log, expected):
    """Open a replay session in the received stage."""
    if not isinstance(log, (list, tuple)):
        raise ValueError("extend log must be a sequence")
    if not isinstance(expected, dict):
        raise ValueError("expected PCR values must be a mapping")
    return {
        "stage": "received",
        "log": copy.deepcopy(list(log)),
        "expected": copy.deepcopy(expected),
        "parsed": None,
        "computed": None,
        "banks": None,
        "verified": False,
    }


def advance_replay(session, stage, payload=None):
    """Return a new replay session moved exactly one stage forward."""
    if (
        not isinstance(session, dict)
        or session.get("stage") not in STAGES
        or not _SESSION_KEYS <= set(session)
    ):
        raise ValueError("session must be a live replay")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("replay stages advance one step at a time")
    if payload is not None:
        raise ValueError("stage %s takes no payload" % stage)
    state = copy.deepcopy(session)
    if stage == "parsed":
        if not state["log"]:
            raise ValueError("extend log is empty")
        parsed = [check_event(event) for event in state["log"]]
        _check_log_order(parsed)
        state["parsed"] = parsed
    elif stage == "extended":
        if state["parsed"] is None:
            raise ValueError("the log must be parsed first")
        grouped = {}
        order = []
        for event in state["parsed"]:
            pcr = event["pcr"]
            if pcr not in grouped:
                grouped[pcr] = []
                order.append(pcr)
            grouped[pcr].append(event)
        computed = {}
        for pcr in order:
            events = grouped[pcr]
            bank = events[0]["bank"]
            if any(event["bank"] != bank for event in events):
                raise ValueError("one PCR cannot mix banks in a single replay")
            computed[pcr] = {bank: replay_events(bank, events)}
        state["computed"] = computed
        state["banks"] = sorted({bank for values in computed.values() for bank in values})
    elif stage == "compared":
        if state["computed"] is None:
            raise ValueError("the log must be replayed first")
        expected = _validate_expected(state["expected"])
        computed = state["computed"]
        missing = sorted(set(computed) - set(expected))
        if missing:
            raise ValueError("expected values are missing for PCR %s" % missing)
        extra = sorted(set(expected) - set(computed))
        if extra:
            raise ValueError("unexpected PCR %s in the expected values" % extra)
        for pcr, banks in computed.items():
            expected_banks = expected[pcr]
            missing_banks = sorted(set(banks) - set(expected_banks))
            if missing_banks:
                raise ValueError(
                    "expected values are missing bank %s for PCR %d" % (missing_banks, pcr)
                )
            extra_banks = sorted(set(expected_banks) - set(banks))
            if extra_banks:
                raise ValueError("unexpected bank %s for PCR %d" % (extra_banks, pcr))
            for bank, digest in banks.items():
                if expected_banks[bank] != digest:
                    raise ValueError("PCR %d does not match the log" % pcr)
    else:
        if state["computed"] is None:
            raise ValueError("the log must be replayed first")
        if not state["banks"]:
            raise ValueError("no PCR bank was replayed")
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_log(log, expected):
    """Run the whole PCR replay pipeline in one call."""
    session = open_replay(log, expected)
    session = advance_replay(session, "parsed")
    session = advance_replay(session, "extended")
    session = advance_replay(session, "compared")
    session = advance_replay(session, "verified")
    return {
        "verified": True,
        "pcrs": sorted(session["computed"]),
        "banks": list(session["banks"]),
        "digests": {
            str(pcr): dict(values) for pcr, values in sorted(session["computed"].items())
        },
    }
