import struct

import pytest

from asrock_profile.ifr import Question, VarStore
from asrock_profile.profile import DATA_START, LENGTH_AT, decode, read_profile


def make_profile(*entries: bytes) -> bytes:
    data = b"".join(struct.pack("<I", len(e)) + e for e in entries)
    head = bytearray(DATA_START)
    head[:5], head[0x20:0x26] = b"A2175", b" 10.20"
    struct.pack_into("<H", head, LENGTH_AT, len(data))
    return bytes(head) + data + bytes(64)


def q(store: VarStore, offset: int, default: int | None = None, prompt: str = "Opt") -> Question:
    return Question("one_of", prompt, "", "Main", store, offset, 1, {0: "Disabled", 1: "Enabled"}, default=default)


def test_read_profile_walks_entries_including_empty_ones() -> None:
    p = read_profile(make_profile(b"\x01\x02", b"", b"\x03"))
    assert (p.board, p.version) == ("A2175", "10.20")
    assert p.entries == (b"\x01\x02", b"", b"\x03")


@pytest.mark.parametrize(
    ("data", "error"),
    [(b"short", "too small"), (make_profile(b"\x01")[: DATA_START + 3], "past the end")],
)
def test_read_profile_rejects_bad_files(data: bytes, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        read_profile(data)


def test_decode_matches_entries_by_size_and_flags_changes() -> None:
    setup = VarStore(1, "", "Setup", 2)
    other = VarStore(2, "", "Other", 9)
    prof = read_profile(make_profile(b"\x01\x00", b"\x05\x05\x05"))
    settings, warnings = decode([q(setup, 0, default=0, prompt="CSM"), q(setup, 1, default=0), q(other, 0)], prof)

    assert [(s.prompt, s.value_text, s.default_text, s.changed) for s in settings] == [
        ("CSM", "Enabled", "Disabled", True),
        ("Opt", "Disabled", "Disabled", False),
    ]
    assert warnings == ["no BIOS variable matches the 3-byte entry"]


def test_decode_skips_ambiguous_sizes_and_duplicates() -> None:
    a, b = VarStore(1, "", "A", 1), VarStore(2, "", "B", 1)
    c = VarStore(3, "", "C", 2)
    prof = read_profile(make_profile(b"\x01", b"\x00\x01"))
    settings, warnings = decode([q(a, 0), q(b, 0), q(c, 1), q(c, 1)], prof)

    assert [s.value_text for s in settings] == ["Enabled"]
    assert warnings == ["skipped 1-byte entry: it matches several BIOS variables (A, B)"]
