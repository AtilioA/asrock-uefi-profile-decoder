"""Read an ASRock "Save User UEFI Setup Profile to Disk" file and decode it with IFR questions from the BIOS."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from .ifr import Question, VarStore

BOARD_AT: Final = slice(0x00, 0x20)  # ASCII project ID
VERSION_AT: Final = slice(0x20, 0x38)  # ASCII BIOS version
LENGTH_AT: Final = 0x3A  # u16 length of the entry region
DATA_START: Final = 0x55  # first entry: u32 size, then that many bytes of one UEFI variable
SIZE_FIELD: Final = 4


@dataclass(frozen=True, slots=True)
class Profile:
    """The header fields and variable entries of a profile file."""

    board: str  # ASRock project ID, for example "A2175"
    version: str  # BIOS version that saved the profile
    entries: tuple[bytes, ...]  # variable data in file order; empty for a variable that was absent


@dataclass(frozen=True, slots=True)
class Setting:
    """One decoded setting with its value and BIOS default."""

    form: str
    prompt: str
    value: int
    value_text: str
    default_text: str  # empty if the BIOS defines no default
    changed: bool  # value differs from the BIOS default


def _ascii(b: bytes) -> str:
    return b.split(b"\0")[0].decode("ascii", "replace").strip()


def read_profile(data: bytes) -> Profile:
    """Split a profile file into its header fields and variable entries. Raise ValueError if it is malformed."""
    if len(data) < DATA_START:
        msg = "file is too small to be an ASRock UEFI profile"
        raise ValueError(msg)
    end = DATA_START + int.from_bytes(data[LENGTH_AT : LENGTH_AT + 2], "little")
    if end > len(data):
        msg = "profile length field points past the end of the file"
        raise ValueError(msg)
    entries: list[bytes] = []
    i = DATA_START
    while i < end:
        if i + SIZE_FIELD > end:
            msg = f"truncated entry at {i:#x}"
            raise ValueError(msg)
        size = int.from_bytes(data[i : i + SIZE_FIELD], "little")
        i += SIZE_FIELD
        if i + size > end:
            msg = f"entry at {i - SIZE_FIELD:#x} is larger than the profile data"
            raise ValueError(msg)
        entries.append(data[i : i + size])
        i += size
    return Profile(_ascii(data[BOARD_AT]), _ascii(data[VERSION_AT]), tuple(entries))


def _label(q: Question, value: int) -> str:
    return q.options.get(value, str(value))


def decode(questions: Iterable[Question], profile: Profile) -> tuple[list[Setting], list[str]]:
    """Match each question to a profile entry by varstore size. Return (settings, warnings)."""
    by_size = {len(e): e for e in profile.entries if e}
    names: dict[int, set[str]] = {}
    matched: list[tuple[Question, VarStore]] = []
    for q in questions:
        store = q.varstore
        if store and store.size in by_size and q.offset + q.width <= store.size:
            names.setdefault(store.size, set()).add(store.name)
            matched.append((q, store))
    ambiguous = {size for size, n in names.items() if len(n) > 1}
    warnings = [
        f"skipped {s}-byte entry: it matches several BIOS variables ({', '.join(sorted(names[s]))})"
        for s in sorted(ambiguous)
    ]
    warnings += [f"no BIOS variable matches the {s}-byte entry" for s in sorted(by_size) if s not in names]

    seen: set[tuple[str, int, int]] = set()
    settings: list[Setting] = []
    for q, store in matched:
        key = (store.name, q.offset, q.width)
        if store.size in ambiguous or key in seen:
            continue
        seen.add(key)
        value = int.from_bytes(by_size[store.size][q.offset : q.offset + q.width], "little")
        default = "" if q.default is None else _label(q, q.default)
        changed = q.default is not None and value != q.default
        settings.append(Setting(q.form, q.prompt, value, _label(q, value), default, changed))
    return settings, warnings
