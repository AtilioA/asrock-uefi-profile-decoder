"""Read an ASRock "Save User UEFI Setup Profile to Disk" file and decode it with IFR questions from the BIOS."""
import struct
from collections.abc import Iterable
from dataclasses import dataclass

from .ifr import Question

DATA_START = 0x55  # first entry: u32 size, then that many bytes of one UEFI variable
LENGTH_AT = 0x3A  # u16 length of the entry region


@dataclass
class Profile:
    board: str  # ASRock project ID, for example "A2175"
    version: str  # BIOS version that saved the profile
    entries: list[bytes]  # variable data in file order; empty for a variable that was absent


@dataclass
class Setting:
    form: str
    prompt: str
    value: int
    value_text: str
    default_text: str  # empty if the BIOS defines no default
    changed: bool  # value differs from the BIOS default


def _ascii(b: bytes) -> str:
    return b.split(b"\0")[0].decode("ascii", "replace").strip()


def read_profile(data: bytes) -> Profile:
    if len(data) < DATA_START:
        raise ValueError("file is too small to be an ASRock UEFI profile")
    end = DATA_START + struct.unpack_from("<H", data, LENGTH_AT)[0]
    if end > len(data):
        raise ValueError("profile length field points past the end of the file")
    entries, i = [], DATA_START
    while i < end:
        if i + 4 > end:
            raise ValueError(f"truncated entry at {i:#x}")
        size = struct.unpack_from("<I", data, i)[0]
        if i + 4 + size > end:
            raise ValueError(f"entry at {i:#x} is larger than the profile data")
        entries.append(data[i + 4:i + 4 + size])
        i += 4 + size
    return Profile(_ascii(data[:0x20]), _ascii(data[0x20:0x38]), entries)


def _label(q: Question, value: int) -> str:
    return q.options.get(value, str(value))


def decode(questions: Iterable[Question], profile: Profile) -> tuple[list[Setting], list[str]]:
    """Match each question to a profile entry by varstore size. Return (settings, warnings)."""
    by_size = {len(e): e for e in profile.entries if e}
    names: dict[int, set[str]] = {}
    matched = []
    for q in questions:
        if q.varstore and q.varstore.size in by_size and q.offset + q.width <= q.varstore.size:
            names.setdefault(q.varstore.size, set()).add(q.varstore.name)
            matched.append(q)
    ambiguous = {size for size, n in names.items() if len(n) > 1}
    warnings = [f"skipped {len(by_size[s])}-byte entry: it matches several BIOS variables ({', '.join(sorted(names[s]))})"
                for s in sorted(ambiguous)]
    warnings += [f"no BIOS variable matches the {s}-byte entry" for s in sorted(by_size) if s not in names]

    seen, settings = set(), []
    for q in matched:
        key = (q.varstore.name, q.offset, q.width)
        if q.varstore.size in ambiguous or key in seen:
            continue
        seen.add(key)
        value = int.from_bytes(by_size[q.varstore.size][q.offset:q.offset + q.width], "little")
        default = "" if q.default is None else _label(q, q.default)
        settings.append(Setting(q.form, q.prompt, value, _label(q, value), default,
                                q.default is not None and value != q.default))
    return settings, warnings
