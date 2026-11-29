"""Parse HII string and IFR form packages (UEFI spec, "Human Interface Infrastructure") found inside a PE image."""

import re
import uuid
from dataclasses import dataclass, field
from typing import Final, Literal

type QuestionKind = Literal["one_of", "numeric", "checkbox"]

# Package header: u24 length, u8 type.
PKG_HEADER: Final = 4
PKG_FORMS: Final = 0x02
PKG_STRINGS: Final = 0x04
MIN_PKG_LENGTH: Final = 0x30
STRING_LANG_AT: Final = 0x2E
MAX_STRING_HEADER: Final = 0x60

# String block types.
BLOCK_END: Final = 0x00
BLOCK_SKIP: Final = {0x10: 1, 0x11: 2}  # SKIP1, SKIP2: size of the skip count
BLOCK_UCS2: Final = {0x14: (0, False), 0x15: (1, False), 0x16: (0, True), 0x17: (1, True)}  # (font bytes, has count)
BLOCK_EXT: Final = {0x20: 1, 0x21: 2, 0x22: 4}  # EXT1, EXT2, EXT4: size of the length field
BLOCK_DUPLICATE: Final = 0x40
MIN_EXT_LENGTH: Final = 3  # block type, extended type, and at least a u8 length

# IFR opcodes. The header is u8 opcode, then u8 length with the scope flag in bit 7.
OP_HEADER: Final = 2
OP_SCOPE: Final = 0x80
OP_FORM: Final = 0x01
OP_ONE_OF: Final = 0x05
OP_CHECKBOX: Final = 0x06
OP_NUMERIC: Final = 0x07
OP_ONE_OF_OPTION: Final = 0x09
OP_FORM_SET: Final = 0x0E
OP_END: Final = 0x29
OP_DEFAULT: Final = 0x5B
VARSTORE_NAME_AT: Final = {0x24: 20, 0x26: 24}  # VARSTORE, VARSTORE_EFI
QUESTION_KIND: Final[dict[int, QuestionKind]] = {OP_ONE_OF: "one_of", OP_NUMERIC: "numeric", OP_CHECKBOX: "checkbox"}
OPTION_DEFAULT: Final = 0x10
CHECKBOX_DEFAULT: Final = 0x01
STANDARD_DEFAULT_ID: Final = 0
WIDTH: Final = {0: 1, 1: 2, 2: 4, 3: 8}  # EFI_IFR_TYPE_NUM_SIZE_8..64

# Package type byte followed by FORM_SET opcode, or by equal u32 header size and string info offset.
_PKG_HINT: Final = re.compile(rb"(?=\x02\x0e|\x04([\x30-\x5f])\x00\x00\x00\1\x00\x00\x00)", re.DOTALL)
# ASRock setup strings embed escape-code markup for color and layout.
_MARKUP: Final = re.compile(r"\x1b\{[^#]*#|\x1b\[[^m]*m")
# Prompts can end in a value format glued to the name, as in "DRAM FrequencyDDR4-%d" or "DRAM Voltage%d.%03dV".
_FORMAT: Final = re.compile(r"(?<=[a-z)])[A-Z][\w.-]*$")
_FORMAT_CODE: Final = re.compile(r"%0?\d*d")


@dataclass(frozen=True, slots=True)
class VarStore:
    """A UEFI variable that holds the values of setup questions."""

    id: int
    guid: str
    name: str
    size: int


@dataclass(slots=True)
class Question:
    """One setup option and where its value is stored."""

    kind: QuestionKind
    prompt: str
    help: str
    form: str
    varstore: VarStore | None
    offset: int
    width: int
    options: dict[int, str] = field(default_factory=dict[int, str])
    minimum: int | None = None
    maximum: int | None = None
    default: int | None = None  # standard default (DefaultId 0), from option flags or a DEFAULT opcode


def _uint(b: bytes, i: int, size: int) -> int:
    return int.from_bytes(b[i : i + size], "little")


def _text(raw: bytes) -> str:
    s = " ".join(_MARKUP.sub("", raw.decode("utf-16le", "replace")).split())
    if (cut := _FORMAT_CODE.search(s)) is not None:
        s = _FORMAT.sub("", s[: cut.start()]).rstrip()
    return s


def _utf16_end(b: bytes, i: int) -> int:
    while i < len(b) and b[i : i + 2] != b"\0\0":
        i += 2
    return i


def _string_block(pkg: bytes, i: int, sid: int, strings: dict[int, str]) -> tuple[int, int] | None:
    """Parse the string block at i. Return the next (offset, string id), or None at the end or an unknown block."""
    kind, i = pkg[i], i + 1
    if kind in BLOCK_UCS2:
        font, has_count = BLOCK_UCS2[kind]
        i += font
        count = 1
        if has_count:
            count, i = _uint(pkg, i, 2), i + 2
        for _ in range(count):
            end = _utf16_end(pkg, i)
            strings[sid] = _text(pkg[i:end])
            sid, i = sid + 1, end + 2
        return i, sid
    if kind in BLOCK_SKIP:
        size = BLOCK_SKIP[kind]
        return i + size, sid + _uint(pkg, i, size)
    if kind == BLOCK_DUPLICATE:
        strings[sid] = strings.get(_uint(pkg, i, 2), "")
        return i + 2, sid + 1
    if kind in BLOCK_EXT:
        length = _uint(pkg, i + 1, BLOCK_EXT[kind])
        return None if length < MIN_EXT_LENGTH else (i - 1 + length, sid)
    return None  # END, or SCSU and font blocks, which AMI setup strings do not use


def parse_strings(pkg: bytes) -> tuple[str, dict[int, str]]:
    """Return (language, {string_id: text}) for one string package."""
    hdr_size, info_off = _uint(pkg, 4, 4), _uint(pkg, 8, 4)
    lang = pkg[STRING_LANG_AT:hdr_size].split(b"\0")[0].decode("ascii", "replace")
    strings: dict[int, str] = {}
    sid, i = 1, info_off
    while i < len(pkg) and (step := _string_block(pkg, i, sid, strings)) is not None:
        i, sid = step
    return lang, strings


def find_packages(pe: bytes) -> tuple[list[bytes], list[bytes]]:
    """Heuristically locate HII form and string packages by their headers."""
    forms: list[bytes] = []
    strings: list[bytes] = []
    for m in _PKG_HINT.finditer(pe):
        i = m.start() - 3
        if i < 0:
            continue
        ptype, length = pe[i + 3], _uint(pe, i, 3)
        if not MIN_PKG_LENGTH <= length <= len(pe) - i:
            continue
        pkg = pe[i : i + length]
        if ptype == PKG_FORMS and pkg[4] == OP_FORM_SET and pkg[5] & OP_SCOPE and pkg[-2] == OP_END:
            forms.append(pkg)
        elif ptype == PKG_STRINGS:
            hdr_size, info_off = _uint(pkg, 4, 4), _uint(pkg, 8, 4)
            lang = pkg[STRING_LANG_AT : STRING_LANG_AT + 2]
            if hdr_size == info_off and MIN_PKG_LENGTH <= hdr_size < MAX_STRING_HEADER and lang.isalpha():
                strings.append(pkg)
    return forms, strings


def _string(strings: dict[int, str], sid: int) -> str:
    return strings.get(sid, f"<str {sid:#x}>")


def _varstore(op: int, body: bytes) -> VarStore:
    name = body[VARSTORE_NAME_AT[op] :].split(b"\0")[0].decode("ascii", "replace")
    return VarStore(
        _uint(body, 16, 2), str(uuid.UUID(bytes_le=body[:16])), name, _uint(body, VARSTORE_NAME_AT[op] - 2, 2)
    )


def _question(op: int, body: bytes, form: str, stores: dict[int, VarStore], strings: dict[int, str]) -> Question:
    kind = QUESTION_KIND[op]
    prompt, help_text = _string(strings, _uint(body, 0, 2)), _string(strings, _uint(body, 2, 2))
    store, offset = stores.get(_uint(body, 6, 2)), _uint(body, 8, 2)
    if kind == "checkbox":
        options = {0: "Disabled", 1: "Enabled"}
        return Question(kind, prompt, help_text, form, store, offset, 1, options, default=body[11] & CHECKBOX_DEFAULT)
    width = WIDTH[body[11] & 0x0F]
    minimum, maximum = _uint(body, 12, width), _uint(body, 12 + width, width)
    return Question(kind, prompt, help_text, form, store, offset, width, minimum=minimum, maximum=maximum)


def _apply_child(op: int, body: bytes, q: Question, strings: dict[int, str]) -> None:
    """Add a ONE_OF_OPTION or DEFAULT opcode found inside a question's scope."""
    if op == OP_ONE_OF_OPTION and body[3] in WIDTH:
        value = _uint(body, 4, WIDTH[body[3]])
        q.options[value] = _string(strings, _uint(body, 0, 2))
        if body[2] & OPTION_DEFAULT:
            q.default = value
    elif op == OP_DEFAULT and _uint(body, 0, 2) == STANDARD_DEFAULT_ID and body[2] in WIDTH:
        q.default = _uint(body, 3, WIDTH[body[2]])


def parse_forms(pkg: bytes, strings: dict[int, str]) -> list[Question]:
    """Return the one-of, numeric and checkbox questions in one form package."""
    stores: dict[int, VarStore] = {}
    questions: list[Question] = []
    stack: list[Question | None] = []  # open scopes; None for scopes that are not questions
    form, i = "", PKG_HEADER
    while i + OP_HEADER <= len(pkg):
        op, length, scope = pkg[i], pkg[i + 1] & ~OP_SCOPE, pkg[i + 1] & OP_SCOPE
        if length < OP_HEADER:
            break
        body = pkg[i + OP_HEADER : i + length]
        q = None
        if op == OP_FORM:
            form = _string(strings, _uint(body, 2, 2))
        elif op in VARSTORE_NAME_AT:
            store = _varstore(op, body)
            stores[store.id] = store
        elif op in QUESTION_KIND:
            q = _question(op, body, form, stores, strings)
            questions.append(q)
        elif stack and (parent := stack[-1]) is not None:
            _apply_child(op, body, parent, strings)
        if op == OP_END:
            stack = stack[:-1]
        elif scope:
            stack.append(q)
        i += length
    return questions


def questions(pe: bytes, language: str = "en-US") -> list[Question]:
    """Return every setup question in a PE image, with text in the given language if present."""
    forms, string_pkgs = find_packages(pe)
    tables = dict(parse_strings(p) for p in string_pkgs)
    strings = tables.get(language) or next(iter(tables.values()), dict[int, str]())
    return [q for f in forms for q in parse_forms(f, strings)]
