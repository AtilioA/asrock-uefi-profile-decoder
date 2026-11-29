"""Parse HII string and IFR form packages (UEFI spec, "Human Interface Infrastructure") found inside a PE image."""
import re
import struct
import uuid
from dataclasses import dataclass, field

PKG_FORMS, PKG_STRINGS = 0x02, 0x04
OP_FORM, OP_ONE_OF, OP_CHECKBOX, OP_NUMERIC, OP_ONE_OF_OPTION = 0x01, 0x05, 0x06, 0x07, 0x09
OP_FORM_SET, OP_VARSTORE, OP_VARSTORE_EFI, OP_END, OP_DEFAULT = 0x0E, 0x24, 0x26, 0x29, 0x5B
OPTION_DEFAULT, CHECKBOX_DEFAULT = 0x10, 0x01
WIDTH = {0: 1, 1: 2, 2: 4, 3: 8}
VALUE_FMT = {0: "B", 1: "H", 2: "I", 3: "Q"}  # EFI_IFR_TYPE_NUM_SIZE_8..64
# Package type byte followed by FORM_SET opcode, or by equal u32 header size and string info offset.
_PKG_HINT = re.compile(rb"(?=\x02\x0e|\x04([\x30-\x5f])\x00\x00\x00\1\x00\x00\x00)", re.S)
# ASRock setup strings embed escape-code markup for color and layout.
_MARKUP = re.compile(r"\x1b\{[^#]*#|\x1b\[[^m]*m")
# Prompts can end in a value format glued to the name, as in "DRAM FrequencyDDR4-%d" or "DRAM Voltage%d.%03dV".
_FORMAT = re.compile(r"(?<=[a-z)])[A-Z][\w.-]*$")


def _text(raw: bytes) -> str:
    s = " ".join(_MARKUP.sub("", raw.decode("utf-16le", "replace")).split())
    if (cut := re.search(r"%0?\d*d", s)) is not None:
        s = _FORMAT.sub("", s[:cut.start()]).rstrip()
    return s


@dataclass
class VarStore:
    id: int
    guid: str
    name: str
    size: int


@dataclass
class Question:
    kind: str  # one_of | numeric | checkbox
    prompt: str
    help: str
    form: str
    varstore: VarStore | None
    offset: int
    width: int
    options: dict[int, str] = field(default_factory=dict)
    minimum: int | None = None
    maximum: int | None = None
    default: int | None = None  # standard default (DefaultId 0), from option flags or a DEFAULT opcode


def parse_strings(pkg: bytes) -> tuple[str, dict[int, str]]:
    """Return (language, {string_id: text}) for one string package."""
    hdr_size, info_off = struct.unpack_from("<II", pkg, 4)
    lang = pkg[0x2E:hdr_size].split(b"\0")[0].decode("ascii", "replace")
    strings, sid, i = {}, 1, info_off
    while i < len(pkg):
        bt = pkg[i]
        i += 1
        if bt == 0x00:  # END
            break
        if bt in (0x14, 0x15):  # UCS2 / UCS2_FONT
            if bt == 0x15:
                i += 1
            end = _utf16_end(pkg, i)
            strings[sid] = _text(pkg[i:end])
            sid, i = sid + 1, end + 2
        elif bt in (0x16, 0x17):  # STRINGS_UCS2 / STRINGS_UCS2_FONT
            if bt == 0x17:
                i += 1
            count = struct.unpack_from("<H", pkg, i)[0]
            i += 2
            for _ in range(count):
                end = _utf16_end(pkg, i)
                strings[sid] = _text(pkg[i:end])
                sid, i = sid + 1, end + 2
        elif bt in (0x10, 0x11):  # SKIP1 / SKIP2
            sid += pkg[i] if bt == 0x10 else struct.unpack_from("<H", pkg, i)[0]
            i += 1 if bt == 0x10 else 2
        elif bt == 0x40:  # DUPLICATE
            dup = struct.unpack_from("<H", pkg, i)[0]
            strings[sid] = strings.get(dup, "")
            sid, i = sid + 1, i + 2
        elif bt in (0x20, 0x21, 0x22):  # EXT1/2/4: skip by declared length
            i += 1
            length = {0x20: lambda: pkg[i], 0x21: lambda: struct.unpack_from("<H", pkg, i)[0],
                      0x22: lambda: struct.unpack_from("<I", pkg, i)[0]}[bt]()
            if length < 3:  # malformed block; a smaller length would not advance
                break
            i += length - 2
        else:  # SCSU or font variants are not used by AMI setup strings
            break
    return lang, strings


def _utf16_end(b: bytes, i: int) -> int:
    while i < len(b) and b[i:i + 2] != b"\0\0":
        i += 2
    return i


def find_packages(pe: bytes) -> tuple[list[bytes], list[bytes]]:
    """Heuristically locate HII form and string packages by their headers."""
    forms, strings = [], []
    for m in _PKG_HINT.finditer(pe):
        i = m.start() - 3
        if i < 0:
            continue
        ptype = pe[i + 3]
        length = int.from_bytes(pe[i:i + 3], "little")
        if not 0x30 <= length <= len(pe) - i:
            continue
        if ptype == PKG_FORMS and pe[i + 4] == OP_FORM_SET and pe[i + 5] & 0x80 and pe[i + length - 2] == OP_END:
            forms.append(pe[i:i + length])
        elif ptype == PKG_STRINGS:
            hdr_size, info_off = struct.unpack_from("<II", pe, i + 4)
            if hdr_size == info_off and 0x30 <= hdr_size < 0x60 and pe[i + 0x2E:i + 0x30].isalpha():
                strings.append(pe[i:i + length])
    return forms, strings


def parse_forms(pkg: bytes, strings: dict[int, str]) -> list[Question]:
    s = lambda sid: strings.get(sid, f"<str {sid:#x}>")
    stores: dict[int, VarStore] = {}
    questions: list[Question] = []
    form, stack, i = "", [], 4
    while i + 2 <= len(pkg):
        op, ln = pkg[i], pkg[i + 1] & 0x7F
        scope = pkg[i + 1] & 0x80
        if ln < 2:
            break
        body = pkg[i + 2:i + ln]
        q = None
        if op == OP_FORM:
            form = s(struct.unpack_from("<H", body, 2)[0])
        elif op == OP_VARSTORE:
            vid, size = struct.unpack_from("<HH", body, 16)
            stores[vid] = VarStore(vid, str(uuid.UUID(bytes_le=body[:16])), body[20:].split(b"\0")[0].decode(), size)
        elif op == OP_VARSTORE_EFI:
            vid, _attr, size = struct.unpack_from("<HIH", body, 16)
            stores[vid] = VarStore(vid, str(uuid.UUID(bytes_le=body[:16])), body[24:].split(b"\0")[0].decode(), size)
        elif op in (OP_ONE_OF, OP_NUMERIC, OP_CHECKBOX):
            prompt, hlp, _qid, vid, off, _qf = struct.unpack_from("<HHHHHB", body, 0)
            if op == OP_CHECKBOX:
                q = Question("checkbox", s(prompt), s(hlp), form, stores.get(vid), off, 1, {0: "Disabled", 1: "Enabled"},
                             default=body[11] & CHECKBOX_DEFAULT)
            else:
                width = WIDTH[body[11] & 0x0F]
                fmt = {1: "B", 2: "H", 4: "I", 8: "Q"}[width]
                mn, mx = struct.unpack_from(f"<{fmt}{fmt}", body, 12)
                q = Question("one_of" if op == OP_ONE_OF else "numeric", s(prompt), s(hlp), form,
                             stores.get(vid), off, width, minimum=mn, maximum=mx)
            questions.append(q)
        elif op == OP_ONE_OF_OPTION and stack and isinstance(stack[-1], Question):
            text, flags, vtype = struct.unpack_from("<HBB", body, 0)
            if vtype <= 3:
                value = struct.unpack_from(f"<{VALUE_FMT[vtype]}", body, 4)[0]
                stack[-1].options[value] = s(text)
                if flags & OPTION_DEFAULT:
                    stack[-1].default = value
        elif op == OP_DEFAULT and stack and isinstance(stack[-1], Question):
            default_id, vtype = struct.unpack_from("<HB", body, 0)
            if default_id == 0 and vtype <= 3:
                stack[-1].default = struct.unpack_from(f"<{VALUE_FMT[vtype]}", body, 3)[0]
        if op == OP_END:
            if stack:
                stack.pop()
        elif scope:
            stack.append(q if q else op)
        i += ln
    return questions


def questions(pe: bytes, language: str = "en-US") -> list[Question]:
    forms, string_pkgs = find_packages(pe)
    tables = dict(parse_strings(p) for p in string_pkgs)
    strings = tables.get(language) or next(iter(tables.values()), {})
    return [q for f in forms for q in parse_forms(f, strings)]
