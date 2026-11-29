import struct

from asrock_profile.ifr import find_packages, parse_forms, parse_strings

LANG_AT, HDR = 0x2E, 0x34


def ucs2(text: str) -> bytes:
    return text.encode("utf-16le") + b"\0\0"


def string_pkg(blocks: bytes) -> bytes:
    hdr = struct.pack("<II", HDR, HDR).ljust(LANG_AT - 4, b"\0") + b"en-US\0"
    body = hdr.ljust(HDR - 4, b"\0") + blocks
    return (len(body) + 4).to_bytes(3, "little") + b"\x04" + body


def op(code: int, body: bytes = b"", *, scope: bool = False) -> bytes:
    return bytes([code, (len(body) + 2) | (0x80 if scope else 0)]) + body


def form_pkg(ops: bytes) -> bytes:
    body = op(0x0E, bytes(16) + struct.pack("<HHB", 0, 0, 0), scope=True) + ops + op(0x29)
    return (len(body) + 4).to_bytes(3, "little") + b"\x02" + body


def question(prompt: int, vid: int, offset: int) -> bytes:
    return struct.pack("<HHHHHB", prompt, 0, 1, vid, offset, 0)


def test_strings_strip_markup_formats_and_honor_skips() -> None:
    pkg = string_pkg(
        b"\x14"
        + ucs2("\x1b[1mCSM\x1b[0m")
        + b"\x10\x02"
        + b"\x14"
        + ucs2("DRAM FrequencyDDR4-%d")
        + b"\x14"
        + ucs2("DRAM Voltage%d.%03dV")
        + b"\x00"
    )
    lang, strings = parse_strings(pkg)
    assert lang == "en-US"
    assert strings == {1: "CSM", 4: "DRAM Frequency", 5: "DRAM Voltage"}


def test_strings_stop_on_malformed_ext_block() -> None:
    _, strings = parse_strings(string_pkg(b"\x14" + ucs2("A") + b"\x20\x00\x01"))
    assert strings == {1: "A"}


def test_forms_read_varstore_questions_and_defaults() -> None:
    ops = (
        op(0x24, bytes(16) + struct.pack("<HH", 7, 32) + b"Setup\0")
        + op(0x01, struct.pack("<HH", 1, 1), scope=True)
        + op(0x05, question(2, 7, 0x10) + bytes([0x00, 0, 2, 1]), scope=True)
        + op(0x09, struct.pack("<HBBB", 3, 0x00, 0, 0))
        + op(0x09, struct.pack("<HBBB", 4, 0x10, 0, 1))
        + op(0x29)
        + op(0x06, question(5, 7, 0x11) + bytes([0x01]))
        + op(0x07, question(6, 7, 0x12) + bytes([0x01]) + struct.pack("<HHH", 900, 1500, 10), scope=True)
        + op(0x5B, struct.pack("<HBH", 0, 1, 1200))
        + op(0x29)
        + op(0x29)
    )
    strings = {1: "Main", 2: "CSM", 3: "Disabled", 4: "Enabled", 5: "Fast Boot", 6: "DRAM Voltage"}
    one_of, checkbox, numeric = parse_forms(form_pkg(ops), strings)

    assert (one_of.form, one_of.prompt, one_of.offset, one_of.width) == ("Main", "CSM", 0x10, 1)
    assert one_of.varstore is not None
    assert (one_of.varstore.name, one_of.varstore.size) == ("Setup", 32)
    assert one_of.options == {0: "Disabled", 1: "Enabled"}
    assert one_of.default == 1
    assert (checkbox.kind, checkbox.default) == ("checkbox", 1)
    assert (numeric.width, numeric.minimum, numeric.maximum, numeric.default) == (2, 900, 1500, 1200)


def test_find_packages_locates_both_kinds_inside_noise() -> None:
    strings = string_pkg(b"\x14" + ucs2("A") + b"\x00")
    forms = form_pkg(op(0x24, bytes(16) + struct.pack("<HH", 7, 32) + b"Setup\0"))
    forms_found, strings_found = find_packages(b"\xff" * 9 + strings + b"\x00" * 5 + forms + b"\xff" * 9)
    assert forms_found == [forms]
    assert strings_found == [strings]
