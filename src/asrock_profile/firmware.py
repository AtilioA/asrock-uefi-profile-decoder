"""Find DXE modules (UI name + PE32 body) in a UEFI image, using the uefi-firmware library."""
import struct
from dataclasses import dataclass

from uefi_firmware import uefi

SEC_PE32, SEC_UI = 0x10, 0x15


@dataclass
class Module:
    name: str
    guid: str
    pe: bytes


def _walk(obj, cls, out):
    if isinstance(obj, cls):
        out.append(obj)
    for child in getattr(obj, "objects", None) or []:
        if child is not None:
            _walk(child, cls, out)
    return out


def modules(image: bytes) -> list[Module]:
    """Return every FFS file that has a PE32 section. Full-flash images (with AMD PSP data) are scanned for volumes."""
    found, pos = [], 0
    while (pos := image.find(b"_FVH", pos)) != -1:
        start, pos = pos - 0x28, pos + 4
        if start < 0:
            continue
        length = struct.unpack_from("<Q", image, start + 0x20)[0]
        if not 0x48 <= length <= len(image) - start:
            continue
        fv = uefi.FirmwareVolume(image[start:start + length])
        if fv.process():
            for f in _walk(fv, uefi.FirmwareFile, []):
                secs = _walk(f, uefi.FirmwareFileSystemSection, [])
                ui = next((s.name for s in secs if s.type == SEC_UI), "")
                for s in secs:
                    if s.type == SEC_PE32:
                        found.append(Module(ui, f.guid_label, bytes(s.data)))
            pos = start + length
    return found
