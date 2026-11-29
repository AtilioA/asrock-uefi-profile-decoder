"""Find DXE modules (UI name + PE32 body) in a UEFI image, using the uefi-firmware library."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from uefi_firmware import uefi
from uefi_firmware.base import FirmwareObject

SEC_PE32: Final = 0x10
SEC_UI: Final = 0x15
FV_SIGNATURE: Final = b"_FVH"
FV_SIGNATURE_AT: Final = 0x28  # offset of the signature in the volume header
FV_LENGTH_AT: Final = 0x20  # u64 volume length
FV_HEADER: Final = 0x48


@dataclass(frozen=True, slots=True)
class Module:
    """A firmware file with a PE32 image, named by its UI section."""

    name: str
    guid: str
    pe: bytes


def _walk[T: FirmwareObject](obj: FirmwareObject, cls: type[T]) -> Iterator[T]:
    if isinstance(obj, cls):
        yield obj
    for child in obj.objects:
        if child is not None:
            yield from _walk(child, cls)


def _volume_modules(fv: uefi.FirmwareVolume) -> Iterator[Module]:
    for f in _walk(fv, uefi.FirmwareFile):
        secs = list(_walk(f, uefi.FirmwareFileSystemSection))
        ui = next((s.name or "" for s in secs if s.type == SEC_UI), "")
        yield from (Module(ui, f.guid_label, s.data or b"") for s in secs if s.type == SEC_PE32)


def modules(image: bytes) -> list[Module]:
    """Return every FFS file that has a PE32 section. Full-flash images (with AMD PSP data) are scanned for volumes."""
    found: list[Module] = []
    pos = 0
    while (pos := image.find(FV_SIGNATURE, pos)) != -1:
        start, pos = pos - FV_SIGNATURE_AT, pos + len(FV_SIGNATURE)
        if start < 0:
            continue
        length = int.from_bytes(image[start + FV_LENGTH_AT : start + FV_LENGTH_AT + 8], "little")
        if not FV_HEADER <= length <= len(image) - start:
            continue
        fv = uefi.FirmwareVolume(image[start : start + length])
        if fv.process():
            found.extend(_volume_modules(fv))
            pos = start + length
    return found
