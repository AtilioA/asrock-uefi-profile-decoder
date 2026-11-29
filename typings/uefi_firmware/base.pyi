# Partial stubs for the uefi-firmware members this project uses.
class FirmwareObject:
    data: bytes | None
    guid: bytes | None
    @property
    def name(self) -> str | None: ...
    @property
    def objects(self) -> list[FirmwareObject | None]: ...
    @property
    def guid_label(self) -> str: ...
