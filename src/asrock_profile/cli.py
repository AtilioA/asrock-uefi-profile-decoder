"""Command line: asrock-profile BIOS PROFILE [--changed] [--find TEXT] [--csv FILE]."""

import argparse
import csv
import sys
from dataclasses import asdict, fields
from pathlib import Path

from . import firmware, ifr
from .profile import Setting, decode, read_profile


class _Args(argparse.Namespace):
    # Defaults only satisfy the type checker; parse_args sets every field.
    bios: Path = Path()
    profile: Path = Path()
    changed: bool = False
    find: str | None = None
    csv: Path | None = None


def _parse(argv: list[str] | None) -> _Args:
    ap = argparse.ArgumentParser(
        prog="asrock-profile", description="Show the settings in an ASRock UEFI setup profile."
    )
    ap.add_argument("bios", type=Path, help="BIOS image for your board, same version that saved the profile")
    ap.add_argument("profile", type=Path, help="profile file saved from the UEFI setup")
    ap.add_argument("--changed", action="store_true", help="show only settings that differ from the BIOS default")
    ap.add_argument("--find", metavar="TEXT", help="show only settings whose menu or name contains TEXT")
    ap.add_argument("--csv", metavar="FILE", type=Path, help="write the settings to a CSV file")
    return ap.parse_args(argv, namespace=_Args())


def _select(settings: list[Setting], args: _Args) -> list[Setting]:
    if args.changed:
        settings = [s for s in settings if s.changed]
    if args.find:
        needle = args.find.lower()
        settings = [s for s in settings if needle in s.form.lower() or needle in s.prompt.lower()]
    return settings


def _write_csv(path: Path, settings: list[Setting]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[x.name for x in fields(Setting)])
        writer.writeheader()
        writer.writerows(asdict(s) for s in settings)


def main(argv: list[str] | None = None) -> int:
    """Run the command line tool. Return the process exit code."""
    args = _parse(argv)
    try:
        prof = read_profile(args.profile.read_bytes())
        bios = args.bios.read_bytes()
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"Profile: board {prof.board}, BIOS {prof.version}", file=sys.stderr)
    if prof.board and prof.board.encode() not in bios:
        print(
            f"warning: the BIOS image does not contain board ID {prof.board}. Is it the BIOS for this board?",
            file=sys.stderr,
        )

    settings, warnings = decode((q for m in firmware.modules(bios) for q in ifr.questions(m.pe)), prof)
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if not settings:
        print("error: no settings decoded. Check that the BIOS image matches the profile.", file=sys.stderr)
        return 1

    settings = _select(settings, args)
    if args.csv:
        _write_csv(args.csv, settings)
        print(f"Wrote {len(settings)} settings to {args.csv}", file=sys.stderr)
        return 0
    for s in settings:
        default = f"  (default: {s.default_text})" if s.changed else ""
        print(f"{s.form} > {s.prompt}: {s.value_text}{default}")
    print(f"{len(settings)} settings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
