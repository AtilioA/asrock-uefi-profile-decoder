"""Command line: asrock-profile BIOS PROFILE [--changed] [--find TEXT] [--csv FILE]."""
import argparse
import csv
import sys
from dataclasses import asdict
from pathlib import Path

from . import firmware, ifr
from .profile import decode, read_profile


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="asrock-profile", description="Show the settings in an ASRock UEFI setup profile.")
    ap.add_argument("bios", type=Path, help="BIOS image for your board, same version that saved the profile")
    ap.add_argument("profile", type=Path, help="profile file saved from the UEFI setup")
    ap.add_argument("--changed", action="store_true", help="show only settings that differ from the BIOS default")
    ap.add_argument("--find", metavar="TEXT", help="show only settings whose menu or name contains TEXT")
    ap.add_argument("--csv", metavar="FILE", type=Path, help="write the settings to a CSV file")
    args = ap.parse_args(argv)

    try:
        prof = read_profile(args.profile.read_bytes())
        bios = args.bios.read_bytes()
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"Profile: board {prof.board}, BIOS {prof.version}", file=sys.stderr)
    if prof.board and prof.board.encode() not in bios:
        print(f"warning: the BIOS image does not contain board ID {prof.board}. Is it the BIOS for this board?",
              file=sys.stderr)

    settings, warnings = decode((q for m in firmware.modules(bios) for q in ifr.questions(m.pe)), prof)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    if not settings:
        print("error: no settings decoded. Check that the BIOS image matches the profile.", file=sys.stderr)
        return 1
    if args.changed:
        settings = [s for s in settings if s.changed]
    if args.find:
        needle = args.find.lower()
        settings = [s for s in settings if needle in s.form.lower() or needle in s.prompt.lower()]

    if args.csv:
        with args.csv.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["form", "prompt", "value", "value_text", "default_text", "changed"])
            w.writeheader()
            w.writerows(asdict(s) for s in settings)
        print(f"Wrote {len(settings)} settings to {args.csv}", file=sys.stderr)
        return 0
    for s in settings:
        default = f"  (default: {s.default_text})" if s.changed else ""
        print(f"{s.form} > {s.prompt}: {s.value_text}{default}")
    print(f"{len(settings)} settings", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
