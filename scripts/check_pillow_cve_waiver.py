#!/usr/bin/env python3
"""Fail closed when the temporary Pillow CVE waiver needs to be revisited."""

from __future__ import annotations

import re
import sys
from pathlib import Path

LOCKFILE = Path(sys.argv[1] if len(sys.argv) > 1 else "requirements.txt")
WAIVED_ADVISORY = "CVE-2026-137940"
LAST_AFFECTED = (13, 0, 0)


def main() -> int:
    if not LOCKFILE.is_file():
        print(f"Dependency lock not found: {LOCKFILE}", file=sys.stderr)
        return 2

    matches = re.findall(
        r"(?im)^pillow==([0-9]+(?:\.[0-9]+){1,3})\s*(?:\\)?\s*$",
        LOCKFILE.read_text(encoding="utf-8"),
    )
    if len(matches) != 1:
        print(
            f"{WAIVED_ADVISORY}: expected exactly one Pillow pin in {LOCKFILE}; "
            "remove the audit waiver if Pillow is no longer present.",
            file=sys.stderr,
        )
        return 1

    version = tuple(int(part) for part in matches[0].split("."))
    if version > LAST_AFFECTED:
        print(
            f"{WAIVED_ADVISORY}: Pillow {matches[0]} is newer than the last "
            "affected release 13.0.0. Remove the pip-audit ignore and verify "
            "the advisory is resolved.",
            file=sys.stderr,
        )
        return 1

    print(
        f"Temporary {WAIVED_ADVISORY} waiver applies only to the pinned "
        f"Pillow {matches[0]}; review the documented risk acceptance."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
