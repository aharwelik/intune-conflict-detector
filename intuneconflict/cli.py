#!/usr/bin/env python3
"""Command line interface for intune-conflict-detector.

    python -m intuneconflict scan <export.json> [--json] [--strict]

Exit code is 1 when conflicts are found (or duplicates too, with --strict),
0 when clean, 2 on usage or parse error. Usable as a CI gate on a committed
Intune configuration export.
"""
from __future__ import annotations

import json
import sys

from . import detect


def _fmt_finding(f: dict) -> str:
    head = f"[{f['severity'].upper()}] {f['kind']}  {f['setting_id']}"
    lines = [head]
    for p in f["policies"]:
        lines.append(f"    - {p['name']} ({p['type']}) = {p['value']!r}")
    lines.append(f"    overlap: {f['overlap']}")
    if f.get("native_invisible"):
        lines.append("    note: not visible in the native Intune conflict report")
    if f.get("note"):
        lines.append(f"    note: {f['note']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in {"-h", "--help"}:
        print(__doc__)
        return 2
    if argv[0] != "scan":
        print(__doc__)
        return 2

    args = argv[1:]
    as_json = "--json" in args
    strict = "--strict" in args
    paths = [a for a in args if not a.startswith("-")]
    if len(paths) != 1:
        print(__doc__)
        return 2

    try:
        with open(paths[0], "r", encoding="utf-8") as fh:
            export = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: could not read export: {exc}", file=sys.stderr)
        return 2

    result = detect(export)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        s = result["stats"]
        print("Intune configuration conflict scan")
        print(
            f"  policies={s['policies']}  canonical settings={s['canonical_settings']}  "
            f"skipped (no identity)={s['settings_skipped_no_identity']}"
        )
        print(
            f"  conflicts={s['conflicts']}  duplicates={s['duplicates']}  "
            f"native-invisible conflicts={s['native_invisible_conflicts']}"
        )
        if result["conflicts"]:
            print("\nCONFLICTS")
            for f in result["conflicts"]:
                print(_fmt_finding(f))
        if result["duplicates"]:
            print("\nDUPLICATES")
            for f in result["duplicates"]:
                print(_fmt_finding(f))
        if not result["conflicts"] and not result["duplicates"]:
            print("\nclean: no overlapping conflicts or duplicates found.")

    failed = bool(result["conflicts"]) or (strict and bool(result["duplicates"]))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
