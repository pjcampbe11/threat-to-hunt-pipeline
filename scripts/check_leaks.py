#!/usr/bin/env python3
"""
check_leaks.py - make sure no private name ends up in this repo.

The examples in docs/hunt-intake.md were drawn from private hunt-planning notes. Those
notes named an employer, its teams and its people. None of that belongs in a public repo,
so this check looks for every marker and fails if it finds one.

Where the markers come from (first one found wins):
  1. --markers FILE
  2. the LEAK_MARKERS environment variable (one marker per line, or comma separated);
     in GitHub Actions set it from a repository secret so the names stay private
  3. .leak-markers in the repo root (gitignored, so it never gets committed)

With no markers at all the check says so and exits 0: there is nothing to compare against,
and failing would only teach people to ignore it.

Matching is case-insensitive. A marker made only of letters, digits and spaces must match
as whole words (a marker "Ann" does not hit "annual"); any other marker is matched as plain text.

Usage:
  python3 scripts/check_leaks.py              # scan every file under the repo root
  python3 scripts/check_leaks.py --markers my-list.txt

Exit codes: 0 clean (or no markers), 1 a marker was found.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER_FILE = ROOT / ".leak-markers"

# Folders and files that are never part of the published repo, or that would always match.
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".pytest_cache"}
SKIP_FILES = {MARKER_FILE.name}


def parse(text: str) -> list[str]:
    """Split marker text into a clean list: one per line or per comma, # comments dropped."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0] if not line.lstrip().startswith("#") else ""
        for part in line.split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def load_markers(arg: str | None) -> tuple[list[str], str]:
    if arg:
        return parse(Path(arg).read_text(encoding="utf-8")), arg
    env = os.environ.get("LEAK_MARKERS", "")
    if env.strip():
        return parse(env), "LEAK_MARKERS"
    if MARKER_FILE.exists():
        return parse(MARKER_FILE.read_text(encoding="utf-8")), MARKER_FILE.name
    return [], ""


def compile_marker(m: str) -> re.Pattern:
    if re.fullmatch(r"[A-Za-z0-9 ]+", m):
        # Whole words only, so short names don't hit inside ordinary words.
        return re.compile(r"(?<![A-Za-z0-9])" + re.escape(m) + r"(?![A-Za-z0-9])", re.I)
    return re.compile(re.escape(m), re.I)


def files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name in SKIP_FILES:
                continue
            yield Path(dirpath) / name


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--markers", help="file with one marker per line")
    ap.add_argument("--root", default=str(ROOT), help="folder to scan (default: repo root)")
    a = ap.parse_args()

    markers, where = load_markers(a.markers)
    if not markers:
        print("no leak markers configured (no --markers, LEAK_MARKERS or .leak-markers); nothing checked")
        return 0

    pats = [(m, compile_marker(m)) for m in markers]
    hits = 0
    scanned = 0
    for f in files(Path(a.root)):
        try:
            text = f.read_bytes().decode("utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        for n, line in enumerate(text.splitlines(), 1):
            for m, p in pats:
                if p.search(line):
                    hits += 1
                    # Print where, not the marker itself, so CI logs don't leak it either.
                    print(f"LEAK  {f.relative_to(a.root)}:{n}  matches marker #{markers.index(m) + 1}")
    if hits:
        print(f"{hits} hit(s) for {len(markers)} markers from {where}")
        return 1
    print(f"no leaks: {len(markers)} markers from {where}, {scanned} files scanned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
