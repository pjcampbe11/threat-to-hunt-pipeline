#!/usr/bin/env python3
"""
split_output.py - turn the generator prompt's answer into real files on disk.

The prompt in velociraptor-detection-stack (prompts/detection-repo-generator.md) asks the
model to print every file in full, each one starting with a line like:

    === rules/sigma/proc_creation_win_example.yml ===

This script reads that text and writes each block to <out-dir>/<path>. It exists so nobody
copies forty files out of a chat window by hand, and so the automated version of the
pipeline (azure/github-actions/generate-detection-repo.yml) can do the same thing.

It is deliberately strict, because the input is model output and model output is untrusted:
  - A path must be relative, use forward slashes, and stay inside <out-dir>
    (no "..", no "C:\\", no leading "/"). A bad path stops the whole run.
  - Only the folders the repo contract allows are written (README.md, LICENSE,
    CHANGELOG.md, iocs/, rules/, queries/, velociraptor/, docs/, tests/fixtures/).
    Anything else is reported and skipped, so a draft can't drop a .github/workflows file
    or a script into the new repo without someone noticing.
  - The same path twice is an error (the model repeated itself; read the draft again).
  - Existing files are never overwritten unless you pass --force.
  - Markdown code fences that some models wrap around a whole file are removed.

Usage:
    python3 scripts/split_output.py draft.txt --out ../acme-rce-detection
    python3 scripts/split_output.py draft.txt --out ../acme-rce-detection --dry-run

Exit codes: 0 written (or would be written), 1 nothing usable found, 2 unsafe or duplicate path.
Standard library only.
"""
import argparse
import re
import sys
from pathlib import Path, PurePosixPath

# "=== some/path.ext ===" on a line of its own. Spaces around the path are optional.
HEADER = re.compile(r"^===\s*(?P<path>[^=\s][^=]*?)\s*===\s*$")

# Top-level names the repo contract (docs/repo-contract.md in the stack) allows.
ALLOWED_FILES = {"README.md", "LICENSE", "CHANGELOG.md"}
ALLOWED_DIRS = {"iocs", "rules", "queries", "velociraptor", "docs", "tests"}


class UnsafePath(ValueError):
    """Raised for a path that could write outside the output folder."""


def check_path(raw: str) -> PurePosixPath:
    """Return the path as a PurePosixPath, or raise UnsafePath.

    We parse with PurePosixPath (forward slashes) on purpose: the contract uses forward
    slashes, and a backslash or a drive letter in a path means something is off."""
    if "\\" in raw or re.match(r"^[A-Za-z]:", raw):
        raise UnsafePath(f"{raw!r}: use a relative path with forward slashes")
    p = PurePosixPath(raw)
    if p.is_absolute() or any(part in ("..", "") for part in p.parts):
        raise UnsafePath(f"{raw!r}: absolute paths and '..' are not allowed")
    return p


def allowed(p: PurePosixPath) -> bool:
    """True when the repo contract has a place for this path."""
    if len(p.parts) == 1:
        return p.name in ALLOWED_FILES
    if p.parts[0] == "tests":
        # Only tests/fixtures/ is part of the contract (benign strings YARA must match).
        return len(p.parts) > 2 and p.parts[1] == "fixtures"
    return p.parts[0] in ALLOWED_DIRS


def strip_fence(lines):
    """Remove one wrapping ``` fence pair if the whole block is inside it."""
    body = list(lines)
    while body and not body[0].strip():
        body.pop(0)
    while body and not body[-1].strip():
        body.pop()
    if len(body) >= 2 and body[0].lstrip().startswith("```") and body[-1].strip() == "```":
        body = body[1:-1]
    return body


def parse(text: str):
    """Split the model's answer into (path, content) pairs, in order.

    Text before the first header (the model's chatter) is ignored. A file's content is
    everything up to the next header line."""
    blocks, current, buf = [], None, []
    for line in text.splitlines():
        m = HEADER.match(line.strip())
        if m:
            if current is not None:
                blocks.append((current, buf))
            current, buf = m.group("path").strip(), []
        elif current is not None:
            buf.append(line)
    if current is not None:
        blocks.append((current, buf))
    out = []
    for path, lines in blocks:
        body = strip_fence(lines)
        out.append((path, "\n".join(body) + "\n" if body else ""))
    return out


def plan(text: str):
    """Check every block and return (writes, skipped, errors) without touching disk."""
    writes, skipped, errors, seen = [], [], [], set()
    for raw, content in parse(text):
        try:
            p = check_path(raw)
        except UnsafePath as e:
            errors.append(str(e))
            continue
        if str(p) in seen:
            errors.append(f"{raw!r}: appears more than once in the draft")
            continue
        seen.add(str(p))
        if not allowed(p):
            skipped.append(str(p))
            continue
        writes.append((p, content))
    return writes, skipped, errors


def main(argv=None):
    ap = argparse.ArgumentParser(description="Write the files from a generator-prompt answer.")
    ap.add_argument("draft", type=Path, help="text file holding the model's full answer")
    ap.add_argument("--out", type=Path, required=True, help="folder for the new repo")
    ap.add_argument("--dry-run", action="store_true", help="list what would be written")
    ap.add_argument("--force", action="store_true", help="overwrite files that already exist")
    a = ap.parse_args(argv)

    writes, skipped, errors = plan(a.draft.read_text(encoding="utf-8"))
    for e in errors:
        print(f"refused: {e}")
    if errors:
        print("Nothing written. Fix the draft (or ask the model again) and rerun.")
        return 2
    for s in skipped:
        print(f"skipped (not part of the repo contract): {s}")
    if not writes:
        print("No '=== path ===' blocks found.")
        return 1
    root = a.out.resolve()
    for p, content in writes:
        dest = root / p
        # Belt and braces: resolve and make sure we are still inside the output folder.
        if root not in dest.resolve().parents:
            print(f"refused: {p} resolves outside {root}")
            return 2
        if dest.exists() and not a.force:
            print(f"exists, not overwritten (use --force): {p}")
            continue
        if a.dry_run:
            print(f"would write {p} ({len(content)} bytes)")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        print(f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
