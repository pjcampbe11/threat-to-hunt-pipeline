#!/usr/bin/env python3
"""
check_docs.py - check every link and image in this repo's Markdown files.

What it checks
  - relative links and images point at a file or folder that exists
  - #anchors match a heading in the target file (GitHub's anchor rules: lowercase,
    punctuation dropped, spaces become hyphens)
  - with --external: every http(s) URL answers with a status below 400

Links inside fenced code blocks are skipped; they're examples, not links.

The external check is not run in CI. Sites rate-limit and block automated requests, and a red
CI run because a vendor blog was slow for a minute is noise. Run it by hand before a release.

Usage:
  python3 scripts/check_docs.py              # local links only (what CI runs)
  python3 scripts/check_docs.py --external   # also fetch every external URL
Exit code 1 if anything is broken.
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# [text](target), ![alt](target), and <https://bare-urls> as GitHub renders them
LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)|<(https?://[^>\s]+)>")
SKIP_DIRS = {".git", "node_modules"}
# A plain, generic client name. No personal details go into requests to other sites.
UA = "Mozilla/5.0 (compatible; docs-link-check/1.0)"


def slug(heading: str) -> str:
    """The anchor GitHub generates for a heading."""
    t = heading.strip().lower()
    t = re.sub(r"`", "", t)
    t = re.sub(r"[^\w\- ]", "", t)
    return t.replace(" ", "-")


def anchors(md: Path) -> set[str]:
    text = re.sub(r"```.*?```", "", md.read_text(encoding="utf-8"), flags=re.S)
    return {slug(m.group(1)) for m in re.finditer(r"^#{1,6}\s+(.*)$", text, flags=re.M)}


def links(md: Path):
    """Yield every link target in a Markdown file, outside code fences."""
    text = re.sub(r"```.*?```", "", md.read_text(encoding="utf-8"), flags=re.S)
    for m in LINK.finditer(text):
        yield m.group(1) or m.group(2)


def markdown_files():
    for md in sorted(ROOT.rglob("*.md")):
        if not any(p in SKIP_DIRS for p in md.relative_to(ROOT).parts):
            yield md


def check_local() -> list[str]:
    bad = []
    for md in markdown_files():
        for target in links(md):
            if re.match(r"^(https?:|mailto:)", target):
                continue
            path, _, frag = target.partition("#")
            dest = (md.parent / path).resolve() if path else md
            rel = md.relative_to(ROOT)
            if not dest.exists():
                bad.append(f"{rel}: missing {target}")
            elif frag and dest.suffix == ".md" and frag not in anchors(dest):
                bad.append(f"{rel}: no heading for #{frag} in {dest.relative_to(ROOT)}")
    return bad


def fetch(url: str) -> str | None:
    """Return None if the URL answers below 400, else a short reason. Tries HEAD, then GET,
    because some sites refuse HEAD."""
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                if r.status < 400:
                    return None
        except urllib.error.HTTPError as e:
            reason = f"HTTP {e.code}"
            continue
        except Exception as e:  # DNS, TLS, timeout
            reason = type(e).__name__
            continue
    return reason


def check_external() -> list[str]:
    urls = sorted({t.split("#")[0] for md in markdown_files() for t in links(md)
                   if t.startswith(("http://", "https://"))})
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(fetch, urls))
    print(f"checked {len(urls)} external URL(s)")
    return [f"{u}: {r}" for u, r in zip(urls, results) if r]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--external", action="store_true", help="also fetch every external URL")
    a = ap.parse_args(argv)
    problems = check_local()
    if a.external:
        problems += check_external()
    for p in problems:
        print(p)
    print(f"{len(problems)} problem(s)" if problems else "all links resolve")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
