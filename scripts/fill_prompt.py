#!/usr/bin/env python3
"""
fill_prompt.py - fill the stack's detection repo generator prompt from a small JSON file.

The prompt lives in velociraptor-detection-stack at prompts/detection-repo-generator.md.
Its main template sits between two lines of five equals signs (=====). By hand you copy
that block and replace every {{PLACEHOLDER}}. This script does the same thing so the step
can run in a pipeline (see azure/github-actions/generate-detection-repo.yml), and it
refuses to hand a half-filled prompt to a model.

What it checks before writing anything
  - every required value is present and not empty
  - repo_name is lowercase and hyphenated, and does NOT end in -detection
    (the template adds "-detection" itself: "{{repo-name}}-detection")
  - visibility is one of: public, private, TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, TLP:RED
  - sid_block looks like 9300000-9300999 (start below end)
  - at least one advisory URL, and every URL starts with https://
  - after filling, no "{{" is left anywhere in the prompt

Values file (JSON). examples/*.values.json are filled-in copies for the two worked examples:
  {
    "threat_name":      "NemesIIS",
    "repo_name":        "nemesiis",
    "cve_ids":          "CVE-2026-142748",            # or "none"
    "products":         ".NET Framework 3.5 to 4.8.1 on IIS ...",
    "earliest_date":    "2026-12-09",                 # or "unknown"
    "advisory_urls":    ["https://..."],
    "vendor_blog_urls": ["https://..."],              # may be []
    "researcher_urls":  ["https://..."],              # may be []
    "visibility":       "public",
    "environment":      "IIS 10 on Server 2019/2022, Sysmon on some hosts",
    "sid_block":        "9142001-9142099"
  }

Usage:
  python3 scripts/fill_prompt.py --prompt ../velociraptor-detection-stack/prompts/detection-repo-generator.md \\
      --values examples/nemesiis.values.json --out filled-prompt.txt
Exit codes: 0 written, 1 bad values or placeholders left, 2 the ===== block was not found.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Visibility values sync_packs.py understands. It treats "public" and "TLP:CLEAR" as public
# and everything else as private, so a typo here would quietly make a public pack private.
VISIBILITY = {"public", "private", "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER",
              "TLP:AMBER+STRICT", "TLP:RED"}

REQUIRED = ["threat_name", "repo_name", "cve_ids", "products", "earliest_date",
            "advisory_urls", "visibility", "environment", "sid_block"]


def main_template(text: str) -> str | None:
    """Return the first block between two '=====' lines, without the marker lines.

    The file has three such blocks (main template and two variants); the main one is first."""
    lines = text.splitlines()
    marks = [i for i, line in enumerate(lines) if line.strip() == "====="]
    if len(marks) < 2:
        return None
    return "\n".join(lines[marks[0] + 1:marks[1]]) + "\n"


def check(values: dict) -> list[str]:
    """Return a list of problems with the values. Empty list means good to go."""
    problems = []
    for key in REQUIRED:
        if key not in values or values[key] in ("", [], None):
            problems.append(f"missing value: {key}")
    if problems:
        return problems
    name = values["repo_name"]
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
        problems.append(f"repo_name {name!r} must be lowercase letters, digits and hyphens")
    if name.endswith("-detection"):
        problems.append("repo_name must not end in -detection; the template adds it")
    if values["visibility"] not in VISIBILITY:
        problems.append(f"visibility {values['visibility']!r} is not one of {sorted(VISIBILITY)}")
    m = re.fullmatch(r"(\d{7})-(\d{7})", values["sid_block"])
    if not m or int(m.group(1)) >= int(m.group(2)):
        problems.append(f"sid_block {values['sid_block']!r} should look like 9300000-9300999")
    for key in ("advisory_urls", "vendor_blog_urls", "researcher_urls"):
        urls = values.get(key, [])
        if isinstance(urls, str):
            problems.append(f"{key} must be a list of URLs")
            continue
        for u in urls:
            if not str(u).startswith("https://"):
                problems.append(f"{key}: {u!r} is not an https:// URL")
    return problems


def camel(name: str) -> str:
    """'O-UNC-103' -> 'OUNC103', 'NemesIIS' -> 'NemesIIS'. Used in Custom.<ThreatName>.<What>,
    where Velociraptor artifact names should be letters, digits and dots only."""
    return "".join(part[:1].upper() + part[1:] for part in re.split(r"[^A-Za-z0-9]+", name) if part)


def urls(values: dict, key: str) -> str:
    """List of URLs -> one string. An empty list becomes 'none' so the model sees the line was
    filled on purpose and doesn't guess sources."""
    items = values.get(key) or []
    return ", ".join(items) if items else "none"


def fill(template: str, values: dict) -> str:
    """Replace every placeholder in the main template. Order matters: longer names first
    so {{THREAT_NAME}} doesn't eat the start of {{THREAT_NAME_UPPER}}."""
    out = template
    # Header lines carry a hint column after the placeholder ("e.g. ...", "lowercase, hyphenated").
    # Rebuild those lines so the hint doesn't end up in front of the model as if it were data.
    header = [
        (r"^(\s*Threat:\s+)\{\{THREAT_NAME\}\}.*$", values["threat_name"]),
        (r"^(\s*Repo name:\s+)\{\{repo-name\}\}-detection.*$", values["repo_name"] + "-detection"),
        (r"^(\s*CVE\(s\):\s+)\{\{CVE_IDS or \"none\"\}\}.*$", values["cve_ids"]),
        (r"^(\s*Affected:\s+)\{\{PRODUCTS_AND_VERSIONS\}\}.*$", values["products"]),
        (r"^(\s*Exploited since:\s+)\{\{EARLIEST_KNOWN_DATE or \"unknown\"\}\}.*$", values["earliest_date"]),
        (r"^(\s*Visibility:\s+)\{\{public \| private \| TLP:AMBER\}\}.*$", values["visibility"]),
    ]
    for pattern, value in header:
        # A lambda, not a replacement string, so a backslash in a value (a Windows path in the
        # environment notes, say) is inserted as-is instead of read as a regex escape.
        out = re.sub(pattern, lambda m, v=value: m.group(1) + v, out, count=1, flags=re.M)
    # The environment hint spans two lines: {{e.g. "IIS 10 ... boundary"}}
    out = re.sub(r"\{\{e\.g\. \"IIS.*?\}\}", lambda m: values["environment"], out, count=1, flags=re.S)
    out = re.sub(r"\{\{e\.g\. \d{7}-\d{7}\}\}", lambda m: values["sid_block"], out, count=1)
    simple = {
        "{{THREAT_NAME_UPPER}}": values["threat_name"].upper(),
        "{{THREAT_NAME}}": values["threat_name"],
        "{{ThreatName}}": camel(values["threat_name"]),
        "{{repo-name}}": values["repo_name"],
        "{{VISIBILITY}}": values["visibility"],
        "{{SID_BLOCK}}": values["sid_block"],
        "{{ADVISORY_URLS}}": urls(values, "advisory_urls"),
        "{{VENDOR_BLOG_URLS}}": urls(values, "vendor_blog_urls"),
        "{{RESEARCHER_URLS}}": urls(values, "researcher_urls"),
    }
    for key, value in simple.items():
        out = out.replace(key, value)
    return out


def leftovers(text: str) -> list[str]:
    """Any {{...}} still in the text, so the caller can say exactly what is missing."""
    return sorted(set(re.findall(r"\{\{.*?\}\}", text, flags=re.S)))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Fill the generator prompt's main template.")
    ap.add_argument("--prompt", type=Path, required=True,
                    help="prompts/detection-repo-generator.md from the stack (or a copy of its main block)")
    ap.add_argument("--values", type=Path, required=True, help="JSON values file")
    ap.add_argument("--out", type=Path, help="where to write the filled prompt (default: stdout)")
    a = ap.parse_args(argv)

    template = main_template(a.prompt.read_text(encoding="utf-8"))
    if template is None:
        print(f"{a.prompt}: no block between two ===== lines", file=sys.stderr)
        return 2
    values = json.loads(a.values.read_text(encoding="utf-8"))
    problems = check(values)
    if problems:
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        return 1
    filled = fill(template, values)
    left = leftovers(filled)
    if left:
        # Usually means the stack changed the prompt and this script needs a new rule.
        print("placeholders left after filling (the prompt may have changed):", file=sys.stderr)
        for p in left:
            print(f"  {p}", file=sys.stderr)
        return 1
    if a.out:
        a.out.write_text(filled, encoding="utf-8")
        print(f"wrote {a.out} ({len(filled.splitlines())} lines)")
    else:
        sys.stdout.write(filled)
    return 0


if __name__ == "__main__":
    sys.exit(main())
