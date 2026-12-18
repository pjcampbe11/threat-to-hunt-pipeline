#!/usr/bin/env python3
"""
build_diagrams.py - generate the SVG diagrams in docs/images/.

Why a script instead of hand-drawn files:
  - The diagrams stay consistent (same colours, same numbered markers) and can be rebuilt
    when the pipeline changes. Edit the data in this file, run it, commit the SVGs.
  - Every text line is checked against the width of the box it sits in, so a label never
    spills over a border. The check assumes a wide font (DejaVu Sans), so text that fits
    here also fits in the narrower fonts GitHub uses (Segoe UI / Helvetica / Arial).
  - GitHub renders SVG files referenced from Markdown, but it strips scripts and external
    fonts. Plain shapes, plain text and one inline <style>-free palette are all we use.

Diagrams produced:
  1. pipeline-overview.svg  Threat identified -> prompt -> repo -> pack -> build -> hunt,
                            with the three review gates (G1-G3) marked
  2. prompt-anatomy.svg     The generator prompt section by section: what you fill in,
                            what you leave alone, and what checks each section's output
  3. pack-to-stack.svg      How each folder of a detection repo becomes a pack file and
                            then a Velociraptor artifact, Suricata rule or report line
  4. azure-automation.svg   The same loop automated in Azure (design only, not deployed)

Run:
    python3 scripts/build_diagrams.py          # write docs/images/*.svg
    python3 scripts/build_diagrams.py --check  # exit 1 if the committed SVGs are stale

No third-party packages needed (standard library only).
"""
import argparse
import sys
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent.parent / "docs" / "images"
FONT = "Segoe UI, Helvetica, Arial, DejaVu Sans, sans-serif"
MONO = "Consolas, Menlo, DejaVu Sans Mono, monospace"

# ---- Palette ------------------------------------------------------------------------------
# Every diagram has its own white background, so the same colours work on GitHub's light and
# dark themes. The colours mean the same thing in every diagram:
INK = "#1f2933"      # main text
MUTED = "#52606d"    # secondary text (file paths, notes)
LINE = "#7b8794"     # borders and arrows
BOX = "#ffffff"
THREAT = "#c62828"   # the threat / intake side
HUMAN = "#e65100"    # a person has to look at it (review gates)
STACK = "#1565c0"    # velociraptor-detection-stack tooling
GOOD = "#2e7d32"     # output that reaches hosts / results
AZURE = "#0f6cbd"    # Azure services (diagram 4)
FILL_THREAT = "#fdecea"
FILL_HUMAN = "#fff3e0"
FILL_STACK = "#e8f0fb"
FILL_GOOD = "#e8f5e9"
FILL_GREY = "#f5f7fa"

# Collected text-overflow problems; any entry makes the script exit 1.
WARNINGS = []


def text_width(s, size, mono=False):
    """Rough rendered width in pixels for DejaVu Sans (deliberately on the wide side).

    We do not have a font engine in the standard library, so we use an average glyph
    width per character. 0.58 em for proportional text and 0.62 em for monospace are a
    little wider than real DejaVu Sans, which errs on the side of 'it fits'."""
    per = 0.62 if mono else 0.58
    return len(s) * size * per


class SVG:
    """A tiny SVG writer: rectangles, text, lines with arrowheads, numbered markers."""

    def __init__(self, w, h, title):
        self.w, self.h, self.parts = w, h, []
        self.title = title
        # White background so the drawing reads the same on light and dark GitHub themes.
        self.parts.append(f'<rect x="0" y="0" width="{w}" height="{h}" fill="#ffffff"/>')

    # -- primitives ---------------------------------------------------------------------
    def rect(self, x, y, w, h, fill=BOX, stroke=LINE, rx=8, sw=1.5, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def text(self, x, y, s, size=13, color=INK, weight="normal", anchor="start",
             mono=False, max_w=None, where=""):
        """Draw one line of text. If max_w is given, record a warning when the line is
        probably wider than the space it has, so the build fails instead of shipping a
        label that spills over a box edge."""
        if max_w is not None and text_width(s, size, mono) > max_w:
            WARNINGS.append(f"{self.title}: '{s}' ({where}) is wider than {max_w}px")
        fam = MONO if mono else FONT
        self.parts.append(
            f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" fill="{color}" '
            f'font-weight="{weight}" text-anchor="{anchor}" xml:space="preserve">{escape(s)}</text>')

    def arrow(self, x1, y1, x2, y2, color=LINE, sw=1.8, dash=None):
        """A straight line ending in an arrowhead drawn as a small triangle.

        We draw the head ourselves instead of using <marker>, because markers pick up the
        line colour inconsistently across renderers."""
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
            f'stroke-width="{sw}"{d}/>')
        # Unit vector along the line, then a 9px long, 9px wide triangle at the end.
        import math
        dx, dy = x2 - x1, y2 - y1
        n = math.hypot(dx, dy) or 1
        ux, uy = dx / n, dy / n
        px, py = -uy, ux
        bx, by = x2 - ux * 9, y2 - uy * 9
        pts = [(x2, y2), (bx + px * 4.5, by + py * 4.5), (bx - px * 4.5, by - py * 4.5)]
        self.parts.append(
            '<polygon points="' + " ".join(f"{a:.1f},{b:.1f}" for a, b in pts)
            + f'" fill="{color}"/>')

    def elbow(self, pts, color=LINE, sw=1.8, dash=None):
        """A path through several points; the last segment gets an arrowhead."""
        d = f' stroke-dasharray="{dash}"' if dash else ""
        path = " ".join(f"{x},{y}" for x, y in pts[:-1])
        self.parts.append(
            f'<polyline points="{path}" fill="none" stroke="{color}" stroke-width="{sw}"{d}/>')
        self.arrow(*pts[-2], *pts[-1], color=color, sw=sw, dash=dash)

    def marker(self, x, y, label, color):
        """A filled circle with a short label (1, 2, G1 ...) - the numbers the README
        tables refer to."""
        r = 12 if len(label) == 1 else 14
        self.parts.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="{color}"/>')
        self.parts.append(
            f'<text x="{x}" y="{y + 4.5}" font-family="{FONT}" font-size="12" fill="#ffffff" '
            f'font-weight="bold" text-anchor="middle">{escape(label)}</text>')

    def card(self, x, y, w, h, title, lines, accent, fill, mono_from=None, title_size=14,
             line_size=12, dash=None):
        """A box with a bold title and smaller lines under it.

        mono_from: index of the first line to draw in monospace (file paths, commands).
        Lines before it are prose. Every line is width-checked against the box."""
        self.rect(x, y, w, h, fill=fill, stroke=accent, dash=dash)
        pad = 12
        self.text(x + pad, y + 22, title, size=title_size, weight="bold", color=INK,
                  max_w=w - 2 * pad, where="card title")
        yy = y + 22 + line_size + 8
        for i, ln in enumerate(lines):
            mono = mono_from is not None and i >= mono_from
            self.text(x + pad, yy, ln, size=line_size, color=MUTED if mono else INK,
                      mono=mono, max_w=w - 2 * pad, where=f"card '{title}'")
            yy += line_size + 6
        if yy - line_size > y + h:
            WARNINGS.append(f"{self.title}: card '{title}' text runs below the box")

    def heading(self, s, sub=None):
        self.text(24, 34, s, size=20, weight="bold", max_w=self.w - 48, where="heading")
        if sub:
            self.text(24, 56, sub, size=13, color=MUTED, max_w=self.w - 48, where="subheading")

    def render(self):
        body = "\n  ".join(self.parts)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                f'viewBox="0 0 {self.w} {self.h}" role="img" aria-label="{escape(self.title)}">\n'
                f'  <title>{escape(self.title)}</title>\n  {body}\n</svg>\n')


# =========================================================================================
# 1. Pipeline overview
# =========================================================================================
def pipeline_overview():
    s = SVG(1180, 640, "Threat to hunt pipeline overview")
    s.heading("From a new threat to hunt results",
              "Numbers match the stage table in the README. G1-G3 are the places a person "
              "has to look before anything moves on.")
    # Three rows of three cards, read left to right, top to bottom (a snake would cross
    # arrows over the cards, so each row ends with an arrow down to the next row's start).
    W, H = 330, 128
    xs = [40, 425, 810]
    ys = [86, 262, 438]
    stages = [
        ("Threat identified", ["Advisory, CVE, vendor blog,", "researcher write-up or your",
                               "own incident notes"], THREAT, FILL_THREAT, None),
        ("Fill in the generator prompt", ["Threat name, CVEs, sources,", "visibility, SID block",
                                          "prompts/detection-repo-generator.md"],
         STACK, FILL_STACK, 2),
        ("Model drafts the repo", ["Every file in full, each one", "starting with a path line",
                                   "=== rules/sigma/x.yml ==="], THREAT, FILL_GREY, 2),
        ("Review the draft (G1)", ["Every IOC has a source URL,", "every rule has a reason,",
                                   "nothing invented"], HUMAN, FILL_HUMAN, None),
        ("Commit <threat>-detection", ["Repo contract layout:", "README Visibility line,",
                                       "iocs/ rules/ velociraptor/"], STACK, FILL_STACK, None),
        ("Make it a pack", ["pack.yaml maps repo files into", "packs/<id>/vendor + pack.lock",
                            "sync_packs.py --new / --pack"], STACK, FILL_STACK, 2),
        ("Build and test (G2)", ["Sigma lint, port report,", "pytest, artifacts verify",
                                 "build.py  respond.py steps 3-5"], STACK, FILL_STACK, 2),
        ("Publish, canary hunt (G3)", ["artifact_set over gRPC, hunt", "the 'canary' label first",
                                       "respond.py steps 6-8"], HUMAN, FILL_HUMAN, 2),
        ("Fleet hunt and results", ["--fleet or --cidr after a", "clean canary",
                                    "results/<HuntId>/*.jsonl"], GOOD, FILL_GOOD, 2),
    ]
    pos = [(x, y) for y in ys for x in xs]
    for i, ((title, lines, acc, fill, mono), (x, y)) in enumerate(zip(stages, pos)):
        s.card(x, y, W, H, title, lines, acc, fill, mono_from=mono)
        s.marker(x + W - 20, y + 20, str(i + 1), acc)
    # Arrows within rows
    for y in ys:
        for a, b in ((0, 1), (1, 2)):
            s.arrow(xs[a] + W + 2, y + H / 2, xs[b] - 4, y + H / 2)
    # Row-to-row arrows: from the end of a row down and back to the start of the next row.
    for r in range(2):
        y1 = ys[r] + H
        y2 = ys[r + 1]
        mid = (y1 + y2) / 2
        s.elbow([(xs[2] + W / 2, y1 + 2), (xs[2] + W / 2, mid), (xs[0] + W / 2, mid),
                 (xs[0] + W / 2, y2 - 4)])
    # Feedback loop: a failed gate goes back to the draft.
    s.text(40, 606, "A failed gate sends the work back: fix the rule in the detection repo, "
           "re-sync, rebuild. Nobody edits vendor/ by hand.", size=12, color=MUTED, max_w=1100, where="footer")
    return s


# =========================================================================================
# 2. Prompt anatomy
# =========================================================================================
def prompt_anatomy():
    rows = [
        # (section, what you do, what checks it, colour of the 'you' column)
        ("Header fields", "Fill every {{placeholder}}",
         "You, before running it", STACK),
        ("Ground rules", "Leave as is",
         "G1 review: sources for every IOC", MUTED),
        ("Repository layout", "Leave as is (the repo contract)",
         "sync_packs.py --new reads it", MUTED),
        ("iocs/iocs.csv", "Leave as is",
         "build.py IOC sweep + port report", MUTED),
        ("Sigma", "Leave as is",
         "build.py Sigma lint, port report", MUTED),
        ("YARA", "Leave as is",
         "pytest: compiles, unique names", MUTED),
        ("Suricata", "SID block + threat name filled",
         "pytest: SIDs unique, in range", STACK),
        ("Velociraptor (optional)", "Delete if you don't need it",
         "velociraptor artifacts verify", STACK),
        ("README", "Leave as is",
         "G1 review, Visibility line", MUTED),
        ("Output format", "Leave as is",
         "You split files on === lines", MUTED),
    ]
    rh = 40
    top = 120
    s = SVG(1180, top + rh * len(rows) + 70, "Generator prompt anatomy")
    s.heading("The generator prompt, section by section",
              "Only the header and two Suricata values change per threat. The rest is the "
              "contract the stack depends on.")
    cols = [(40, 300, "Prompt section"), (350, 360, "What you do"),
            (720, 420, "What checks the output")]
    for x, w, t in cols:
        s.rect(x, top - 34, w, 30, fill="#eef2f7", stroke=LINE, rx=4)
        s.text(x + 12, top - 14, t, size=13, weight="bold", max_w=w - 24, where="col head")
    for i, (sec, you, check, col) in enumerate(rows):
        y = top + i * rh
        fill = "#ffffff" if i % 2 == 0 else "#fafbfc"
        for x, w, _ in cols:
            s.rect(x, y, w, rh - 4, fill=fill, stroke="#d9e2ec", rx=4, sw=1)
        s.text(52, y + 24, sec, size=13, weight="bold", max_w=276, where="section")
        s.text(362, y + 24, you, size=13, color=col if col != MUTED else INK,
               weight="bold" if col == STACK else "normal", max_w=336, where="you")
        s.text(732, y + 24, check, size=13, color=INK, max_w=396, where="check")
    s.text(40, top + rh * len(rows) + 30,
           "Blue = filled per threat. Everything else is copied unchanged, because the build, "
           "the lint and the tests expect exactly that shape.", size=12, color=MUTED,
           max_w=1100, where="footer")
    return s


# =========================================================================================
# 3. Pack to stack (the detailed input/output diagram)
# =========================================================================================
def pack_to_stack():
    s = SVG(1240, 860, "Detection pack output as stack input")
    s.heading("How a detection repo becomes stack input",
              "Left: what the generator writes. Middle: what sync_packs.py copies and pins. "
              "Right: what build.py turns it into. Paths are the real ones.")
    # Column x positions and widths
    cx = {"repo": (30, 250), "pack": (330, 260), "build": (680, 300), "host": (1030, 190)}
    heads = [("repo", "1  Detection repo", THREAT), ("pack", "2  packs/<id>/ in the stack",
                                                             STACK),
             ("build", "3  build.py output", STACK), ("host", "4  Where it runs", GOOD)]
    for key, label, col in heads:
        x, w = cx[key]
        s.rect(x, 74, w, 32, fill=col, stroke=col, rx=6)
        s.text(x + 12, 95, label, size=14, weight="bold", color="#ffffff", max_w=w - 24,
               where="col head")
    # One row per content type. Each row: repo file, vendor path, build output(s), where.
    rows = [
        ("iocs/iocs.csv", ["indicator,type,context,", "source,reported"],
         "vendor/iocs.csv", ["Custom.Stack.IOCSweep", "suricata/rules/stack.rules",
                             "(generated SIDs 9950000+)"],
         ["Every Windows client:", "7 host sources", "Suricata at the edge"]),
        ("rules/sigma/*.yml", ["one rule per file"],
         "vendor/sigma/*.yml", ["Sigma lint first, then", "Custom.Stack.Sigma (ported)",
                                "docs/port-report.md (not)"],
         ["Clients with Sysmon,", "4688 or IIS W3C logs;", "the rest go to the SIEM"]),
        ("rules/yara/*.yar", ["filesize-bounded rules"],
         "vendor/yara/*.yar", ["Custom.Stack.Yara", "vt/livehunt, vt/retrohunt",
                               "(build_vt.py)"],
         ["File scan on clients;", "VirusTotal hunting"]),
        ("rules/suricata/*.rules", ["SIDs in your block"],
         "vendor/suricata/*.rules", ["suricata/rules/stack.rules", "(copied as written)"],
         ["Suricata sensor"]),
        ("velociraptor/*.yaml", ["optional artifacts"],
         "vendor/artifacts/*.yaml", ["artifacts/build/ as is,", "checked by artifacts verify"],
         ["Every Windows client"]),
    ]
    y0, rh = 124, 112
    keys = ["iocs: [iocs.csv]", "sigma: [sigma/*.yml]", "yara: [yara/*.yar]",
            "suricata: [suricata/*.rules]", "artifacts: [artifacts/*.yaml]"]
    for i, ((rf, rlines, vf, blines, hlines), key) in enumerate(zip(rows, keys)):
        y = y0 + i * rh
        h = rh - 16
        x, w = cx["repo"]
        s.card(x, y, w, h, rf, rlines, THREAT, FILL_THREAT, title_size=13)
        x, w = cx["pack"]
        # The middle card shows the pack.yaml key that tells build.py what kind of
        # content the copied file is (iocs / sigma / yara / suricata / artifacts).
        s.card(x, y, w, h, vf, ["copied by sync.files, hashed", "in pack.lock, listed as", key],
               STACK, FILL_STACK, title_size=13, mono_from=2)
        x, w = cx["build"]
        s.card(x, y, w, h, blines[0], blines[1:], STACK, FILL_STACK, title_size=13)
        x, w = cx["host"]
        s.card(x, y, w, h, hlines[0], hlines[1:], GOOD, FILL_GOOD, title_size=12)
        mid = y + h / 2
        s.arrow(cx["repo"][0] + cx["repo"][1] + 2, mid, cx["pack"][0] - 4, mid)
        s.arrow(cx["pack"][0] + cx["pack"][1] + 2, mid, cx["build"][0] - 4, mid)
        s.arrow(cx["build"][0] + cx["build"][1] + 2, mid, cx["host"][0] - 4, mid)
    # Bottom band: the files that tie it together and the respond.py steps.
    yb = y0 + len(rows) * rh + 6
    s.card(30, yb, 560, 104, "pack.yaml ties 1 to 2",
           ["sync.repo_dir: o-unc-103-detection", "sync.files:",
            "  rules/sigma/*.yml: sigma/", "  iocs/iocs.csv: iocs.csv"],
           STACK, "#ffffff", mono_from=0, title_size=13)
    s.card(620, yb, 590, 104, "respond.py runs 2 to 4 in one command",
           ["1 pack  2 sync  3 build  4 test  5 verify", "6 publish (artifact_set)  7 hunt (canary)",
            "8 results -> results/<HuntId>/*.jsonl"],
           GOOD, "#ffffff", mono_from=0, title_size=13)
    s.text(30, yb + 132, "pack.lock records the upstream commit and a SHA-256 for every copied "
           "file, so sync_packs.py --check can tell when the repo moved on.",
           size=12, color=MUTED, max_w=1180, where="footer")
    return s


# =========================================================================================
# 4. Azure automation (design)
# =========================================================================================
def azure_automation():
    s = SVG(1240, 676, "Threat to hunt loop automated in Azure (design)")
    s.heading("The same loop, automated in Azure (design, not deployed)",
              "Orange boxes are where a person says yes. Nothing reaches the fleet or "
              "isolates a host without one.")
    W, H = 270, 140
    xs = [30, 335, 640, 945]
    y1, y2 = 90, 300
    top = [
        ("A  Intake", ["Logic Apps: RSS trigger,", "CISA KEV poll or Sentinel",
                       "threat intel -> new item"], AZURE, FILL_STACK),
        ("B  Generate", ["GitHub Actions job runs the", "generator prompt, opens a",
                         "draft PR in a new repo"], AZURE, FILL_STACK),
        ("C  Review the PR", ["A person reads every IOC", "and rule, then merges",
                              "(gate G1)"], HUMAN, FILL_HUMAN),
        ("D  Build and test", ["Actions: sync_packs.py,", "build.py, pytest, artifacts",
                               "verify (gate G2)"], AZURE, FILL_STACK),
    ]
    bottom = [
        ("H  Contain", ["Teams card asks for a yes;", "only then isolate the host",
                        "(gate G4)"], HUMAN, FILL_HUMAN),
        ("G  Triage in Sentinel", ["Analytics rule on the table,", "automation rule runs a",
                                   "playbook: label, monitor"], AZURE, FILL_STACK),
        ("F  Send results", ["Logs Ingestion API + DCR", "into a custom _CL table",
                             "(managed identity)"], AZURE, FILL_STACK),
        ("E  Publish and hunt", ["Function or Hybrid Runbook", "Worker on the stack VM:",
                                 "respond.py, canary (G3)"], HUMAN, FILL_HUMAN),
    ]
    for (t, lines, acc, fill), x in zip(top, xs):
        s.card(x, y1, W, H, t, lines, acc, fill)
    for (t, lines, acc, fill), x in zip(bottom, xs):
        s.card(x, y2, W, H, t, lines, acc, fill)
    for a in range(3):
        s.arrow(xs[a] + W + 2, y1 + H / 2, xs[a + 1] - 4, y1 + H / 2)
        s.arrow(xs[a + 1] - 2, y2 + H / 2, xs[a] + W + 4, y2 + H / 2)
    s.arrow(xs[3] + W / 2, y1 + H + 2, xs[3] + W / 2, y2 - 4)
    # Shared services band
    yb = 500
    s.card(30, yb, 580, 112, "Key Vault + managed identities",
           ["Velociraptor api.config.yaml and the model API key live", "in Key Vault. Function / runbook identity gets Key Vault",
            "Secrets User. GitHub reaches Azure with OIDC, no secret."],
           LINE, FILL_GREY, title_size=13)
    s.card(640, yb, 575, 112, "Azure Monitor alerts on every stage",
           ["Logic Apps Runs Failed, Automation job status Failed,", "Function failures, and a Sentinel query for 'no hunt",
            "results 2 hours after a merge'. Event Grid or Service Bus optional."],
           LINE, FILL_GREY, title_size=13)
    s.text(30, 650, "Every arrow is an event or a call you can see in a run history. "
           "Gate G1 is a pull request review, G3 and G4 are approvals.", size=12, color=MUTED,
           max_w=1180, where="footer")
    return s


DIAGRAMS = {
    "pipeline-overview.svg": pipeline_overview,
    "prompt-anatomy.svg": prompt_anatomy,
    "pack-to-stack.svg": pack_to_stack,
    "azure-automation.svg": azure_automation,
}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--check", action="store_true",
                    help="do not write; exit 1 if any committed SVG differs from a fresh build")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    stale = []
    for name, fn in DIAGRAMS.items():
        svg = fn().render()
        path = OUT / name
        if a.check:
            if not path.exists() or path.read_text(encoding="utf-8") != svg:
                stale.append(name)
        else:
            path.write_text(svg, encoding="utf-8")
            print(f"wrote docs/images/{name}")
    if WARNINGS:
        print("text does not fit:", *WARNINGS, sep="\n  ")
        return 1
    if stale:
        print("stale diagrams (run python3 scripts/build_diagrams.py):", *stale, sep="\n  ")
        return 1
    if a.check:
        print(f"{len(DIAGRAMS)} diagrams up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
