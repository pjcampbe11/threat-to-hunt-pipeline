# The generator prompt, section by section

The prompt is [`prompts/detection-repo-generator.md`](https://github.com/pjcampbe11/velociraptor-detection-stack/blob/main/prompts/detection-repo-generator.md)
in velociraptor-detection-stack (174 lines at commit `45adc12`). This page explains what each part
is for, how to fill it, what to check in the output, and which stack check backs it up.

![Prompt anatomy](images/prompt-anatomy.svg)

## Contents

- [How to use it](#how-to-use-it)
- [Header fields](#header-fields)
- [Ground rules](#ground-rules)
- [Repository layout](#repository-layout)
- [iocs/iocs.csv](#iocsiocscsv)
- [Sigma](#sigma)
- [YARA](#yara)
- [Suricata](#suricata)
- [Velociraptor (optional)](#velociraptor-optional)
- [README](#readme)
- [Output format](#output-format)
- [The two variants](#the-two-variants)
- [After generation](#after-generation)

## How to use it

1. Copy the main template, everything between the two `=====` lines.
2. Fill every `{{placeholder}}`, by hand or with [`scripts/fill_prompt.py`](../scripts/fill_prompt.py)
   and a values file. The script refuses to run if anything is left unfilled.
3. Give it to a capable model **that can read the source URLs**. A model that can't browse will
   either write an empty IOC file (correct, per the ground rules) or make things up (the reason
   for gate G1).
4. Split the answer into files ([`scripts/split_output.py`](../scripts/split_output.py)) and
   review them with [review-checklist.md](review-checklist.md).

Filled copies for both worked examples are in [`examples/`](../examples/):
[nemesiis.filled-prompt.txt](../examples/nemesiis.filled-prompt.txt) and
[o-unc-103.filled-prompt.txt](../examples/o-unc-103.filled-prompt.txt). They're rebuilt from each
repo's README to show the fields filled in. They are not a record of what was typed when those
repos were made.

## Header fields

| Field | How to fill it | NemesIIS (illustrative) | O-UNC-103 (illustrative) | Why it matters downstream |
| --- | --- | --- | --- | --- |
| `{{THREAT_NAME}}` | The name defenders will search for. | `NemesIIS` | `O-UNC-103` | Becomes the Suricata `msg` prefix (upper case) and the artifact name `Custom.<ThreatName>.*` (`OUNC103` once punctuation is dropped). |
| `{{repo-name}}-detection` | Lowercase, hyphens. Give the stem; `-detection` is added. | `nemesiis` | `o-unc-103` | `sync_packs.py --new` drops `-detection` to make the pack id. So `o-unc-103-detection` becomes pack `o-unc-103`. |
| `{{CVE_IDS or "none"}}` | Every CVE, or the word `none`. | `CVE-2026-142748` | `none` | Goes in rule tags and the README. `none` tells the model not to go looking for one. |
| `{{PRODUCTS_AND_VERSIONS}}` | Exact versions, and what is *not* affected. | classic ASP.NET on IIS, .NET Framework 3.5 to 4.8.1; not ASP.NET Core | Okta Workforce and Auth0 tenants; identity attacks, not a flaw | Steers rules toward the right log sources. |
| `{{EARLIEST_KNOWN_DATE or "unknown"}}` | First exploitation date from a source, or `unknown`. | `2026-12-09` | `unknown` | Sets how far back a hunt should look. |
| `{{ADVISORY_URLS}}` etc. | Three lines: advisory, vendor blogs, researchers. Leave a line as `none` rather than padding it. | MSRC; Huntress, Unit 42, CrowdStrike; Searchlight Cyber | Okta's O-UNC-103 post; two related Okta posts; none | The only sources the model may use. Every IOC must cite one. |
| `{{public \| private \| TLP:AMBER}}` | `public` for open-source repos. Anything from your own incident is `private`. | `public` | `public` | Becomes the README's `Visibility:` line, which `sync_packs.py --new` reads. `public` and `TLP:CLEAR` are public; everything else, and a missing line, is private. |
| Environment notes | What telemetry you actually have. | IIS 10, Sysmon on some web servers, 4688 elsewhere, IIS logs in the SIEM | Okta and Auth0 logs in Sentinel/Splunk, Sysmon DNS, Suricata at the edge | Without it you get Sysmon rules for a fleet with no Sysmon. |
| `{{e.g. 9300000-9300999}}` | A SID block nobody else in your sensors uses. | `9142001-9142099` (NemesIIS shipped no Suricata) | `9103001-9103099` (the real block) | The stack's pytest fails on duplicate or out-of-range SIDs. Its own generated rules start at 9950000, so stay below that. |

The stack's README (Part 8) at commit 45adc12 lists the placeholders as `{{ADVISORY_URLS}}`,
`{{CVE}}` and `{{VISIBILITY}}`. The prompt itself uses `{{CVE_IDS or "none"}}`. Go by the prompt.
The fix in [Found while writing this guide](../README.md#found-while-writing-this-guide) brings
the README in line.

## Ground rules

Use only the sources, cite every IOC and behavior, don't invent hashes or domains, prefer
behavior over atomic IOCs, no exploit code.

**Check at G1:** open a sample of the `source` URLs and confirm they say what the row claims. This
is the one thing no automated gate can do for you.

## Repository layout

The exact tree the stack expects: `README.md` with the Visibility line, `iocs/iocs.csv` with a fixed
header, `rules/sigma`, `rules/yara`, `rules/suricata`, optional `queries/`, `velociraptor/`,
`docs/`, `tests/fixtures/`.

**Check:** `sync_packs.py --new` builds the pack.yaml from this layout, so a file in the wrong
folder simply never gets synced. `split_output.py` refuses anything outside it.

## iocs/iocs.csv

Header `indicator,type,context,source,reported`. The prompt lists the allowed `type` values and the
path-pattern syntax (`?`, `<digits>`, `<N hex>`, `%APPDATA%`, trailing `\` for "anything inside",
no drive letter for "any drive").

The line that matters most: if an indicator is also a real Windows name, say in `context` what
makes the malicious one different. NemesIIS's `MicrosoftEdgeUpdateTaskMachineCore` is the example:
same name as the real Edge updater, different action path. The context says so, and the stack's
pack.yaml turns that into an `ioc_overrides` entry with `require_action`. The model can write the
context; only a person writes the override.

**Check:** `build.py` counts swept vs. not-host-checkable IOCs per pack in the port report.

## Sigma

Standard fields, `author: "<repo-name> contributors"`, process rules on `Image`, `ParentImage`,
`CommandLine`, `User`, web rules on W3C field names, and in capitals:
**NEVER write a condition like `sel_x and 1 of sel_*`**.

That warning exists because of NemesIIS. Its worm rule on GitHub still has
`selection_task_cmd and 1 of selection_task_*`, and the stack's lint refuses it
(see [pack-to-stack.md](pack-to-stack.md#step-3-buildpy-turns-files-into-artifacts-and-rules)).

**Check:** `build.py` lint (exit 1), then the port report says which rules became host artifacts.

## YARA

Prefix rule names with the threat, bound every rule with `filesize`, no `vt`/`cuckoo` modules,
specific strings only, benign positives in `tests/fixtures/`.

**Check:** the stack's pytest compiles every rule and checks names are unique (skipped when no
YARA library is installed, which was the case for the runs in this repo; the stack's CI installs
`yara-x`).

## Suricata

Alert rules only, SIDs in your block, `msg` starts with the threat name in capitals.

**Check:** pytest for unique, in-range SIDs. Don't write DNS/SNI rules for IOC domains: the stack
generates those from `iocs.csv` (`sid:9950145` and `9950146` for `mail.tm`).

## Velociraptor (optional)

Hand-written artifacts, named `Custom.<ThreatName>.<What>`, with a list of VQL traps that fail
`velociraptor artifacts verify` on 0.77.x (no array literal as a LET value, no subquery in FROM,
ORDER BY one column, regexes in triple quotes, and so on). Delete this section if the
stack's generated IOC, Sigma and YARA artifacts already cover the threat. Neither worked example
ships one.

**Check:** `velociraptor artifacts verify` in the stack's CI.

## README

Written for hunters and IR leads: Visibility line, summary, affected versions, timeline with
sources, how the attack works in defender terms, a coverage table, hunting guidance, response,
open questions, references.

**Check at G1:** the Visibility line is there (both example repos lost it on GitHub), and the open
questions are honest. O-UNC-103's README is a good model: it marks inferred claims as **inferred**.

## Output format

Every file in full, each starting with `=== path/to/file ===`. That's what `split_output.py`
parses. It also strips a code fence wrapped around a single file, which models often add.

## The two variants

- **Add to an existing repo**: give the repo and the new sources; the model returns only changed
  files plus a CHANGELOG entry and must never change an existing rule `id`.
- **From our own incident**: always `Visibility: private`, generalize hostnames, users and internal
  IPs into patterns, and mark single-host findings `level: medium`. The pack goes in `--private-dir`,
  never in the stack repo.

## After generation

The prompt ends with these commands (PowerShell on the stack's Windows host):

```powershell
git init ..\{{repo-name}}-detection ; # write the files, commit
python scripts\sync_packs.py --sources .. --new ..\{{repo-name}}-detection
python scripts\build.py                      # read docs\port-report.md
python scripts\respond.py --repo ..\{{repo-name}}-detection --api api.config.yaml   # canary
```

`respond.py --repo` does the `--new` and sync for you (steps 1 and 2), so the second and third
lines are only needed if you want to look at the pack before hunting.
