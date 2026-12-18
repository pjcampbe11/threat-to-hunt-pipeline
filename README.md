# Threat to Hunt Pipeline

How a new threat becomes a running Velociraptor hunt: the advisory comes out, you fill in a prompt,
a model drafts a detection repo, you review it, and [velociraptor-detection-stack](https://github.com/pjcampbe11/velociraptor-detection-stack)
turns that repo into artifacts, Suricata rules and a hunt across your endpoints.

This repo explains each step with the real repos as examples: [nemesiis-detection](https://github.com/pjcampbe11/nemesiis-detection)
(an IIS / ASP.NET RCE and the worm that followed it) and [o-unc-103-detection](https://github.com/pjcampbe11/o-unc-103-detection)
(an identity campaign against Okta and Auth0). It also has a design for running the same loop in
Azure, with the reference code to start from.

> Status as of 2026-12-18. Written against nemesiis-detection `a495e76`, o-unc-103-detection
> `9d8c98d` and velociraptor-detection-stack `45adc12`. Every number and log line below comes from
> running the stack locally on that date ([docs/evidence/](docs/evidence/)). That run stopped
> before publishing: no Velociraptor server, no hunt. The Azure part is a design and has never
> been deployed. [Testing](#testing) lists exactly what was and wasn't run.

## Contents

- [At a glance](#at-a-glance)
- [Step 0: what to hunt, and where](#step-0-what-to-hunt-and-where)
- [The pipeline](#the-pipeline)
- [Step 1: a threat is identified](#step-1-a-threat-is-identified)
- [Step 2: fill in the generator prompt](#step-2-fill-in-the-generator-prompt)
- [Step 3: review the draft (G1)](#step-3-review-the-draft-g1)
- [Step 4: the repo becomes a pack](#step-4-the-repo-becomes-a-pack)
- [Step 5: build and test (G2)](#step-5-build-and-test-g2)
- [Step 6: publish, canary, fleet (G3)](#step-6-publish-canary-fleet-g3)
- [Worked examples](#worked-examples)
- [What adding one pack changed](#what-adding-one-pack-changed)
- [Running it in Azure](#running-it-in-azure)
- [Found while writing this guide](#found-while-writing-this-guide)
- [Repo layout](#repo-layout)
- [Testing](#testing)
- [Sources](#sources)
- [License](#license)

Deeper docs:

- [Step 0: what to hunt and where (hunt matrix, 90-day plan, last month's critical findings)](docs/hunt-intake.md)
- [The generator prompt, section by section](docs/prompt-walkthrough.md)
- [How a detection repo becomes stack input, file by file](docs/pack-to-stack.md)
- [Review checklist for the four gates](docs/review-checklist.md)
- [Running the pipeline in Azure (design)](docs/azure-automation.md)

## At a glance

| Item | Detail |
| --- | --- |
| Input | An advisory, vendor blog or your own incident notes |
| The prompt | [`prompts/detection-repo-generator.md`](https://github.com/pjcampbe11/velociraptor-detection-stack/blob/main/prompts/detection-repo-generator.md) in the stack |
| What the model writes | A `<threat>-detection` repo: `iocs/iocs.csv`, Sigma, YARA, Suricata, optional Velociraptor artifacts, README |
| What the stack needs from it | Files in the [repo contract](https://github.com/pjcampbe11/velociraptor-detection-stack/blob/main/docs/repo-contract.md) layout and a `Visibility:` line in the README |
| What the stack makes | `Custom.Stack.IOCSweep`, `Custom.Stack.Sigma`, `Custom.Stack.Yara`, `suricata/rules/stack.rules`, VirusTotal hunting rules, a port report |
| One command | `python scripts/respond.py --repo ../<threat>-detection --api api.config.yaml` (canary by default) |
| Gates | G1 a person reviews the draft, G2 lint + tests, G3 a clean canary before `--fleet`, G4 a person approves containment |
| Output | `results/<HuntId>/<Artifact>__<Source>.jsonl` |

## The pipeline

![From a new threat to hunt results](docs/images/pipeline-overview.svg)

```mermaid
flowchart LR
    T["1. Threat identified"] --> P["2. Fill the prompt"]
    P --> M["3. Model drafts the repo"]
    M --> G1{"4. G1: review"}
    G1 -->|fix and regenerate| P
    G1 -->|approved| R["5. Commit the detection repo"]
    R --> K["6. Make it a pack<br/>pack.yaml, vendor/, pack.lock"]
    K --> G2{"7. G2: build + test"}
    G2 -->|lint or test fails| R
    G2 -->|green| C{"8. G3: canary hunt"}
    C -->|noisy or wrong| R
    C -->|clean| F["9. Fleet hunt, results JSONL"]
```

| # | Stage | Who | What comes out | Where it's explained |
| --- | --- | --- | --- | --- |
| 1 | Threat identified | You, or a feed | Advisory URLs, CVEs, first-seen date | [Step 1](#step-1-a-threat-is-identified) |
| 2 | Fill the prompt | You | A filled prompt | [Step 2](#step-2-fill-in-the-generator-prompt), [prompt walkthrough](docs/prompt-walkthrough.md) |
| 3 | Model drafts | Model | Every file, each under a `=== path ===` line | [Step 2](#step-2-fill-in-the-generator-prompt) |
| 4 | Review (G1) | You | A repo you'd put your name to | [Step 3](#step-3-review-the-draft-g1) |
| 5 | Commit | You | `<threat>-detection` on GitHub | [Step 3](#step-3-review-the-draft-g1) |
| 6 | Make it a pack | `sync_packs.py` | `packs/<id>/pack.yaml`, `vendor/`, `pack.lock` | [Step 4](#step-4-the-repo-becomes-a-pack) |
| 7 | Build and test (G2) | `build.py`, pytest, `artifacts verify` | Artifacts, Suricata rules, port report | [Step 5](#step-5-build-and-test-g2) |
| 8 | Canary (G3) | `respond.py` | Results from the `canary` label | [Step 6](#step-6-publish-canary-fleet-g3) |
| 9 | Fleet | `respond.py --fleet` or `--cidr` | `results/<HuntId>/*.jsonl` | [Step 6](#step-6-publish-canary-fleet-g3) |

A failed gate always sends you back to the detection repo. You fix the rule there and re-sync.
Nobody edits `packs/<id>/vendor/` by hand, because the next sync would overwrite it and
`sync_packs.py --check` would flag it.

## Step 0: what to hunt, and where

Before a threat is "identified" somebody has to decide what is worth hunting. That input comes
in two shapes:

- **Hunt-led:** a row from a hunt matrix. A technique, what it looks like, and which logs show
  it. No CVE needed.
- **Threat-led:** a new advisory or KEV entry, with public reporting to cite.

[docs/hunt-intake.md](docs/hunt-intake.md) has both: a 20-row hunt matrix with a column saying
whether each technique can land in the stack, a generic first-90-days hunt plan showing where
this pipeline fits, starter KQL and Falcon queries, and a table of critical public findings from
November 17 to December 17, 2026. One row of each kind is carried through as a worked example
(see [Worked examples](#worked-examples)).

The one question that matters at this stage is where the evidence lives. Windows host evidence
ports to the stack. Identity, cloud and appliance evidence stays in the SIEM, and the port
report will say so. Knowing that before you write the prompt saves a surprise at Step 5.

## Step 1: a threat is identified

Anything with enough detail to write detections from: a vendor advisory, a CVE with public
reporting, a threat intel blog, or your own incident. What you need before moving on:

- **Sources you can cite.** NemesIIS had Microsoft's advisory, Searchlight Cyber's write-up and
  several vendor blogs within days. O-UNC-103 had one Okta post, and its IP indicators went only
  to Okta customers, so that repo has none.
- **What's affected,** including what isn't. "Classic ASP.NET on IIS, not ASP.NET Core" changes
  which servers you hunt.
- **What telemetry you have.** This decides whether a rule is a hunt or a note in the README.

## Step 2: fill in the generator prompt

![Prompt anatomy](docs/images/prompt-anatomy.svg)

The prompt has a header you fill in and ten sections you mostly leave alone. Each section shapes one
part of the output, and almost every part has a stack check behind it. The full walkthrough, with
how each field was (illustratively) filled for both examples, is in [docs/prompt-walkthrough.md](docs/prompt-walkthrough.md).

The fields that cause trouble later:

| Field | Get it wrong and... |
| --- | --- |
| `{{repo-name}}` | The pack id is the repo name minus `-detection`. `o-unc-103-detection` becomes pack `o-unc-103`. |
| Visibility | Anything but `public` or `TLP:CLEAR`, or no line at all, makes `sync_packs.py --new` build a private pack. |
| Environment notes | Leave it empty and you get Sysmon rules for hosts without Sysmon. |
| SID block | Overlapping SIDs fail the stack's pytest. Stay below 9950000, where the stack's own generated rules start. |

You can fill it by hand, or with a values file:

```text
$ python3 scripts/fill_prompt.py --prompt ../velociraptor-detection-stack/prompts/detection-repo-generator.md \
      --values examples/o-unc-103.values.json --out filled-prompt.txt
wrote filled-prompt.txt (89 lines)
```

[`scripts/fill_prompt.py`](scripts/fill_prompt.py) refuses to write anything if a value is missing,
the repo name already ends in `-detection`, the visibility isn't one `sync_packs.py` knows, or any
`{{placeholder}}` is left. The filled prompts for both examples are in [examples/](examples/).

Give the prompt to a model that can read the source URLs. The answer is every file in full, each
starting with `=== path/to/file ===`. [`scripts/split_output.py`](scripts/split_output.py) turns
that into a folder and refuses paths outside the repo contract, absolute paths and `..`:

```text
python3 scripts/split_output.py draft.txt --out ../acme-rce-detection --dry-run
```

## Step 3: review the draft (G1)

This is the gate that matters most, because it's the only one that checks whether the content is
true. The stack can tell you a rule is malformed; it can't tell you a hash was made up.

The short version of [docs/review-checklist.md](docs/review-checklist.md):

- Every IOC has a source, and the source says it. Open them.
- Every rule says why it exists and what else could trigger it.
- No condition like `selection_x and 1 of selection_*` (see [findings](#found-while-writing-this-guide)).
- Real Windows names (tasks, services) say in `context` what makes the bad copy different.
- The README's first line after the title is `Visibility: public` (or private).
- Making the repo public is your decision, done by hand.

## Step 4: the repo becomes a pack

![Pack to stack](docs/images/pack-to-stack.svg)

```mermaid
flowchart LR
    subgraph repo["o-unc-103-detection @ 9d8c98d"]
        r1["iocs/iocs.csv<br/>6 rows"]
        r2["rules/sigma/*.yml<br/>18 rules"]
        r3["rules/yara/*.yar<br/>2 rules"]
        r4["rules/suricata/*.rules<br/>SIDs 9103001-3"]
    end
    subgraph pack["packs/o-unc-103/"]
        y["pack.yaml<br/>sync map + kinds"]
        v["vendor/<br/>iocs.csv, sigma/, yara/, suricata/"]
        l["pack.lock<br/>commit + SHA-256 per file"]
    end
    subgraph build["build.py output"]
        b1["Custom.Stack.IOCSweep<br/>mail.tm row"]
        b2["Custom.Stack.Sigma<br/>2 ported, 16 to the SIEM"]
        b3["Custom.Stack.Yara<br/>+ vt/ hunting rules"]
        b4["suricata/rules/stack.rules<br/>pack rules + sid 9950145-6"]
        b5["docs/port-report.md"]
    end
    r1 & r2 & r3 & r4 -->|sync_packs.py| v
    y -.-> v
    v --> l
    v -->|build.py| b1 & b2 & b3 & b4 & b5
```

`packs/<id>/pack.yaml` is the bridge. Its `sync` block says where each file comes from, and its
top-level lists tell `build.py` what kind of file each one is. For O-UNC-103:

```yaml
id: o-unc-103
title: O-UNC-103 (Okta-reported ARTEX operator, identity attacks)
upstream: https://github.com/pjcampbe11/o-unc-103-detection
visibility: public
iocs:
- iocs.csv
sigma:
- sigma/*.yml
yara:
- yara/*.yar
suricata:
- suricata/*.rules
artifacts: []
sync:
  repo_dir: o-unc-103-detection
  files:
    iocs/iocs.csv: iocs.csv
    rules/sigma/*.yml: sigma/
    rules/yara/*.yar: yara/
    rules/suricata/*.rules: suricata/
```

`sync_packs.py` copies the files into `vendor/` and writes `pack.lock` with the upstream commit
(`9d8c98dd213d...`) and a SHA-256 for every file. `--check` compares the two and exits 1 when they
differ. NemesIIS's pack.yaml also has the one thing a model can't decide, an override: the fake
`MicrosoftEdgeUpdateTaskMachineCore` task only counts when its action runs from `C:\Users\Public\`.

**The Visibility line.** `sync_packs.py --new` reads it from the README. Both example repos lost it
on GitHub, so for O-UNC-103:

```text
$ python scripts/sync_packs.py --sources .. --new ../o-unc-103-detection
pack 'o-unc-103' is private: pass --private-dir (or set STACK_PRIVATE_DIR)
exit=1
```

It fails closed, which is right, but it isn't what a public repo wants. Restore the line, or commit
a hand-written pack.yaml like the one above. Every file and every rule is followed through in
[docs/pack-to-stack.md](docs/pack-to-stack.md).

## Step 5: build and test (G2)

```text
$ python scripts/build.py
packs: 6 public, 0 private built
sigma: 28 ported, 39 not ported (docs/port-report.md)
iocs:  125 swept on hosts, 87 not host-checkable
yara:  9 rules
suricata generated SIDs end at 9950222

$ python -m pytest -q tests
45 passed, 3 skipped
```

What happens in there:

- **Sigma lint** runs first and can stop the build (exit 1).
- **IOCs** become rows in `Custom.Stack.IOCSweep`, which checks seven places on each host:
  connections, DNS cache, hosts file, files, scheduled tasks, run keys and loaded image hashes.
  Types that can't be checked on a host (ASNs, email patterns) are counted but not swept.
- **Sigma rules** with a Windows log source go into `Custom.Stack.Sigma`. The rest are listed in
  the port report with the reason. For O-UNC-103 that's 16 of 18, because they read Okta and
  Auth0 logs, which belong in your SIEM.
- **YARA** goes into `Custom.Stack.Yara` and VirusTotal Livehunt/Retrohunt files.
- **Suricata**: pack rules are copied as-is, and every domain and IP IOC gets generated DNS, TLS SNI
  or IP rules from SID 9950000 up.
- **pytest** checks SIDs are unique and in range, YARA compiles with unique names, IOC overrides
  reach the artifact, and the self-including wildcard lint works. The 3 skips are the YARA compile
  tests; no YARA library was installed for this run. The stack's CI installs `yara-x`.
- **`velociraptor artifacts verify`** runs in the stack's CI with a pinned binary. It was skipped
  here because the binary wasn't installed, and `respond.py` says so in its output.

## Step 6: publish, canary, fleet (G3)

```text
python scripts/respond.py --repo ../o-unc-103-detection --api api.config.yaml            # canary label
python scripts/respond.py --repo ../o-unc-103-detection --api api.config.yaml --fleet    # after a clean canary
python scripts/respond.py --repo ../o-unc-103-detection --build-only                      # no server: steps 1-5
```

`respond.py` runs eight steps and stops at the first failure: pack, sync, build, test, verify,
publish (`artifact_set` over gRPC), hunt, results. The hunt goes to the `canary` label unless you
pass `--fleet` or `--cidr`. Results land in `results/<HuntId>/<Artifact>__<Source>.jsonl`, one
row per line, and IOCSweep rows carry `Pack`, `Indicator` and `Context` so you know which repo
a hit came from.

Only the `--build-only` path was run for this guide ([docs/evidence/08-respond-build-only.txt](docs/evidence/08-respond-build-only.txt)).

Read the canary results before widening. A rule that fires on every canary will fire on every host.

## Worked examples

### NemesIIS: a software flaw, endpoint-heavy

| Stage | What happened |
| --- | --- |
| Threat | CVE-2026-142748, pre-auth RCE in classic ASP.NET on IIS. Patched December 8, 2026; exploited from December 9; then the Autohunt worm |
| Prompt | Filled copy: [examples/nemesiis.filled-prompt.txt](examples/nemesiis.filled-prompt.txt) (illustrative) |
| Repo | 111 IOC rows, 14 Sigma rules (process, file, registry, DNS, IIS web logs), SPL/KQL queries, deep docs. No YARA or Suricata |
| Pack | Hand-written pack.yaml with one `ioc_overrides` entry for the fake Edge updater task |
| Build | 14 of 14 Sigma rules ported to the endpoint; 78 IOCs swept, 33 not host-checkable |
| Gate that fired | G2: re-syncing the upstream worm rule fails Sigma lint (see findings) |

### O-UNC-103: an identity campaign, SIEM-heavy

| Stage | What happened |
| --- | --- |
| Threat | Okta Threat Intelligence, December 17, 2026: agentic tooling (ARTEX) logging in to Okta and Auth0 tenants with stolen credentials |
| Prompt | Filled copy: [examples/o-unc-103.filled-prompt.txt](examples/o-unc-103.filled-prompt.txt) (illustrative) |
| Repo | 6 IOC rows (one domain, two ASNs, three email patterns), 18 Sigma rules, 2 YARA rules for leaked identity secrets, 3 Suricata rules in SID block 9103001-9103099 |
| Pack | `--new` made it private (no Visibility line); a hand-written public pack.yaml was used |
| Build | 2 of 18 Sigma rules ported (IIS web log, Sysmon DNS); 16 stay in the SIEM. 1 IOC swept, 5 not host-checkable. 2 YARA rules. 2 generated Suricata rules for mail.tm |
| Lesson | An identity campaign still gets endpoint coverage, but most of its value is in the SIEM queries. The port report makes that split visible |

### LSASS memory dump: hunt-led, no CVE

| Stage | What happened |
| --- | --- |
| Threat | Row T1003.001 from the [hunt matrix](docs/hunt-intake.md#a-hunt-matrix-what-to-look-for-and-which-logs-show-it) |
| Prompt | [examples/hunt-led/lsass-dump.filled-prompt.txt](examples/hunt-led/lsass-dump.filled-prompt.txt), `cve_ids` set to `none` |
| Repo | A hand-written stand-in with three Sigma rules: [examples/hunt-led/lsass-comsvcs-detection/](examples/hunt-led/lsass-comsvcs-detection/) |
| Build | `--new` made a public pack. comsvcs and ProcDump rules ported; the lsass handle-access rule did not ("No log source defined for process_access/windows/*") ([evidence 11](docs/evidence/11-hunt-led-example-stack-run.txt)) |
| Lesson | Half the hunt runs in Velociraptor; the handle-access half stays in the SIEM until someone adds a `process_access` source. Full walk-through in [hunt-intake.md](docs/hunt-intake.md#worked-example-1-lsass-memory-dump-hunt-led) |

### vCenter CVE-2026-123890: threat-led, appliance

| Stage | What happened |
| --- | --- |
| Threat | Directory Service authentication bypass, CVSS 9.8, exploited since September 2026, in KEV since November 20 |
| Prompt | [examples/critical-findings/vcenter-cve-2026-123890.filled-prompt.txt](examples/critical-findings/vcenter-cve-2026-123890.filled-prompt.txt) |
| Repo, build | Not run. Expected split: appliance syslog rules stay in the SIEM, Windows jump-host rules port. See [hunt-intake.md](docs/hunt-intake.md#worked-example-2-vcenter-cve-2026-123890-threat-led) |

## What adding one pack changed

Stack build with the five packs at `45adc12`, then with O-UNC-103 added
([00-baseline-build.txt](docs/evidence/00-baseline-build.txt), [05-sync-build-ounc103.txt](docs/evidence/05-sync-build-ounc103.txt)):

| | Before | After | Change |
| --- | --- | --- | --- |
| Packs | 5 | 6 | +1 |
| Sigma ported to endpoints | 26 | 28 | +2 |
| Sigma not ported | 23 | 39 | +16 (Okta/Auth0 rules) |
| IOCs swept on hosts | 124 | 125 | +1 (mail.tm) |
| IOCs not host-checkable | 82 | 87 | +5 (2 ASNs, 3 email patterns) |
| YARA rules | 7 | 9 | +2 |
| Last generated Suricata SID | 9950220 | 9950222 | +2 (mail.tm DNS and TLS SNI) |
| pytest | | 45 passed, 3 skipped | YARA compile tests skipped, no YARA library installed |

## Running it in Azure

![Azure automation of the pipeline](docs/images/azure-automation.svg)

```mermaid
flowchart LR
    A["Logic Apps intake<br/>RSS, CISA KEV, Sentinel TI"] --> B["GitHub Actions<br/>fill prompt, model, split"]
    B --> C{"G1: draft PR review"}
    C --> D["GitHub Actions on the stack<br/>sync, build, pytest (G2)"]
    D --> E["Hybrid Runbook Worker on the stack VM<br/>respond.py canary (G3), then fleet"]
    E --> F["Logs Ingestion API + DCR<br/>StackHunt_CL"]
    F --> G["Sentinel analytics<br/>+ automation rules"]
    G --> H{"G4: Teams approval"}
    H --> I["Playbook: label / isolate"]
```

Each service does the step it's good at, and every step that changes something a person cares
about waits for that person. The stack VM publishes and hunts itself, started by an Automation
job that runs on the VM, so the Velociraptor API certificate never leaves it. Results reach
Sentinel through the Logs Ingestion API. Key Vault and managed identities hold the rest, and
Azure Monitor alerts fire when a Logic App run or an Automation job fails.

The full design, with every Azure claim linked to Microsoft Learn, is in
[docs/azure-automation.md](docs/azure-automation.md). Reference code, none of it deployed:

| File | What it is | Tested |
| --- | --- | --- |
| [scripts/fill_prompt.py](scripts/fill_prompt.py) | Fills the prompt from a values file | Unit tests; run against the real prompt |
| [scripts/split_output.py](scripts/split_output.py) | Splits model output into contract paths only | Unit tests |
| [azure/github-actions/generate-detection-repo.yml](azure/github-actions/generate-detection-repo.yml) | Values file to draft PR, OIDC sign-in, Azure OpenAI call | Parses; never run |
| [azure/github-actions/stack-build.yml](azure/github-actions/stack-build.yml) | Sync, build, pytest, PR on the stack | Parses; never run |
| [azure/runbook/run_hunt.py](azure/runbook/run_hunt.py) | Hybrid worker job: canary by default, fleet needs `--approved-by` | Unit tests for command building; never run in Azure |
| [azure/runbook/results_to_sentinel.py](azure/runbook/results_to_sentinel.py) | JSONL to `StackHunt_CL` | Unit tests for row shaping; upload never run |
| [azure/monitor/dcr.json](azure/monitor/dcr.json) | Data collection rule for the table | Parses; a test checks it matches the script's columns |
| [azure/sentinel/stackhunt-new-hits.kql](azure/sentinel/stackhunt-new-hits.kql) | Analytics rule query | Not validated |

The workflows sit in `azure/github-actions/`, not `.github/workflows/`, so they never run in this repo.

## Found while writing this guide

Real problems in the three repos, found by running them. Fixes for all four are ready as
patches (one commit per repo) and were checked by running each repo's own tests and the stack
build again ([10-upstream-fixes-verified.txt](docs/evidence/10-upstream-fixes-verified.txt)).
They are not pushed from here.

1. **The NemesIIS worm rule on GitHub matches every `schtasks /create`.** Its condition is
   `selection_task_cmd and 1 of selection_task_*`, and the wildcard includes `selection_task_cmd`.
   The stack's vendored copy is fixed (`schtasks_create`), so `sync_packs.py --check` reports the
   file as stale, and syncing upstream makes `build.py` fail lint with exit 1
   ([02-sync-nemesiis-upstream.txt](docs/evidence/02-sync-nemesiis-upstream.txt),
   [02b-nemesiis-worm-rule-diff.txt](docs/evidence/02b-nemesiis-worm-rule-diff.txt)).
   **Fix:** the upstream rule now uses `schtasks_create`, identical to the stack's copy.
   `--check` reports the pack up to date.
2. **Both example READMEs are missing the `Visibility:` line.** `sync_packs.py --new` therefore
   treats o-unc-103-detection as private and stops without `--private-dir`
   ([03-new-ounc103-github.txt](docs/evidence/03-new-ounc103-github.txt)). The o-unc-103 README
   still refers to "the Visibility: line at the top" further down, and its own test
   `test_readme_contract_lines` fails without it. The line had been removed on purpose to tidy
   the page. **Fix:** the line goes back inside an HTML comment right under the title, so GitHub
   doesn't show it but the stack's check (which reads raw Markdown) still finds it. `--new` now
   makes a public pack. The stack's `docs/repo-contract.md` now mentions this form.
3. **Placeholder names differ.** The stack's README (Part 8) called the CVE placeholder `{{CVE}}`;
   the prompt uses `{{CVE_IDS or "none"}}`. **Fix:** the README now uses the prompt's name.
4. **The port report explained Okta and Auth0 differently.** Okta rules said "Cloud audit log
   (okta/okta). Lives in the SIEM, not on an endpoint". Auth0 rules said "No log source defined
   for */auth0/auth0", which reads like an error. **Fix:** `auth0` joins the cloud audit list in
   `scripts/stacklib.py`, with a new test. All four Auth0 rows now read "Cloud audit log
   (auth0/auth0)".

## Repo layout

```text
README.md                         this guide
docs/
  hunt-intake.md                  Step 0: hunt matrix, 90-day plan, critical findings
  prompt-walkthrough.md           the generator prompt, section by section
  pack-to-stack.md                repo -> pack -> build output, file by file
  review-checklist.md             what to check at G1-G4
  azure-automation.md             Azure design (not deployed)
  images/*.svg                    diagrams, generated by scripts/build_diagrams.py
  evidence/                       logs from the local stack runs on 2026-12-18
examples/
  *.values.json                   illustrative prompt inputs for the NemesIIS and O-UNC-103 examples
  *.filled-prompt.txt             the prompt filled with them (fill_prompt.py output)
  hunt-led/                       LSASS example: values, filled prompt, stand-in detection repo
  critical-findings/              vCenter CVE-2026-123890 example: values, filled prompt
scripts/
  fill_prompt.py                  values file -> filled prompt
  split_output.py                 model output -> files (contract paths only)
  build_diagrams.py               docs/images/*.svg (standard library only)
  check_docs.py                   links, anchors and images in every Markdown file
  check_leaks.py                  fails if any private marker (company, people) appears in the repo
azure/
  github-actions/                 reference workflows (not in .github/workflows on purpose)
  runbook/                        Hybrid Runbook Worker job + Sentinel upload
  monitor/dcr.json                data collection rule
  sentinel/*.kql                  analytics rule query
tests/
  test_tools.py                   unit tests (standard library only)
  fixtures/                       main template block of the prompt at stack commit 45adc12
.github/workflows/docs.yml        CI: tests, diagram freshness, doc links, leak check
```

## Testing

| Check | Result | Rerun |
| --- | --- | --- |
| Unit tests | 23 passed | `python3 -m unittest discover -s tests -v` |
| Diagrams match their generator | OK | `python3 scripts/build_diagrams.py --check` |
| Links, anchors and images in every Markdown file | OK | `python3 scripts/check_docs.py` |
| External URLs in the docs | **Not checked by script.** The machine this was built on can't reach most outside hosts. Microsoft Learn pages were confirmed through Microsoft Learn's own search, GitHub paths in local clones, news and vendor pages through web search on 2026-12-18 | `python3 scripts/check_docs.py --external` |
| Mermaid blocks parse | 4 of 4 OK (mermaid 13.0.0 `mermaid.parse`, run locally; a deliberately broken block fails) | not in CI (needs Node) |
| Both workflow YAMLs and `dcr.json` parse | OK | PyYAML / `json` |
| No private markers (company, people) anywhere in the repo | OK | `python3 scripts/check_leaks.py` (CI reads the list from the `LEAK_MARKERS` secret) |
| `fill_prompt.py` against the stack's real prompt | All four examples filled, nothing left | see [Step 2](#step-2-fill-in-the-generator-prompt) |
| Stack build, sync, `--check`, `--new`, pytest, `respond.py --build-only` | Ran; output in [docs/evidence/](docs/evidence/) | commands at the top of each evidence file's section |
| YARA compile tests in the stack | **Skipped** (needs `yara-python` or `yara-x`, not installed) | stack CI runs them |
| `velociraptor artifacts verify` | **Not run** (no binary) | stack CI runs it |
| Publish, canary, fleet hunt | **Not run** (no server) | |
| Anything in Azure | **Not run** | see [azure-automation.md](docs/azure-automation.md#what-has-and-hasnt-been-checked) |

## Sources

- [velociraptor-detection-stack](https://github.com/pjcampbe11/velociraptor-detection-stack): `scripts/sync_packs.py`, `scripts/build.py`, `scripts/respond.py`, `scripts/stack.py`, `prompts/detection-repo-generator.md`, `docs/repo-contract.md`
- [nemesiis-detection](https://github.com/pjcampbe11/nemesiis-detection)
- [o-unc-103-detection](https://github.com/pjcampbe11/o-unc-103-detection)
- Microsoft, [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- Okta Threat Intelligence, [State-aligned ARTEX operator targets chipmakers and newsmakers](https://www.okta.com/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/)
- Microsoft Learn pages for the Azure design: listed in [docs/azure-automation.md](docs/azure-automation.md#microsoft-learn-pages-used)
- [Velociraptor](https://docs.velociraptor.app/), [Sigma](https://sigmahq.io/), [YARA](https://virustotal.github.io/yara/), [Suricata](https://docs.suricata.io/)

## License

MIT. See [LICENSE](LICENSE).
