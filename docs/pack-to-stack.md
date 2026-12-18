# How a detection repo becomes stack input

This page follows one detection repo, [o-unc-103-detection](https://github.com/pjcampbe11/o-unc-103-detection)
at commit `9d8c98d`, through [velociraptor-detection-stack](https://github.com/pjcampbe11/velociraptor-detection-stack)
at commit `45adc12`, file by file. Every snippet below is copied from a real run on December 18,
2026 (the full logs are in [evidence/](evidence/)). That run was a local build only: nothing was
published to a Velociraptor server and no hunt ran.

![Pack to stack](images/pack-to-stack.svg)

## Contents

- [The contract in one table](#the-contract-in-one-table)
- [Step 1: pack.yaml tells the stack what to copy](#step-1-packyaml-tells-the-stack-what-to-copy)
- [Step 2: sync_packs.py copies and pins](#step-2-sync_packspy-copies-and-pins)
- [Step 3: build.py turns files into artifacts and rules](#step-3-buildpy-turns-files-into-artifacts-and-rules)
- [Step 4: tests and verify](#step-4-tests-and-verify)
- [Step 5: publish, hunt, results](#step-5-publish-hunt-results)
- [What doesn't make it to the endpoint, and why that's fine](#what-doesnt-make-it-to-the-endpoint-and-why-thats-fine)

## The contract in one table

The stack doesn't care how a detection repo was written. It cares that files sit where its
[repo contract](https://github.com/pjcampbe11/velociraptor-detection-stack/blob/main/docs/repo-contract.md)
says they should. `sync_packs.py --new` uses these defaults:

| In the detection repo | Copied to `packs/<id>/vendor/` | Listed in pack.yaml as | What build.py makes of it | Where it runs |
| --- | --- | --- | --- | --- |
| `iocs/iocs.csv` | `iocs.csv` | `iocs: [iocs.csv]` | rows in `Custom.Stack.IOCSweep` (7 sources: connections, DNS cache, hosts file, files, tasks, run keys, image hashes); domains and IPs also become Suricata rules | Endpoints, network sensor |
| `rules/sigma/*.yml` | `sigma/` | `sigma: ["sigma/*.yml"]` | lint first, then rules with a Windows log source go into `Custom.Stack.Sigma`; the rest are listed in the port report | Endpoints (event logs) or your SIEM |
| `rules/yara/*.yar` | `yara/` | `yara: ["yara/*.yar"]` | `Custom.Stack.Yara`, plus VirusTotal Livehunt/Retrohunt files from `build_vt.py` | Endpoints, VirusTotal |
| `rules/suricata/*.rules` | `suricata/` | `suricata: ["suricata/*.rules"]` | copied as-is into `suricata/rules/stack.rules` | Network sensor |
| `velociraptor/*.yaml` | `artifacts/` | `artifacts: [...]` | copied into `artifacts/build/` and verified | Endpoints |

`queries/` (SPL, KQL) and `docs/` stay in the detection repo. They're for people and SIEMs,
not for Velociraptor.

## Step 1: pack.yaml tells the stack what to copy

`packs/o-unc-103/pack.yaml`, as delivered with the O-UNC-103 repo (hand-written, because of the
Visibility problem described below):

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

Two halves. The top lists (`iocs`, `sigma`, ...) tell `build.py` which vendored files are which
kind. The `sync` block tells `sync_packs.py` where they come from: `repo_dir` is the folder name
under `--sources`, and each `files` entry maps an upstream glob to a vendor path.

NemesIIS's pack.yaml adds the one thing generated content can't know, an override:

```yaml
ioc_overrides:
  # The real Edge updater task has this exact name. Only the fake copy that
  # runs from C:\Users\Public counts.
  - value: MicrosoftEdgeUpdateTaskMachineCore
    require_action: '(?i)\\Users\\Public\\'
```

### The Visibility line

`sync_packs.py --new` reads `visibility` from the README, from a line like `Visibility: public`.
`public` and `TLP:CLEAR` make a public pack; anything else, **including no line at all**, makes a
private one, and a private pack has to live outside the stack repo (`--private-dir`). On the
GitHub copy of o-unc-103-detection the line is gone, so:

```text
$ python scripts/sync_packs.py --sources .. --new ../o-unc-103-detection
pack 'o-unc-103' is private: pass --private-dir (or set STACK_PRIVATE_DIR)
exit=1
```

With `--private-dir` it scaffolds `visibility: private`, `title: o-unc-103-detection` and
`upstream: https://github.com/<owner>/o-unc-103-detection`
([evidence/04-new-ounc103-private.txt](evidence/04-new-ounc103-private.txt)). That's safe (it
fails closed) but not what a public repo wants. Fix the README, or commit a hand-written pack.yaml
like the one above.

## Step 2: sync_packs.py copies and pins

```text
$ python scripts/sync_packs.py --sources .. --pack o-unc-103
  o-unc-103: updated iocs.csv
  o-unc-103: updated sigma/auth0_ounc103_client_credentials_spray.yml
  ...
```

It writes `packs/o-unc-103/vendor/` (1 CSV, 18 Sigma, 1 YARA, 1 Suricata file) and
`packs/o-unc-103/pack.lock`:

```json
{
 "upstream_commit": "9d8c98dd213d777f72296480facd09e1b77d0005",
 "files": {
  "iocs.csv": "4a5cb9143cd2733bf633b57e875d35850d8ecca9c38382d13df1ea64851cb9ec",
  "sigma/auth0_ounc103_client_credentials_spray.yml": "864156d3a6fbfbde75539d89e42759d923948c020ba730b8c4e114abb1300af6",
  ...
```

The lock is what makes the stack reproducible: which upstream commit, and the SHA-256 of every
copied file. `sync_packs.py --check` compares vendor against upstream and exits 1 on any
difference. Today it does exactly that for NemesIIS
([evidence/01-sync-check.txt](evidence/01-sync-check.txt)), for a good reason covered next.

## Step 3: build.py turns files into artifacts and rules

```text
$ python scripts/build.py
packs: 6 public, 0 private built
sigma: 28 ported, 39 not ported (docs/port-report.md)
iocs:  125 swept on hosts, 87 not host-checkable
yara:  9 rules
suricata generated SIDs end at 9950222
```

**Sigma lint comes first, and it can stop everything.** The NemesIIS repo on GitHub still has
this in its worm rule:

```yaml
condition: selection_task_cmd and 1 of selection_task_*
```

`selection_task_*` includes `selection_task_cmd`, so the second half is always true and the rule
matches every `schtasks /create`. The stack's vendored copy was fixed by renaming the selection to
`schtasks_create` ([evidence/02b-nemesiis-worm-rule-diff.txt](evidence/02b-nemesiis-worm-rule-diff.txt)).
Re-syncing from upstream brings the bug back and the build refuses it:

```text
Sigma lint failed for nemesiis/proc_creation_win_nemesiis_autohunt_worm.yml:
  'selection_task_cmd and 1 of selection_task_*' - the wildcard includes selection_task_cmd itself,
  so the clause is just 'selection_task_cmd'. Rename selection_task_cmd so it does not start with selection_task_.
exit=1
```

The fix belongs in nemesiis-detection. Until then `--check` keeps reporting the file as stale,
which is the stack telling you that vendor and upstream disagree.

**IOCs become rows in one artifact.** Each `iocs.csv` row turns into a line of the
`Custom.Stack.IOCSweep` parameter table, `Pack,Type,Value,Regex,Require,Context`. The O-UNC-103
domain:

```text
"o-unc-103","domain","mail.tm","(?i)(^|[^a-z0-9-])mail\.tm($|[^a-z0-9-])","","Disposable mail service ..."
```

and the NemesIIS override in action, where `Require` holds the `require_action` regex:

```text
"nemesiis","task","MicrosoftEdgeUpdateTaskMachineCore","(?i)(^|\\)MicrosoftEdgeUpdateTaskMachineCore$","(?i)\\Users\\Public\\","Fake copy whose action runs from C:\Users\Public\ - alert on the action path"
```

`mail[.]tm` was defanged in the CSV; the stack refangs it. The two ASNs and three email patterns
in the O-UNC-103 CSV can't be checked on a Windows host, so they count under "not host-checkable"
(1 swept, 5 not, for this pack).

**Suricata.** The pack's own rules are copied as-is (SIDs 9103001 to 9103003, the unsigned JWT
probes). Domain and IP IOCs get generated rules from the stack's own SID range starting at
9950000:

```text
alert dns $HOME_NET any -> any any (msg:"O-UNC-103 DNS lookup mail.tm (...)"; dns.query; dotprefix; content:".mail.tm"; nocase; endswith; classtype:trojan-activity; sid:9950145; rev:1;)
alert tls $HOME_NET any -> any any (msg:"O-UNC-103 TLS SNI mail.tm (...)"; tls.sni; dotprefix; content:".mail.tm"; nocase; endswith; classtype:trojan-activity; sid:9950146; rev:1;)
```

This is why the generator prompt tells the model not to write DNS/SNI rules for IOC domains.

**YARA.** Both O-UNC-103 rules (`OUNC103_Okta_SSWS_Token_In_File`,
`OUNC103_Auth0_Client_Secret_In_File`) land in `Custom.Stack.Yara`, and `build_vt.py` splits them
into Livehunt and Retrohunt files ([evidence/07-build-vt.txt](evidence/07-build-vt.txt)).

**Port report.** `docs/port-report.md` says, per rule, whether it became a host artifact and if
not, why. For O-UNC-103 ([evidence/09-port-report-o-unc-103.md](evidence/09-port-report-o-unc-103.md)):

| Ported | Rule | Needs |
| --- | --- | --- |
| yes | `web_ounc103_jwt_alg_none.yml` | IIS with W3C logging |
| yes | `win_ounc103_mailtm_dns_query.yml` | Sysmon |
| no (12) | `okta_ounc103_*.yml` | "Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint" |
| no (4) | `auth0_ounc103_*.yml` | "No log source defined for */auth0/auth0" |

`artifacts/build/MANIFEST.json` records the build time, each pack's input hashes, the outputs and
the last Suricata SID.

## Step 4: tests and verify

```text
$ python -m pytest -q tests
45 passed, 3 skipped
```

The 3 skips are the YARA compile tests: `yara-python` and `yara-x` weren't installed for this run.
The stack's CI installs `yara-x` and runs them. Among the tests that matter for new packs:
SIDs unique and in range, YARA compiles with unique names, an IOC override reaches the artifact,
and the self-including wildcard lint.

`velociraptor artifacts verify` runs in the stack's CI with a SHA-pinned binary. On this run there
was no binary, and `respond.py` said so instead of pretending:

```text
=== 5. verify
  velociraptor binary not found here - skipped (CI and Install-DetectionStack.ps1 verify too)
```

## Step 5: publish, hunt, results

Not run for this guide. What `respond.py` does after verify, from its own source:

6. **publish**: `artifact_set()` on the server over the gRPC API, using `api.config.yaml`.
7. **hunt**: the `canary` label by default; `--fleet` for every enrolled client; `--cidr` to label
   and hunt one subnet. Default artifacts: IOCSweep, Sigma, Yara, MCPTunnel, WindowsPersistence,
   PS4104, Custom.AOF.Hunt, Custom.ARTEXUltra.Triage, Custom.Stack.BYOVD.
8. **results**: waits until started clients finish (up to `--wait-minutes`), then writes one
   file per artifact source: `results/<HuntId>/<Artifact>__<Source>.jsonl`, one JSON row per line.
   IOCSweep rows carry `Pack`, `Indicator` and `Context`, so you know which repo a hit came from.

Those JSONL files are the input to the Azure half: [azure-automation.md](azure-automation.md#f-send-results-logs-ingestion-api).

## What doesn't make it to the endpoint, and why that's fine

O-UNC-103 is an identity campaign. 16 of its 18 Sigma rules read Okta and Auth0 logs, which no
endpoint has. The stack is honest about it in the port report, and those rules are still useful:
run them in Sentinel or Splunk through the detection repo's `queries/`. The endpoint side still
gets real coverage: the mail.tm DNS rule, the JWT web rule, the two YARA rules for leaked secrets
on disk, and the Suricata rules. That split, endpoint vs. SIEM, is the main thing to look at in
the port report for any new pack.
