# Review checklist: the four gates

The pipeline has four places where it stops until something says yes. Two are people (G1, G4),
one is code (G2), and one is code plus a person (G3). This page is what to look at at each one.

## Contents

- [G1: reviewing a generated detection repo](#g1-reviewing-a-generated-detection-repo)
- [G2: lint, build, tests](#g2-lint-build-tests)
- [G3: the canary hunt](#g3-the-canary-hunt)
- [G4: containment](#g4-containment)

## G1: reviewing a generated detection repo

Treat the model's output like a junior analyst's first draft: probably mostly right, and the
wrong parts look exactly as confident as the right parts.

**IOCs (`iocs/iocs.csv`)**

- [ ] Every row has a `source` you can open, and the source actually says this indicator.
      Open a sample of them, not just the first one.
- [ ] No hashes, domains or IPs that appear only in the model's text. "Plausible" is not a source.
- [ ] Legitimate services are marked as such in `context` (O-UNC-103's `mail[.]tm` row says it's
      a public disposable mail service, so a lookup is a lead, not proof).
- [ ] Names that collide with real software have an override plan. NemesIIS's fake
      `MicrosoftEdgeUpdateTaskMachineCore` task has the same name as the real Edge updater, so the
      stack's pack.yaml carries `ioc_overrides` with `require_action: '(?i)\\Users\\Public\\'`.
- [ ] Types are ones the stack understands (`ip`, `domain`, `sha256`, `file_path`, `file_name`,
      `scheduled_task`, `registry_run_value`, ...). Others, like O-UNC-103's `asn` and
      `email_pattern`, are kept but not swept on hosts. That's fine; just know it.

**Sigma (`rules/sigma/*.yml`)**

- [ ] Each rule says why it exists in `description` and cites a source in `references`.
- [ ] No condition of the form `selection_x and 1 of selection_*`. The wildcard includes
      `selection_x` itself, so the clause collapses to `selection_x`. This exact bug shipped in
      the NemesIIS worm rule and matches every `schtasks /create` on a host. The stack's lint
      catches it (G2), but it's cheaper to catch here.
- [ ] `logsource` matches telemetry you have. A rule for Sysmon event 1 on a fleet without Sysmon
      is documentation, not detection. The stack's port report will tell you which ones can't run.
- [ ] `falsepositives` is filled in with something real.

**YARA (`rules/yara/*.yar`)**

- [ ] `filesize` limit on every rule; no `vt.` or `cuckoo.` modules (the stack runs them on hosts).
- [ ] Strings come from the source's description of the sample, not invented byte patterns.

**Suricata (`rules/suricata/*.rules`)**

- [ ] Every SID is inside the block you gave in the prompt.
- [ ] `msg` starts with the threat name, so alerts are easy to group.
- [ ] Domain DNS and TLS SNI rules are left out: the stack generates those from `iocs.csv`.

**README**

- [ ] The line right after the title is `Visibility: public` (or private / TLP). Without it,
      `sync_packs.py --new` scaffolds the pack as private. Both nemesiis-detection and
      o-unc-103-detection are currently missing this line on GitHub.
- [ ] "Open questions" lists what the sources don't say, and the README marks inferred claims.

**Repo**

- [ ] License and author are the repo's contributors, not a person's name, unless you want it there.
- [ ] Making it public is your call. Do it by hand.

## G2: lint, build, tests

Automatic. You read the results.

```text
python scripts/sync_packs.py --sources .. --pack <id>     # vendor + pack.lock
python scripts/build.py                                   # exit 1 on Sigma lint failure
python -m pytest -q                                       # YARA compiles, SIDs unique/in range, VQL traps
```

- [ ] `build.py` exit code is 0. If not, fix the rule **in the detection repo** and re-sync.
      Never edit `packs/<id>/vendor/` by hand: the next sync overwrites it and `--check` flags it.
- [ ] Read the pack's section of `docs/port-report.md`: which rules became host artifacts, which
      stay in the SIEM and why. For O-UNC-103, 2 of 18 Sigma rules ported (IIS logs and Sysmon DNS);
      the other 16 are Okta and Auth0 cloud logs that belong in Sentinel or Splunk.
- [ ] The summary counts moved the way you expected (see the README's before/after table).
- [ ] `velociraptor artifacts verify` ran (CI does it with the pinned binary; on a laptop
      respond.py skips it if the binary isn't found, and says so).

## G3: the canary hunt

`respond.py` without `--fleet` hunts the `canary` label only.

- [ ] Every canary client finished (respond.py prints started / finished / error / running).
- [ ] Read `results/<HuntId>/*.jsonl`. On clean canaries you want zero or a few explainable rows.
      A rule that fires on every canary will fire on every host.
- [ ] CPU and duration on the canaries look acceptable for production servers.
- [ ] Someone's name goes on the fleet hunt. The Azure runbook enforces this with `--approved-by`.

## G4: containment

- [ ] The incident shows which pack, which indicator and which rows. A single IOC hit on a shared
      hosting ASN is a lead; a fake updater task running from `C:\Users\Public` is not.
- [ ] Collect evidence before isolating or reimaging (the detection repo's README has the list).
- [ ] A person says yes to isolation. The playbook never isolates on a rule alone.
