# Stage 0: what to hunt, and where

The pipeline in the [README](../README.md) starts at "a threat is identified". In practice that
input comes from one of two places:

- **Hunt-led.** You already know which techniques you want covered, because a hunt plan or a
  coverage map says so. The input is a row from a hunt matrix: a technique, what it looks like,
  and which logs show it.
- **Threat-led.** Something new and serious lands: a vendor advisory, a KEV entry, an intel
  report. The input is the advisory and whatever has been published about it.

Either way, the same question decides how much of the result the stack can use: *where does
the evidence live?* If it lives on a Windows host, the Sigma rules port and Velociraptor can
hunt it. If it lives in an identity provider, a cloud control plane or an appliance's syslog,
the repo still has value, but that part stays in the SIEM. The tables below answer that
question up front, so you know before you run the prompt.

## Contents

- [A. Hunt matrix: what to look for and which logs show it](#a-hunt-matrix-what-to-look-for-and-which-logs-show-it)
- [B. A first 90 days of hunting, and where this pipeline fits](#b-a-first-90-days-of-hunting-and-where-this-pipeline-fits)
- [C. Starter queries for a typical Sentinel, Defender XDR and Falcon enterprise](#c-starter-queries-for-a-typical-sentinel-defender-xdr-and-falcon-enterprise)
- [D. Critical public findings, November 17 to December 17, 2026](#d-critical-public-findings-november-17-to-december-17-2026)
- [Worked example 1: LSASS memory dump (hunt-led)](#worked-example-1-lsass-memory-dump-hunt-led)
- [Worked example 2: vCenter CVE-2026-123890 (threat-led)](#worked-example-2-vcenter-cve-2026-123890-threat-led)

## A. Hunt matrix: what to look for and which logs show it

A selection from a larger hunt matrix (one row per technique, with behavior, tools, required
logging, hunt technique and Pyramid of Pain level). The last column is the part this guide adds:
whether the stack can run it on an endpoint once a detection repo exists.

**Stack?** reads as follows. **Yes** means the Sigma log source maps to one the stack defines
(process creation, file, registry, DNS, network, PowerShell 4104, Security, System, IIS).
**Partial** means some of the signal is on the host and some is not. **No** means the evidence
lives in a SIEM-only source, and the port report will say so.

| Technique | What to look for | Where it shows up (and what must be switched on) | Hunt technique | Stack? |
|---|---|---|---|---|
| T1190 Exploit public-facing app | Appliance or app server opening new outbound connections, spawning shells, dropping a web shell | WAF and reverse-proxy logs with full URI, status and bytes; appliance syslog at INFO; egress flows from the appliance; EDR on app servers | First-seen egress, parent-child stacking, byte-size outliers | Partial |
| T1133 / T1078 VPN with valid accounts | Successful VPN login from a hosting-provider ASN, or one the user never used, from a non-corporate device name | VPN auth logs with source IP, posture and MFA result, enriched with ASN | Per-user baseline, first-seen ASN | No |
| T1204.004 ClickFix paste-and-run | explorer.exe directly starting PowerShell, mshta or cmd with a URL or `-enc`, right after a RunMRU write | EDR or Sysmon 1 with command line; Sysmon 13 for `RunMRU` | Search plus a 5-second sequence | Yes |
| T1656 / T1621 Help-desk MFA reset | Reset ticket, then a new MFA method, then first sign-in from a new device or ASN, then bulk download, inside 24 hours | ITSM tickets, IdP audit log, sign-in logs with device ID, SaaS audit | Cross-source time pairing | No |
| T1059.001 PowerShell | Script blocks seen on fewer than 3 hosts that contain `FromBase64String`, `IEX`, `Reflection.Assembly`, `VirtualAlloc` or `AmsiUtils` | Script Block Logging (4104) on; Module Logging (4103) helps | Stack by script-block hash, keyword search | Yes |
| T1218 Signed binary proxy execution | rundll32, regsvr32, mshta or msiexec loading from AppData, Temp, ProgramData or a URL | Process creation with command line (Sysmon 1, or 4688 with the command-line policy); Sysmon 7 for DLL paths | Parent-child stacking, long-tail command lines | Yes |
| T1053.005 / T1569.002 Tasks and services | New task or service image paths in Temp, AppData or `Users\Public`, or actions running `cmd /c` or PowerShell | Security 4698 (needs "Audit Other Object Access Events"), System 7045 | Fleet-wide stacking, first-seen | Yes |
| T1547.001 Run keys and Startup | Autoruns seen on one host that are unsigned or point into AppData | Sysmon 12/13, or autoruns snapshots | Fleet-wide stacking by name, path and signer | Yes |
| T1505.003 Web shell | w3wp, tomcat or java spawning cmd, PowerShell or whoami; POST URIs with fewer than 3 client IPs | Web access logs; EDR process tree on web servers | Parent-child stacking, URI stacking | Yes |
| T1003.001 LSASS memory | rundll32 + comsvcs.dll + `MiniDump`; ProcDump `-ma lsass`; unusual processes opening lsass for read | Process creation with command line; Sysmon 10 ProcessAccess with GrantedAccess | Stack SourceImage by GrantedAccess, search for comsvcs | Partial |
| T1558.003 Kerberoasting | One account asking for many RC4 (0x17) service tickets for user SPNs in 10 minutes | DC Security 4769 with encryption type ("Audit Kerberos Service Ticket Operations" on DCs) | Distinct SPNs per account per window; honey SPN | Yes, on DCs |
| T1003.006 DCSync | Replication rights used by something that is not a DC or the directory sync account | DC Security 4662 with the replication GUIDs (needs Directory Service Access auditing and a SACL on the domain root) | Search with an allowlist | Yes, on DCs |
| T1557 / T1539 AiTM and cookie replay | One session ID seen from two ASNs or two devices within minutes | Entra sign-in logs, interactive and non-interactive (the second is often not exported) | Same-session correlation | No |
| T1562.001 Impair defenses / BYOVD | EDR heartbeat stops while the host still shows in DHCP, DNS or auth; known vulnerable drivers loading | EDR sensor health, Sysmon 6, Defender 5001/5007 | Absence of data, driver hash search | Partial |
| T1070.001 Clear event logs | 1102 outside a documented process; host event volume dropping by 80 percent against its own week | Security 1102, System 104, 4719 | Search, volume drop | Yes |
| T1071.001 HTTPS beaconing | Low-jitter check-ins with steady request and response sizes to a rare destination | Proxy logs, Zeek conn and ssl with JA4 | Interval regularity, rarity | Suricata side |
| T1572 Tunnels (ngrok, cloudflared, Chisel) | Tunnel-provider lookups from non-developer hosts; flows over 8 hours to one external IP | DNS and proxy logs, process telemetry | Search, long-session stacking | Yes |
| T1078.004 Leaked cloud keys | A key calling GetCallerIdentity from a new IP or user agent, then 3+ discovery calls in 10 minutes | CloudTrail management events, all regions | First-seen key x IP x UA, sequence | No |
| T1528 OAuth consent and device code | Consent to unverified apps with high-risk scopes; device-code sign-ins for users who never used it | Entra AuditLogs, SignInLogs | Search, first-seen app | No |
| AML.T0010 AI supply chain (MCP servers) | New MCP server binaries, shells and network tools started by IDEs or AI desktop apps | EDR process lineage, package install logs | Parent-child stacking, first-seen | Yes |

Two patterns stand out. Host-side techniques (execution, persistence, credential access on
Windows) almost all land in the stack. Identity and cloud techniques don't, and that is by
design: the stack hunts endpoints. For those rows the detection repo's KQL and SPL are the
deliverable, and the [Azure section](azure-automation.md) shows how to route them into
Sentinel.

## B. A first 90 days of hunting, and where this pipeline fits

A generic plan for someone starting as the lead hunter in a Microsoft-centered SOC. Each window
ends in something you can show.

| Window | Focus | Deliverable |
|---|---|---|
| Days 0-30 | Learn the data: SIEM and long-term store tables, coverage of each EDR, which cloud logs are onboarded, the current hunt library, the intel requirements, the detection-as-code repo | A telemetry coverage map and three quick-win hunts (identity, cloud, endpoint) |
| Days 31-60 | Run the first full campaign, most likely identity (AiTM token theft plus help-desk MFA reset), and pair with detection engineering on the handoff | Campaign report, 2-4 detections merged, a deception pilot design |
| Days 61-90 | Baseline hunting in AI environments (copilots, agents, model endpoints), build LLM-assisted hunt tooling, set a mentoring rhythm | AI hunt playbook, a hunt maturity assessment and a two-quarter roadmap |

The cadence that keeps it running:

| Cadence | Activity | Output |
|---|---|---|
| Daily | Triage new intel, check running hunt queries, quick pivots for escalations | Backlog updates, escalations with evidence |
| Weekly | Hunt planning with intel and detection engineering (requirement, hypothesis, data check); coaching; a purple-team slot | A ranked hunt queue and an emulation plan |
| Per campaign (2-3 weeks) | Scope, baseline, execute, triage, report, hand off | Report, detection PRs, telemetry-gap tickets |
| Monthly | Metrics, hunt-library grooming, deception tuning | One-page summary |
| Quarterly | Maturity self-assessment, ATT&CK coverage change, refresh intel requirements | Roadmap |

Where this pipeline plugs in:

1. Each quick-win hunt and each campaign hypothesis is a hunt-led input. Fill in the generator
   prompt with the technique instead of a CVE (worked example 1 below).
2. Each "detection merged" is a detection repo that follows the
   [repo contract](pack-to-stack.md). The handoff to detection engineering *is* the pull
   request on that repo.
3. The endpoint half goes through the stack and gets hunted fleet-wide with a canary first. The
   SIEM half (identity, cloud) ships as KQL and SPL in the same repo.
4. A telemetry gap the port report shows ("No log source defined for ...") becomes a ticket
   for whoever owns the data, which is exactly the coverage map from days 0-30.

The hunt lifecycle behind each campaign, in six steps:

- **Intake.** An intel requirement, an exposure path, an incident lesson, a purple-team gap or
  an anomaly. Write the hypothesis as *actor + behavior + where it would show up*.
- **Data readiness.** Confirm the fields exist and check retention. Are non-interactive
  sign-ins ingested? CloudTrail data events? Kubernetes audit? Gaps become tickets.
- **Execution.** Baseline first (stack counts, long tail), then behavior-specific queries.
  Pivot on user, device, IP and ASN, app ID, token or session. An LLM can draft queries and
  summarize results, with a person checking every claim.
- **Findings.** True positive to incident response. Misconfiguration to exposure management.
  Benign to a documented baseline, so the next hunt is faster.
- **Handoff.** A detection in the repo with ATT&CK tags, test data and an emulation test, or a
  scheduled hunt query, or a deception requirement.
- **Report.** Evidence, scope, outcome, telemetry gaps, detections shipped, time spent, with one
  paragraph for leadership on top.

## C. Starter queries for a typical Sentinel, Defender XDR and Falcon enterprise

Illustrative starting points written against standard schemas. Field names, especially in
newer connectors, vary by tenant, so test each one before you rely on it. None of these were
run for this guide.

AiTM and token replay: one session, more than one ASN.

```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(7d) and ResultType == 0 and isnotempty(SessionId)
| summarize ASNs = dcount(AutonomousSystemNumber),
            IPs = make_set(IPAddress, 20),
            Apps = make_set(AppDisplayName, 10),
            First = min(TimeGenerated), Last = max(TimeGenerated)
          by UserPrincipalName, SessionId
| where ASNs > 1
| order by ASNs desc
```

Help-desk social engineering: an MFA or password change followed within an hour by a sign-in
from an ASN the user hasn't used in the previous month.

```kql
let reg = AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName has_any ("registered security info", "deleted security info", "Reset password")
| extend User = tostring(TargetResources[0].userPrincipalName)
| project RegTime = TimeGenerated, User, OperationName;
let known = SigninLogs
| where TimeGenerated between (ago(45d) .. ago(14d)) and ResultType == 0
| distinct UserPrincipalName, AutonomousSystemNumber;
SigninLogs
| where TimeGenerated > ago(14d) and ResultType == 0
| join kind=inner reg on $left.UserPrincipalName == $right.User
| where TimeGenerated between (RegTime .. RegTime + 1h)
| join kind=leftanti known on UserPrincipalName, AutonomousSystemNumber
| project RegTime, TimeGenerated, UserPrincipalName, OperationName, IPAddress, AutonomousSystemNumber, AppDisplayName
```

Kerberoasting burst (RC4 service tickets).

```kql
SecurityEvent
| where TimeGenerated > ago(7d) and EventID == 4769
| where TicketEncryptionType == "0x17"            // RC4-HMAC
| where ServiceName !endswith "$" and ServiceName != "krbtgt"
| summarize SPNs = dcount(ServiceName), Sample = make_set(ServiceName, 25)
          by TargetUserName, IpAddress, bin(TimeGenerated, 1h)
| where SPNs >= 5
```

Office and browser parents starting script hosts, once per EDR. Running the same behavior in
both and comparing results is a cheap sensor-health check: if one sees it and the other
doesn't, that's a finding.

```kql
// Defender XDR Advanced Hunting
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("rundll32.exe","regsvr32.exe","mshta.exe","wscript.exe","cscript.exe")
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","outlook.exe","msedge.exe","chrome.exe","ms-teams.exe")
| summarize Devices = dcount(DeviceId), Cmds = make_set(ProcessCommandLine, 10)
          by InitiatingProcessFileName, FileName
| order by Devices asc
```

```text
// CrowdStrike Falcon (LogScale / Next-Gen SIEM)
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(rundll32|regsvr32|mshta|wscript|cscript)\.exe$/i
| ParentBaseFileName=/^(winword|excel|outlook|msedge|chrome|teams)\.exe$/i
| groupBy([ParentBaseFileName, FileName, CommandLine], function=[count(), collect(ComputerName)])
| sort(_count, order=asc)
```

## D. Critical public findings, November 17 to December 17, 2026

Threat-led inputs from the last month. The first four already have detection repos built with
this pipeline. The rest are candidates. KEV dates and details come from the reporting linked in
the Source column. CISA's own alert pages did not load from the machine this guide was written
on, so confirm each entry in the
[KEV catalog alerts](https://www.cisa.gov/news-events/cybersecurity-advisories) before you rely
on it.

| Finding | Source | What to hunt | Where | Stack? |
|---|---|---|---|---|
| NemesIIS, CVE-2026-142748, pre-auth RCE in classic ASP.NET on IIS, plus the Autohunt worm | Microsoft, patched Dec 8; repo [nemesiis-detection](https://github.com/pjcampbe11/nemesiis-detection) | w3wp spawning shells, dropped ASPX, worm tasks and staging paths, outward /16 sweeps | IIS W3C logs, process creation, Security 4698 | Yes (it's in the stack) |
| Cisco ASA / FTD VPN, CVE-2026-131524, heap overflow, CVSS 10 | KEV Dec 16 per [Cybersecurity News](https://cybersecuritynews.com/cisa-warns-exploiting-22-security-flaws); repo [asaftd-vpn-detection](https://github.com/pjcampbe11/asaftd-vpn-detection) | Faults and reloads, captures or copies off the box, management opened on outside, FMC artifacts | ASA syslog, FMC (Linux) process and file events | Partial (Linux and ASA rules stay in the SIEM) |
| O-UNC-103, agentic attacks on Okta and Auth0 tenants | Okta Threat Intelligence, Dec 17; repo [o-unc-103-detection](https://github.com/pjcampbe11/o-unc-103-detection) | Disposable-mail sign-ups, secret reads, privileged MFA resets, app-assignment bursts | Okta System Log, Auth0 tenant logs | Mostly no (identity logs); DNS, YARA and Suricata parts yes |
| ARTEX Ultra agentic pentest framework | Repo [artex-ultra-detection](https://github.com/pjcampbe11/artex-ultra-detection) | Recon user agents, metadata-service token requests, web servers spawning shells, sandbox children | Web logs, proxy, Linux process events | Partial (ships its own Velociraptor artifact) |
| VMware vCenter, CVE-2026-123890, Directory Service auth bypass, CVSS 9.8, used by ARMORY CASTLE since September | Broadcom VMSA-2026-0009, Nov 19; KEV Nov 20 per [Rapid7](https://www.rapid7.com/blog/post/etr-cve-2026-123890-critical-authentication-bypass-vmware-vcenter) and [The Hacker News](https://thehackernews.com/2026/11/hackers-exploit-critical-vmware-cisco.html) | New admin logons and SSO changes on vCenter, ESXi shell or SSH enabled outside maintenance, VM snapshots of DCs | vCenter and ESXi syslog, vCenter events, Windows jump hosts | Partial (worked example 2) |
| Barracuda Email Security Gateway, CVE-2026-151754, OS command injection through a mail-log web endpoint | KEV Dec 17 per [SecurityOnline](https://securityonline.info/cisa-kev-catalog-pingam-barracuda-drupal/) (it gives CVSS 9.8 and 9.2 in different places) | New outbound connections from the appliance, odd requests to the mail-log endpoint | Appliance logs, egress flows from the appliance | No (appliance) |
| PingAM, CVE-2026-133146, input validation flaw, CVSS 9.5 | KEV Dec 17 per [SecurityOnline](https://securityonline.info/cisa-kev-catalog-pingam-barracuda-drupal/) | Sessions or tokens issued without a matching authentication, admin changes from new sources | PingAM audit and access logs | No (identity) |
| Veeam Service Provider Console, CVE-2026-58072 and CVE-2026-58073, path traversal and auth bypass | KEV Dec 16 per [Cybersecurity News](https://cybersecuritynews.com/cisa-warns-exploiting-22-security-flaws) | The console's service spawning shells, new admin accounts, backup jobs deleted or changed | Windows process creation on the console host, Veeam logs | Yes for the Windows host part |
| Fortinet FortiWeb, CVE-2026-142383, path traversal | KEV Dec 16 per [Cybersecurity News](https://cybersecuritynews.com/cisa-warns-exploiting-22-security-flaws) | Traversal sequences in management requests, new admin users, config exports | FortiWeb event and attack logs | No (appliance) |
| SAP NetWeaver AS ABAP, CVE-2026-120017, improper signature verification | KEV Dec 16 per [Cybersecurity News](https://cybersecuritynews.com/cisa-warns-exploiting-22-security-flaws) | Logons by unexpected users, new RFC destinations, privileged role changes | SAP Security Audit Log | No (application log) |
| Apache Roller, CVE-2026-129448, unsafe deserialization through XML-RPC, CVSS 9.8 | KEV Nov 20 per [The Hacker News](https://thehackernews.com/2026/11/hackers-exploit-critical-vmware-cisco.html) | POSTs to the XML-RPC endpoint, the Java process spawning shells | Web access logs, process creation on the app server | Yes (Windows app servers) / Partial (Linux) |

The "what to hunt" column follows the T1190 row in section A: for each internet-facing product
with a new KEV entry, hunt backwards for new outbound destinations from the device, server
processes spawning shells, and successful responses to rare URIs. Vendor advisories add the
product-specific paths and log names; the generator prompt tells the model to take those from
the sources and nowhere else.

## Worked example 1: LSASS memory dump (hunt-led)

**Input.** Row T1003.001 from section A. No CVE, no single advisory. This is the kind of input a
day-0-30 quick-win hunt produces.

**Prompt.** The values are in
[`examples/hunt-led/lsass-dump.values.json`](../examples/hunt-led/lsass-dump.values.json):
`cve_ids` is `none`, the "advisory" is the ATT&CK technique page, and the environment notes
describe a typical Sentinel + Defender XDR + Falcon enterprise with Sysmon on servers.
`scripts/fill_prompt.py` turns that into
[`lsass-dump.filled-prompt.txt`](../examples/hunt-led/lsass-dump.filled-prompt.txt) with no
placeholders left.

**Repo.** Running the prompt through a model was not part of this guide's checks. To show the
stack half for real, [`examples/hunt-led/lsass-comsvcs-detection/`](../examples/hunt-led/lsass-comsvcs-detection/)
is a small hand-written stand-in that follows the contract: a README with the `Visibility:` line
and three Sigma rules.

**Stack.** That folder was run through a scratch copy of velociraptor-detection-stack
(with the fixes from the README's "Found while writing this guide" applied). Full output is in
[`docs/evidence/11-hunt-led-example-stack-run.txt`](evidence/11-hunt-led-example-stack-run.txt).

| Step | Result |
|---|---|
| `sync_packs.py --new lsass-comsvcs-detection` | Wrote `packs/lsass-comsvcs/pack.yaml` with `visibility: public` and `rules/sigma/*.yml` mapped |
| `sync_packs.py --pack lsass-comsvcs` | Copied the 3 rules |
| `build.py` | 7 public packs; Sigma 30 ported (was 28), 40 not ported (was 39); exit 0 |
| Port report | comsvcs and ProcDump rules: **ported**, `process_creation/windows/*`. The lsass-access rule: **not ported**, "No log source defined for process_access/windows/*" |
| `Custom.Stack.Sigma.yaml` | Contains "LSASS Dump Through comsvcs.dll MiniDump" and "ProcDump Writing a Full Dump of LSASS" |
| `pytest` | 46 passed, 3 skipped (includes the lint of every public pack) |

That last port-report line is the useful part. The hunt in the matrix (stack SourceImage by
GrantedAccess on lsass) needs Sysmon 10 or EDR handle telemetry, and the stack doesn't define a
`process_access` source. So the command-line half runs fleet-wide in Velociraptor, and the
handle-access half stays a KQL hunt on `DeviceEvents` or Sysmon 10 in the SIEM. That is a
telemetry decision someone can now make with the evidence in hand. The rules were not run
against a live client for this guide.

## Worked example 2: vCenter CVE-2026-123890 (threat-led)

**Input.** The vCenter row in section D: a critical auth bypass, exploited since September by a
China-linked group, in KEV since November 20.

**Prompt.** The values are in
[`examples/critical-findings/vcenter-cve-2026-123890.values.json`](../examples/critical-findings/vcenter-cve-2026-123890.values.json)
and the filled prompt in
[`vcenter-cve-2026-123890.filled-prompt.txt`](../examples/critical-findings/vcenter-cve-2026-123890.filled-prompt.txt).
Broadcom's advisory page for VMSA-2026-0009 could not be confirmed from here, so the values
file says to add it before running. `fill_prompt.py` refuses an empty `advisory_urls`, which is
the point: a threat-led repo should start from the vendor.

**What the stack will and won't take.** vCenter is an appliance with no Velociraptor agent, so
expect the generated repo to be mostly SIEM content:

- Rules on vCenter and ESXi syslog (product `vmware` or `linux`) won't port. The port report
  will list them with "No log source defined" or "Linux telemetry", which is correct. They
  belong in Sentinel, where the [Azure section](azure-automation.md) picks them up.
- Rules on the Windows admin jump hosts (tools used against vCenter, new remote sessions to it)
  are process-creation and network rules, and those do port.
- Any IOC the sources give (IPs, domains) gets swept on hosts and turned into Suricata rules in
  the stack's SID range.

This example stops at the filled prompt. It was not run through a model or the stack.
