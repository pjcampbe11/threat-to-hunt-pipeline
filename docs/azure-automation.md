# Running the pipeline in Azure

This page is a design, not a deployment. Nothing on it has been built in a subscription. The
files under [`azure/`](../azure/) are reference code: the Python parts have unit tests, the YAML
and JSON parse, and none of it has run against a real tenant, workspace or Automation account.
Every Azure claim below links to the Microsoft Learn page it came from (read December 18, 2026).

![Azure automation of the threat-to-hunt pipeline](images/azure-automation.svg)

## Contents

- [The idea in one paragraph](#the-idea-in-one-paragraph)
- [Stage by stage](#stage-by-stage)
  - [A. Intake: Logic Apps](#a-intake-logic-apps)
  - [B. Generate: GitHub Actions](#b-generate-github-actions)
  - [C. Review: a person reads the draft PR (G1)](#c-review-a-person-reads-the-draft-pr-g1)
  - [D. Build and test: GitHub Actions on the stack (G2)](#d-build-and-test-github-actions-on-the-stack-g2)
  - [E. Publish and hunt: Hybrid Runbook Worker (G3)](#e-publish-and-hunt-hybrid-runbook-worker-g3)
  - [F. Send results: Logs Ingestion API](#f-send-results-logs-ingestion-api)
  - [G. Triage: Sentinel analytics and automation rules](#g-triage-sentinel-analytics-and-automation-rules)
  - [H. Contain: playbook with a Teams approval (G4)](#h-contain-playbook-with-a-teams-approval-g4)
- [Secrets and identities](#secrets-and-identities)
- [Alerts when a stage fails](#alerts-when-a-stage-fails)
- [Optional: Event Grid or Service Bus between stages](#optional-event-grid-or-service-bus-between-stages)
- [Why not an Azure Function for the hunt?](#why-not-an-azure-function-for-the-hunt)
- [What has and hasn't been checked](#what-has-and-hasnt-been-checked)
- [Microsoft Learn pages used](#microsoft-learn-pages-used)

## The idea in one paragraph

Each Azure service does the one step it's good at, and every step that changes something a
person cares about waits for that person. Logic Apps watches feeds. GitHub Actions turns a
filled prompt into a draft PR and, after review, runs the stack's build and tests. The stack VM
publishes and hunts, started by an Automation job that runs on the VM itself, so the Velociraptor
API certificate never leaves it. Results go to Sentinel through the Logs Ingestion API, where
analytics rules and automation rules sort them. Nothing gets isolated until someone says yes
in Teams.

```mermaid
flowchart LR
    A["A. Logic Apps<br/>RSS, CISA KEV, Sentinel TI"] -->|values file| B["B. GitHub Actions<br/>fill prompt, model, split"]
    B -->|draft PR| C{"C. G1<br/>person reviews"}
    C -->|merge| D["D. GitHub Actions on the stack<br/>sync, build, pytest"]
    D -->|PR merged| E["E. Hybrid Runbook Worker<br/>respond.py canary"]
    E --> G3{"G3<br/>canary clean?"}
    G3 -->|"approved, --stage fleet"| E
    E -->|results JSONL| F["F. Logs Ingestion API<br/>DCR to StackHunt_CL"]
    F --> G["G. Sentinel<br/>analytics + automation rules"]
    G --> H{"H. G4<br/>Teams yes?"}
    H -->|yes| I["Playbook isolates host"]
    H -->|no| J["Incident stays open for a person"]
    KV[("Key Vault +<br/>managed identities")] -.-> B
    KV -.-> E
    KV -.-> H
    MON["Azure Monitor alerts<br/>on failed runs and jobs"] -.-> A
    MON -.-> E
```

## Stage by stage

### A. Intake: Logic Apps

A Consumption Logic App polls the feeds you care about and writes a values file (the JSON that
[`scripts/fill_prompt.py`](../scripts/fill_prompt.py) reads) for anything that matches your
products.

- **Trigger.** The RSS connector's "When a feed item is published" trigger. Its shortest
  polling interval is 30 minutes, so this is a "same morning" pipeline, not a "same minute" one.
  ([Logic Apps quickstart](https://learn.microsoft.com/azure/logic-apps/quickstart-create-example-consumption-workflow))
  CISA's Known Exploited Vulnerabilities list is a JSON file, so poll it with a Recurrence
  trigger and an HTTP action instead.
- **Filter.** A Condition on product names you actually run. Without this you get a draft for
  every advisory on the internet.
- **Output.** Commit `intake/<name>.values.json` to the intake repo through the GitHub connector
  or REST, then send a `repository_dispatch` event (`new-threat`) to start stage B. Most fields
  can be pre-filled from the feed item (title, link, CVE). `environment` and `sid_block` come
  from a fixed table you keep in the Logic App, since they describe your network, not the threat.
- **Sentinel threat intelligence** can feed the same flow: a scheduled query over your TI table
  that finds new indicators tied to a named campaign can call this Logic App.

A person can skip stage A entirely and commit a values file by hand. That's how the two worked
examples in this repo would have started.

### B. Generate: GitHub Actions

Reference: [`azure/github-actions/generate-detection-repo.yml`](../azure/github-actions/generate-detection-repo.yml).

1. `fill_prompt.py` fills the stack's generator prompt and refuses to continue if a value is
   missing or a `{{placeholder}}` is left.
2. `azure/login` signs in with OpenID Connect. GitHub hands the job a short-lived token, Entra ID
   swaps it for an Azure token, and no client secret is stored in GitHub. The federated
   credential's subject pins it to one repo and one environment
   (`repo:<owner>/<repo>:environment:generate`). The `id-token: write` permission only lets the
   job ask for the token; it grants nothing in Azure.
   ([Use the Azure Login action with OpenID Connect](https://learn.microsoft.com/azure/developer/github/connect-from-azure-openid-connect),
   [Deploy ARM templates by using GitHub Actions](https://learn.microsoft.com/azure/azure-resource-manager/templates/deploy-github-actions))
3. The job gets an Entra token with the Azure CLI and calls the Azure OpenAI v1 chat completions
   endpoint, `https://<resource>.openai.azure.com/openai/v1/chat/completions`.
   ([v1 API](https://learn.microsoft.com/azure/foundry/openai/api-version-lifecycle))
   Current Foundry docs request the token for `https://ai.azure.com` and give the caller the
   Foundry User role; the classic Azure OpenAI reference uses `https://cognitiveservices.azure.com`.
   ([Authenticate](https://learn.microsoft.com/azure/foundry/openai/how-to/model-router-apis#authenticate))
   Check which one your resource expects. Any other model works too: the only contract is
   "prompt in, text with `=== path ===` blocks out".
4. [`scripts/split_output.py`](../scripts/split_output.py) writes the files. It only accepts
   paths from the repo contract, so a model that writes `.github/workflows/x.yml` or
   `../../something` gets those blocks skipped or refused.
5. The job opens a **draft** PR in the intake repo. For that, the repo setting "Allow GitHub
   Actions to create and approve pull requests" has to be on.

**The gap to know about.** The prompt was written for a model that can browse. A plain chat
completion can't, so it can't read the advisory URLs you gave it. The prompt's own ground rules
then push it toward an empty IOC file, which is the right failure, but it also means generic
rules. Give the model the source text (a deployment with a web search tool, or the advisory
text pasted in), or run the prompt by hand when the threat matters.

### C. Review: a person reads the draft PR (G1)

No automation here, on purpose. The reviewer works through [review-checklist.md](review-checklist.md):
every IOC has a source, every rule has a reason, the `Visibility:` line is right, no wildcard
condition swallows its own selection. Then they create the real detection repo from the
reviewed files. Making a repo public is a person's decision, never the workflow's.

### D. Build and test: GitHub Actions on the stack (G2)

Reference: [`azure/github-actions/stack-build.yml`](../azure/github-actions/stack-build.yml).

When the reviewed detection repo changes, the stack's workflow checks it out next to the stack,
runs `sync_packs.py --pack <id>`, `build.py` and `pytest`, and opens a PR with the synced files
and the new port report. These are the same commands run by hand in [`docs/evidence/`](evidence/),
and the same gate that caught the NemesIIS worm rule (see the README's findings).

It deliberately does not publish. The stack's own CI says why: the API certificate is an admin
credential for the Velociraptor server. It also doesn't scaffold new packs: the first pack.yaml
for a repo is written by a person, because `--new` falls back to private when the README has no
`Visibility:` line.

### E. Publish and hunt: Hybrid Runbook Worker (G3)

Reference: [`azure/runbook/run_hunt.py`](../azure/runbook/run_hunt.py).

An Azure Automation Python 3.10 runbook runs on a Hybrid Runbook Worker installed on the stack
VM. Runbooks on a Hybrid worker run on that machine, against local resources, so the job can use
`api.config.yaml` where it already lives and no inbound port is opened.
([Runbook types](https://learn.microsoft.com/azure/automation/automation-runbook-types),
[Run runbooks on a Hybrid Runbook Worker](https://learn.microsoft.com/azure/automation/automation-hrw-run-runbooks))

- **Canary first.** The job runs `respond.py --pack <id>` without `--fleet`, which hunts the
  `canary` label only, then pulls `results/<HuntId>/*.jsonl`.
- **Fleet needs a name.** `--stage fleet` is refused unless `--approved-by` is passed. The Teams
  approval in stage H (or a person starting the job by hand) supplies it, so every fleet-wide hunt
  has a person attached in the job log.
- **Start it** from a webhook on the runbook, called by a Logic App after the stack PR merges, or
  by hand from the portal.
- **Failure is visible.** A non-zero exit from `respond.py` fails the job, and the alert in
  [Alerts when a stage fails](#alerts-when-a-stage-fails) fires.

### F. Send results: Logs Ingestion API

Reference: [`azure/runbook/results_to_sentinel.py`](../azure/runbook/results_to_sentinel.py) and
[`azure/monitor/dcr.json`](../azure/monitor/dcr.json).

- The Logs Ingestion API is the supported way to send custom rows to a Log Analytics workspace.
  It authenticates with Entra ID and a data collection rule (DCR) decides which table the rows
  land in. ([Logs Ingestion API overview](https://learn.microsoft.com/azure/azure-monitor/logs/logs-ingestion-api-overview))
- The DCR in this repo is `"kind": "Direct"`, which gives it its own logs ingestion endpoint, so
  no separate data collection endpoint is needed unless you use private link.
- Custom tables end in `_CL`. The stream `Custom-StackHunt` maps to the table `StackHunt_CL`.
- The VM's managed identity needs **Monitoring Metrics Publisher** on the DCR.
  ([Tutorial: send data with the Logs Ingestion API](https://learn.microsoft.com/azure/azure-monitor/logs/tutorial-logs-ingestion-portal))
- The script uses `LogsIngestionClient(endpoint, credential).upload(rule_id, stream_name, logs)`
  from `azure-monitor-ingestion`, with `DefaultAzureCredential` picking up the managed identity.
  ([Python client library](https://learn.microsoft.com/python/api/overview/azure/monitor-ingestion-readme))

What a row looks like, built from a real stack row (the NemesIIS fake Edge updater task):

| Column | Example |
| --- | --- |
| `HuntId` | `H.D123ABC` (folder name under `results/`) |
| `Artifact` / `Source` | `Custom.Stack.IOCSweep` / `Tasks` (from the file name) |
| `Pack` / `Indicator` / `Context` | `nemesiis` / `MicrosoftEdgeUpdateTaskMachineCore` / the IOC's context text |
| `ClientId` / `Hostname` | added by Velociraptor's `hunt_results()` |
| `RawRow` | the whole original row as `dynamic`, so nothing is lost |

The unit test `test_columns_match_the_dcr` fails if the script and the DCR ever disagree on a
column, because a DCR quietly drops columns it doesn't declare.

### G. Triage: Sentinel analytics and automation rules

- A scheduled analytics rule runs [`azure/sentinel/stackhunt-new-hits.kql`](../azure/sentinel/stackhunt-new-hits.kql)
  every hour: one alert per host per pack, with the host mapped as an entity.
- An automation rule on incidents created by that analytics rule tags them with the pack name,
  assigns them to the hunt queue and runs the playbook for stage H. Automation rules can run
  playbooks, and Sentinel needs permission on the playbook's resource group to do it.
  ([Automation rules](https://learn.microsoft.com/azure/sentinel/automate-incident-handling-with-automation-rules),
  [Run playbooks](https://learn.microsoft.com/azure/sentinel/automation/run-playbooks))
- Microsoft says Sentinel moves out of the Azure portal and into the Defender portal after
  March 31, 2027. The rules work the same; where you click to make them changes.

### H. Contain: playbook with a Teams approval (G4)

A Logic App playbook posts an adaptive card to the on-call Teams channel with the host, the pack,
the indicators and a link to the incident, and waits.

- **Yes:** it labels the client in Velociraptor (through a second Hybrid worker job), adds a
  comment to the incident and, only if the card's "isolate" choice was picked, calls your EDR's
  isolate action. The approver's name goes in the incident comment.
- **No or no answer:** the incident stays open for a person. Nothing is isolated by default.

This is the only stage that can take a machine off the network, so it's the only one that never
runs on a rule alone. Roles the playbook needs are listed in
[Automate threat response with playbooks](https://learn.microsoft.com/azure/sentinel/automation/automate-responses-with-playbooks).

## Secrets and identities

| Thing | Where it lives | Who reads it |
| --- | --- | --- |
| Velociraptor `api.config.yaml` | On the stack VM only | The Hybrid worker job, locally |
| Azure OpenAI access | No secret: OIDC federated credential | GitHub Actions job in the `generate` environment |
| Logs Ingestion | No secret: VM managed identity, Monitoring Metrics Publisher on the DCR | `results_to_sentinel.py` |
| Teams / EDR connection secrets | Key Vault, referenced from the Logic App | Playbook managed identity with Key Vault Secrets User |

Key Vault references let App Service, Functions and Logic Apps Standard read a secret through
their managed identity without the value appearing in app settings; the identity needs the Key
Vault Secrets User role. ([Key Vault references](https://learn.microsoft.com/azure/app-service/app-service-key-vault-references))
Azure Automation is not one of Key Vault's trusted services, so if the vault has its firewall
on, a cloud runbook can't reach it. A Hybrid worker reaches it from the VM's network instead.

## Alerts when a stage fails

- **Logic Apps (Consumption):** metric alerts on **Runs Failed** and **Triggers Failed**.
  ([Set up monitoring alerts](https://learn.microsoft.com/azure/logic-apps/view-workflow-status-run-history#set-up-monitoring-alerts))
- **Automation:** a metric alert on **Total Jobs** split by the **Status** dimension, filtered to
  `Failed`. ([Monitor runbooks with metric alerts](https://learn.microsoft.com/azure/automation/automation-alert-metric))
- **GitHub Actions:** failures show on the run and email the author by default. If you want them
  in Azure too, add a final `if: failure()` step that posts to the same action group's webhook.

## Optional: Event Grid or Service Bus between stages

The design above hands off with direct calls (dispatch events, webhooks). That's enough for a
handful of threats a month. If you add more producers (several intake Logic Apps, a SOAR) or need
retries that outlive a single run, put a Service Bus queue between "stack PR merged" and "start
the hunt job". A Function with a Service Bus trigger can then start the runbook, and dead-lettered
messages give you a list of hunts that never started.
([Service Bus trigger for Functions](https://learn.microsoft.com/azure/azure-functions/functions-bindings-service-bus-trigger))

## Why not an Azure Function for the hunt?

You can run stage E in a Function, and the brief for this page listed it as an option. The catch
is that the Function needs network reach to the Velociraptor gRPC port and a copy of the API
certificate. A timer-triggered Function also doesn't retry a failed run on its own.
([Timer trigger](https://learn.microsoft.com/azure/azure-functions/functions-bindings-timer))
The Hybrid worker avoids both problems, so it's the recommended choice here. A Function makes sense
when the stack VM already sits in a VNet the Function can join and you're comfortable storing the
certificate in Key Vault.

## What has and hasn't been checked

| Check | Result |
| --- | --- |
| `fill_prompt.py` against the stack's real prompt (commit 45adc12), both example values files | Ran, no placeholders left ([examples/](../examples/)) |
| Unit tests for `fill_prompt.py`, `split_output.py`, `results_to_sentinel.py` (shaping), `run_hunt.py` (command building) | Pass (`python3 -m unittest discover -s tests`) |
| Both workflow files and `dcr.json` parse | Yes (PyYAML, `json`) |
| Workflows run in GitHub Actions | **No** |
| Model call, OIDC sign-in | **No** |
| `results_to_sentinel.py` upload to a real DCR | **No** |
| Runbook on a Hybrid worker | **No** |
| KQL against a workspace | **No** (the table doesn't exist until the DCR is deployed) |
| Logic Apps, automation rules, playbook | Described only, no definitions in this repo |

## Microsoft Learn pages used

- [Logs Ingestion API in Azure Monitor](https://learn.microsoft.com/azure/azure-monitor/logs/logs-ingestion-api-overview)
- [Tutorial: Send data to Azure Monitor Logs with Logs ingestion API (portal)](https://learn.microsoft.com/azure/azure-monitor/logs/tutorial-logs-ingestion-portal)
- [Azure Monitor Ingestion client library for Python](https://learn.microsoft.com/python/api/overview/azure/monitor-ingestion-readme)
- [Quickstart: Create an example Consumption workflow](https://learn.microsoft.com/azure/logic-apps/quickstart-create-example-consumption-workflow)
- [Monitor workflow status and run history, alerts](https://learn.microsoft.com/azure/logic-apps/view-workflow-status-run-history#set-up-monitoring-alerts)
- [Azure Automation runbook types](https://learn.microsoft.com/azure/automation/automation-runbook-types)
- [Run Automation runbooks on a Hybrid Runbook Worker](https://learn.microsoft.com/azure/automation/automation-hrw-run-runbooks)
- [Monitor runbooks with metric alerts](https://learn.microsoft.com/azure/automation/automation-alert-metric)
- [Use the Azure Login action with OpenID Connect](https://learn.microsoft.com/azure/developer/github/connect-from-azure-openid-connect)
- [Azure OpenAI v1 API](https://learn.microsoft.com/azure/foundry/openai/api-version-lifecycle)
- [Use Key Vault references](https://learn.microsoft.com/azure/app-service/app-service-key-vault-references)
- [Automate incident handling with automation rules](https://learn.microsoft.com/azure/sentinel/automate-incident-handling-with-automation-rules)
- [Run playbooks in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/automation/run-playbooks)
- [Automate threat response with playbooks](https://learn.microsoft.com/azure/sentinel/automation/automate-responses-with-playbooks)
- [Timer trigger for Azure Functions](https://learn.microsoft.com/azure/azure-functions/functions-bindings-timer)
- [Service Bus trigger for Azure Functions](https://learn.microsoft.com/azure/azure-functions/functions-bindings-service-bus-trigger)
