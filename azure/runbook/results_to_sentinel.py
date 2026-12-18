#!/usr/bin/env python3
"""
results_to_sentinel.py - send velociraptor-detection-stack hunt results to Microsoft Sentinel.

STATUS: reference code, NOT TESTED against a real workspace. The row-shaping part
(shape_rows) is covered by tests/test_tools.py. The upload part needs the
azure-identity and azure-monitor-ingestion packages and a data collection rule (DCR), and
has never been run. Read docs/azure-automation.md before using it.

What it does
  respond.py step 8 writes one JSONL file per artifact source:
      results/<HuntId>/Custom.Stack.IOCSweep__Tasks.jsonl
      results/<HuntId>/Custom.Stack.Sigma__Hits.jsonl   (source names vary per artifact)
  Each line is one row from Velociraptor's hunt_results(). This script flattens those rows
  into the columns of a custom Log Analytics table (StackHunt_CL, see azure/monitor/dcr.json)
  and uploads them through the Logs Ingestion API, so Sentinel analytics rules and
  automation rules can act on them.

Why the Logs Ingestion API (and not the old HTTP Data Collector API)
  It is the supported way to send custom data to a workspace, it authenticates with
  Microsoft Entra ID (a managed identity here, so no shared key), and the DCR decides the
  target table. See https://learn.microsoft.com/azure/azure-monitor/logs/logs-ingestion-api-overview

Where it runs
  On the stack VM as part of a Hybrid Runbook Worker job, right after respond.py. The VM's
  managed identity needs the "Monitoring Metrics Publisher" role on the DCR.

Settings (environment variables, so nothing secret sits in the file):
  LOGS_INGESTION_ENDPOINT   the DCR's logs ingestion endpoint, https://<...>.ingest.monitor.azure.com
  LOGS_DCR_IMMUTABLE_ID     the DCR's immutableId, dcr-<32 hex>
  LOGS_DCR_STREAM_NAME      Custom-StackHunt (the stream declared in the DCR)
  AZURE_CLIENT_ID           only if the VM has more than one user-assigned identity

Usage:
  python3 results_to_sentinel.py results/H.D123ABC --dry-run     # print rows, send nothing
  python3 results_to_sentinel.py results/H.D123ABC               # upload
"""
import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

# Columns we pull out of each Velociraptor row when they exist. Everything else is kept
# in the dynamic RawRow column so nothing is lost. The names on the left are the ones the
# stack's artifacts actually emit (see Custom.Stack.IOCSweep: Pack, Indicator, Context).
LIFTED = {
    "Pack": "Pack",
    "Indicator": "Indicator",
    "Context": "Context",
    "ClientId": "ClientId",
    "Fqdn": "Hostname",
}

# The Logs Ingestion API takes at most 1 MB per call; the Python client splits large
# uploads for us, but we still cap a single RawRow so one huge row can't break a batch.
MAX_RAW_CHARS = 30000


def parse_file_name(name: str):
    """'Custom.Stack.IOCSweep__Tasks.jsonl' -> ('Custom.Stack.IOCSweep', 'Tasks').

    stack.py results writes '<artifact>__<source>.jsonl' (the '/' in artifact/source is
    replaced by '__'). An artifact without named sources has no '__' part."""
    stem = name[:-len(".jsonl")] if name.endswith(".jsonl") else name
    art, _, src = stem.partition("__")
    return art, src


def shape_rows(hunt_dir: Path, now: str | None = None):
    """Read every *.jsonl under hunt_dir and return a list of dicts shaped for StackHunt_CL.

    now: ISO-8601 time used for TimeGenerated (tests pass a fixed value)."""
    now = now or dt.datetime.now(dt.timezone.utc).isoformat()
    hunt_id = hunt_dir.name
    out = []
    for f in sorted(hunt_dir.glob("*.jsonl")):
        artifact, source = parse_file_name(f.name)
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                # A broken line is reported, not silently dropped.
                print(f"  {f.name}:{n}: not JSON, skipped", file=sys.stderr)
                continue
            rec = {
                "TimeGenerated": now,
                "HuntId": hunt_id,
                "Artifact": artifact,
                "Source": source,
            }
            for src_key, col in LIFTED.items():
                val = row.get(src_key)
                rec[col] = "" if val is None else str(val)
            raw = json.dumps(row, default=str)
            if len(raw) > MAX_RAW_CHARS:
                raw = json.dumps({"truncated": True, "first_chars": raw[:MAX_RAW_CHARS]})
            rec["RawRow"] = json.loads(raw)
            out.append(rec)
    return out


def upload(rows):
    """Send rows to the DCR. Imports are inside the function so --dry-run and the tests
    work without the Azure packages installed."""
    from azure.core.exceptions import HttpResponseError
    from azure.identity import DefaultAzureCredential
    from azure.monitor.ingestion import LogsIngestionClient

    endpoint = os.environ["LOGS_INGESTION_ENDPOINT"]
    rule_id = os.environ["LOGS_DCR_IMMUTABLE_ID"]
    stream = os.environ.get("LOGS_DCR_STREAM_NAME", "Custom-StackHunt")
    # On the VM, DefaultAzureCredential picks up the managed identity. No secret involved.
    client = LogsIngestionClient(endpoint=endpoint, credential=DefaultAzureCredential())
    try:
        client.upload(rule_id=rule_id, stream_name=stream, logs=rows)
    except HttpResponseError as e:
        print(f"upload failed: {e}", file=sys.stderr)
        return 1
    print(f"uploaded {len(rows)} row(s) to stream {stream}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Upload results/<HuntId>/*.jsonl to Sentinel.")
    ap.add_argument("hunt_dir", type=Path, help="results/<HuntId> folder written by respond.py")
    ap.add_argument("--dry-run", action="store_true", help="print the shaped rows, send nothing")
    a = ap.parse_args(argv)
    if not a.hunt_dir.is_dir():
        print(f"{a.hunt_dir} is not a folder", file=sys.stderr)
        return 1
    rows = shape_rows(a.hunt_dir)
    if not rows:
        # An empty hunt is a result too ("nothing found"), but there is nothing to send.
        print("no rows to send")
        return 0
    if a.dry_run:
        for r in rows:
            print(json.dumps(r))
        return 0
    return upload(rows)


if __name__ == "__main__":
    sys.exit(main())
