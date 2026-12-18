#!/usr/bin/env python3
"""
run_hunt.py - Azure Automation runbook (Python 3.10) that runs one stack hunt and ships
the results to Sentinel. Meant to run on a Hybrid Runbook Worker, which is the stack VM
itself (or a VM that can reach the Velociraptor API port).

STATUS: reference code, NOT TESTED in Azure Automation. The command building and the
result-folder parsing are covered by tests/test_tools.py. Nothing here has published an
artifact or started a hunt.

Why a Hybrid Runbook Worker and not a cloud runbook or a Function
  respond.py talks to the Velociraptor server's gRPC API with api.config.yaml, which holds
  a client certificate. That file should stay on the box that runs the stack. A Hybrid
  worker runs the job on that box, so the certificate never leaves it and no inbound port
  has to be opened to Azure. A cloud runbook or a Function would need network reach to the
  API port and a copy of the certificate. See docs/azure-automation.md.

What one job does
  1. python scripts/respond.py --pack <id> --api <api.config.yaml>   (steps 3-8)
       --stage canary  (default) hunts the "canary" label only
       --stage fleet   adds --fleet; refused unless --approved-by is given, so a person's
                       name is on every fleet-wide hunt (the Teams approval step passes it in)
  2. finds the results folder respond.py printed ("N row(s) written to results/<HuntId>")
  3. python azure/runbook/results_to_sentinel.py results/<HuntId>

The pack is assumed to be synced already: the stack-build workflow (or a person) runs
sync_packs.py and commits packs/<id>/ before this job is started. So this job never pulls
content from the internet on the stack VM.

Runbook parameters arrive as command-line arguments in Azure Automation Python runbooks
(sys.argv), so argparse works the same there and on a laptop.

Usage:
  python3 run_hunt.py --stack-dir /opt/velociraptor-detection-stack --pack o-unc-103 \\
      --api /opt/velociraptor-detection-stack/api.config.yaml --dry-run
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Matches the last line stack.py's results command prints, e.g.
#   "12 row(s) written to /opt/stack/results/H.D1CQ2PJ7VO3M8"
WRITTEN = re.compile(r"\d+ row\(s\) written to (?P<path>\S+)\s*$", re.M)


def respond_command(a) -> list[str]:
    """Build the respond.py command line. Kept separate so tests can check it without
    running anything."""
    cmd = [sys.executable, "scripts/respond.py", "--pack", a.pack, "--api", str(a.api)]
    if a.private_dir:
        cmd += ["--private-dir", str(a.private_dir)]
    if a.stage == "fleet":
        cmd.append("--fleet")
    # Conservative resource limits for a fleet sweep; respond.py passes them to the hunt.
    cmd += ["--wait-minutes", str(a.wait_minutes), "--expires-hours", str(a.expires_hours)]
    return cmd


def results_dir(output: str) -> str | None:
    """Pull the results folder out of respond.py's output. None if no results were written
    (respond.py prints the line even for 0 rows, so None means it never got that far)."""
    found = WRITTEN.findall(output)
    return found[-1] if found else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run a stack hunt and send results to Sentinel.")
    ap.add_argument("--stack-dir", type=Path, required=True, help="checkout of velociraptor-detection-stack")
    ap.add_argument("--pack", required=True, help="pack id, e.g. o-unc-103")
    ap.add_argument("--api", type=Path, required=True, help="api.config.yaml on this VM")
    ap.add_argument("--private-dir", type=Path, help="private packs folder, if the pack is private")
    ap.add_argument("--stage", choices=["canary", "fleet"], default="canary")
    ap.add_argument("--approved-by", help="who approved a fleet hunt (required with --stage fleet)")
    ap.add_argument("--wait-minutes", type=int, default=30)
    ap.add_argument("--expires-hours", type=int, default=24)
    ap.add_argument("--no-sentinel", action="store_true", help="skip the upload step")
    ap.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    a = ap.parse_args(argv)

    if a.stage == "fleet" and not a.approved_by:
        # This is the G3 gate from the README in code form: no fleet hunt without a name.
        print("refusing --stage fleet without --approved-by", file=sys.stderr)
        return 2

    cmd = respond_command(a)
    if a.dry_run:
        print("cd " + str(a.stack_dir))
        print("$ " + " ".join(cmd))
        print("$ " + sys.executable + " " + str(HERE / "results_to_sentinel.py") + " results/<HuntId>")
        return 0

    if a.stage == "fleet":
        print(f"fleet hunt approved by {a.approved_by}")
    print("$ " + " ".join(cmd), flush=True)
    r = subprocess.run(cmd, cwd=a.stack_dir, capture_output=True, text=True)
    # Echo everything so the Automation job log has the same text a person would see.
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    if r.returncode != 0:
        # A non-zero exit makes the Automation job show as Failed, which is what the
        # "Total Jobs, Status = Failed" metric alert in docs/azure-automation.md watches.
        print(f"respond.py failed with exit code {r.returncode}", file=sys.stderr)
        return r.returncode

    folder = results_dir(r.stdout)
    if not folder:
        print("respond.py finished but printed no results folder", file=sys.stderr)
        return 1
    if a.no_sentinel:
        print(f"results in {folder}; upload skipped")
        return 0
    up = subprocess.run([sys.executable, str(HERE / "results_to_sentinel.py"), folder],
                        cwd=a.stack_dir, capture_output=True, text=True)
    sys.stdout.write(up.stdout)
    sys.stderr.write(up.stderr)
    return up.returncode


if __name__ == "__main__":
    sys.exit(main())
