# LSASS Memory Dump (T1003.001) Detection Pack

<!-- Read by velociraptor-detection-stack (sync_packs.py --new). Hidden on GitHub.
Visibility: public
-->

A small, hand-written stand-in for what the generator prompt produces from the hunt-led
input in [docs/hunt-intake.md](../../../docs/hunt-intake.md#worked-example-1-lsass-memory-dump-hunt-led).
It exists so the stack half of that example can run for real. A generated repo would also
carry KQL, SPL, CrowdStrike and SentinelOne queries, a triage script, docs and tests.

The three Sigma rules were picked to show all three outcomes in the stack's port report:
two process-creation rules that port to a Windows Velociraptor client, and one
process-access rule that stays with the EDR or SIEM because the stack has no
`process_access` log source.
