"""
Tests for scripts/fill_prompt.py, scripts/split_output.py, scripts/check_leaks.py,
azure/runbook/results_to_sentinel.py and azure/runbook/run_hunt.py.

Run:  python3 -m unittest discover -s tests -v
Standard library only, so CI needs no pip install.
"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(rel, name):
    """Import a script by path (the scripts are not a package)."""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fillp = load("scripts/fill_prompt.py", "fill_prompt")
split = load("scripts/split_output.py", "split_output")
runhunt = load("azure/runbook/run_hunt.py", "run_hunt")
r2s = load("azure/runbook/results_to_sentinel.py", "results_to_sentinel")

# A draft shaped like the generator prompt asks for, including the kinds of mistakes
# models make: chatter before the first file, a ``` fence around one file.
DRAFT = """Here is the repository you asked for.

=== README.md ===
# Acme RCE Detection Pack

Visibility: public

=== iocs/iocs.csv ===
```csv
indicator,type,context,source,reported
evil.example,domain,C2 domain from the advisory,https://example.org/advisory,2026-12-18
```

=== rules/sigma/proc_creation_win_acme.yml ===
title: Acme test rule
"""


class FillPrompt(unittest.TestCase):
    """The fixture is the main template block of prompts/detection-repo-generator.md from
    velociraptor-detection-stack at commit 45adc12, copied as-is."""

    TEMPLATE = (ROOT / "tests/fixtures/generator-main-template.txt").read_text(encoding="utf-8")

    def values(self, name):
        return json.loads((ROOT / f"examples/{name}.values.json").read_text(encoding="utf-8"))

    def test_main_block_is_found(self):
        block = fillp.main_template(self.TEMPLATE)
        self.assertTrue(block.startswith("You are a senior detection engineer."))
        self.assertNotIn("=====", block)

    def test_both_examples_fill_with_nothing_left(self):
        for name in ("nemesiis", "o-unc-103"):
            with self.subTest(name=name):
                v = self.values(name)
                self.assertEqual(fillp.check(v), [])
                out = fillp.fill(fillp.main_template(self.TEMPLATE), v)
                self.assertEqual(fillp.leftovers(out), [])
                self.assertIn(f'Visibility: {v["visibility"]}', out)
                self.assertIn(f'SIDs inside {v["sid_block"]}', out)
                # The hint column must be gone from the header.
                self.assertNotIn("lowercase, hyphenated", out)

    def test_artifact_name_is_letters_and_digits(self):
        self.assertEqual(fillp.camel("O-UNC-103"), "OUNC103")
        self.assertEqual(fillp.camel("NemesIIS"), "NemesIIS")

    def test_bad_values_are_refused(self):
        v = self.values("o-unc-103")
        v.update(repo_name="o-unc-103-detection", visibility="Public", sid_block="9103099-9103001",
                 advisory_urls=["http://example.org"])
        problems = " ".join(fillp.check(v))
        for word in ("-detection", "visibility", "sid_block", "https"):
            self.assertIn(word, problems)

    def test_backslash_in_a_value_is_kept(self):
        v = self.values("nemesiis")
        v["environment"] = r"Sysmon logs under D:\Logs\Sysmon"
        out = fillp.fill(fillp.main_template(self.TEMPLATE), v)
        self.assertIn(r"D:\Logs\Sysmon", out)

    def test_missing_value_is_refused(self):
        v = self.values("nemesiis")
        del v["sid_block"]
        self.assertIn("missing value: sid_block", fillp.check(v))


class SplitOutput(unittest.TestCase):
    def test_parses_every_block_and_ignores_chatter(self):
        paths = [p for p, _ in split.parse(DRAFT)]
        self.assertEqual(paths, ["README.md", "iocs/iocs.csv",
                                 "rules/sigma/proc_creation_win_acme.yml"])

    def test_fence_is_removed(self):
        blocks = dict(split.parse(DRAFT))
        self.assertTrue(blocks["iocs/iocs.csv"].startswith("indicator,type,context,source,reported"))
        self.assertNotIn("```", blocks["iocs/iocs.csv"])

    def test_writes_files(self):
        with tempfile.TemporaryDirectory() as d:
            draft = Path(d) / "draft.txt"
            draft.write_text(DRAFT, encoding="utf-8")
            out = Path(d) / "acme-rce-detection"
            self.assertEqual(split.main([str(draft), "--out", str(out)]), 0)
            self.assertIn("Visibility: public", (out / "README.md").read_text())
            self.assertTrue((out / "rules/sigma/proc_creation_win_acme.yml").exists())

    def test_refuses_path_traversal(self):
        for bad in ["../outside.txt", "/etc/passwd", "C:/Windows/x.txt", "rules\\sigma\\x.yml"]:
            with self.subTest(bad=bad):
                _, _, errors = split.plan(f"=== {bad} ===\nx\n")
                self.assertTrue(errors, bad)

    def test_skips_files_outside_the_contract(self):
        writes, skipped, errors = split.plan(
            "=== .github/workflows/x.yml ===\non: push\n=== tests/test_x.py ===\nx\n"
            "=== tests/fixtures/sample.txt ===\nmarker\n")
        self.assertEqual(errors, [])
        self.assertEqual(sorted(skipped), [".github/workflows/x.yml", "tests/test_x.py"])
        self.assertEqual([str(p) for p, _ in writes], ["tests/fixtures/sample.txt"])

    def test_duplicate_path_is_an_error(self):
        _, _, errors = split.plan("=== README.md ===\na\n=== README.md ===\nb\n")
        self.assertTrue(errors)

    def test_does_not_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "repo"
            out.mkdir()
            (out / "README.md").write_text("mine\n")
            draft = Path(d) / "draft.txt"
            draft.write_text("=== README.md ===\ntheirs\n", encoding="utf-8")
            split.main([str(draft), "--out", str(out)])
            self.assertEqual((out / "README.md").read_text(), "mine\n")


class ResultsToSentinel(unittest.TestCase):
    def test_file_name_split(self):
        self.assertEqual(r2s.parse_file_name("Custom.Stack.IOCSweep__Tasks.jsonl"),
                         ("Custom.Stack.IOCSweep", "Tasks"))
        self.assertEqual(r2s.parse_file_name("Custom.AOF.Hunt.jsonl"), ("Custom.AOF.Hunt", ""))

    def test_rows_are_shaped_for_the_table(self):
        with tempfile.TemporaryDirectory() as d:
            hunt = Path(d) / "H.D123ABC"
            hunt.mkdir()
            # Field names are the ones Custom.Stack.IOCSweep's Tasks source emits, plus the
            # ClientId / Fqdn columns hunt_results() adds.
            row = {"TaskPath": r"C:\Windows\System32\Tasks\MicrosoftEdgeUpdateTaskMachineCore",
                   "TaskName": "MicrosoftEdgeUpdateTaskMachineCore",
                   "Action": r"C:\Users\Public\Update\x.exe", "Pack": "nemesiis",
                   "Indicator": "MicrosoftEdgeUpdateTaskMachineCore",
                   "Context": "Fake copy whose action runs from C:\\Users\\Public\\",
                   "ClientId": "C.1234567890abcdef", "Fqdn": "web01.example.test"}
            (hunt / "Custom.Stack.IOCSweep__Tasks.jsonl").write_text(
                json.dumps(row) + "\nnot json\n\n", encoding="utf-8")
            rows = r2s.shape_rows(hunt, now="2026-12-18T00:00:00Z")
            self.assertEqual(len(rows), 1)
            r = rows[0]
            self.assertEqual(r["HuntId"], "H.D123ABC")
            self.assertEqual(r["Artifact"], "Custom.Stack.IOCSweep")
            self.assertEqual(r["Source"], "Tasks")
            self.assertEqual(r["Pack"], "nemesiis")
            self.assertEqual(r["Hostname"], "web01.example.test")
            self.assertEqual(r["RawRow"]["Action"], r"C:\Users\Public\Update\x.exe")

    def test_columns_match_the_dcr(self):
        """Every column the script sends must be declared in azure/monitor/dcr.json,
        otherwise the DCR silently drops it."""
        dcr = json.loads((ROOT / "azure/monitor/dcr.json").read_text())
        declared = {c["name"] for c in
                    dcr["properties"]["streamDeclarations"]["Custom-StackHunt"]["columns"]}
        sent = {"TimeGenerated", "HuntId", "Artifact", "Source", "RawRow"} | set(r2s.LIFTED.values())
        self.assertEqual(sent, declared)



class RunHunt(unittest.TestCase):
    def args(self, *extra):
        return ["--stack-dir", "/opt/stack", "--pack", "o-unc-103",
                "--api", "/opt/stack/api.config.yaml", *extra]

    def test_canary_is_the_default(self):
        a = runhunt.argparse.Namespace(pack="o-unc-103", api="api.config.yaml", private_dir=None,
                                       stage="canary", wait_minutes=30, expires_hours=24)
        cmd = runhunt.respond_command(a)
        self.assertIn("--pack", cmd)
        self.assertNotIn("--fleet", cmd)

    def test_fleet_needs_a_name(self):
        self.assertEqual(runhunt.main(self.args("--stage", "fleet", "--dry-run")), 2)
        self.assertEqual(runhunt.main(self.args("--stage", "fleet", "--approved-by", "on-call lead",
                                                "--dry-run")), 0)

    def test_results_folder_is_found(self):
        out = ("=== 8. results\n"
               "  Custom.Stack.IOCSweep/Tasks                                  1 row(s)\n"
               "1 row(s) written to /opt/stack/results/H.D1CQ2PJ7VO3M8\n")
        self.assertEqual(runhunt.results_dir(out), "/opt/stack/results/H.D1CQ2PJ7VO3M8")
        self.assertIsNone(runhunt.results_dir("=== 3. build\nSigma lint failed\n"))


if __name__ == "__main__":
    unittest.main()


class CheckLeaksTest(unittest.TestCase):
    """scripts/check_leaks.py: the guard that keeps private names out of the public repo.

    Each test builds a throwaway folder and a throwaway marker list, so nothing here depends
    on the real (gitignored) .leak-markers file or on the LEAK_MARKERS secret.
    """

    def run_check(self, root, markers=None, env_markers=None):
        import os
        import subprocess
        import sys
        env = {k: v for k, v in os.environ.items() if k != "LEAK_MARKERS"}
        if env_markers is not None:
            env["LEAK_MARKERS"] = env_markers
        cmd = [sys.executable, str(ROOT / "scripts/check_leaks.py"), "--root", str(root)]
        if markers is not None:
            mfile = Path(root).parent / "markers.txt"
            mfile.write_text(markers, encoding="utf-8")
            cmd += ["--markers", str(mfile)]
        return subprocess.run(cmd, capture_output=True, text=True, env=env)

    def make_tree(self, tmp, text):
        root = Path(tmp) / "repo"
        root.mkdir()
        (root / "README.md").write_text(text, encoding="utf-8")
        return root

    def test_hit_fails_and_does_not_print_the_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_tree(tmp, "Built for Contoso Widgets.\n")
            r = self.run_check(root, markers="Contoso\n")
            self.assertEqual(r.returncode, 1)
            self.assertIn("README.md:1", r.stdout)
            # The log names the marker by number only, so CI output can't leak it.
            self.assertNotIn("Contoso", r.stdout)

    def test_whole_word_only_for_plain_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_tree(tmp, "An annual review.\n")
            r = self.run_check(root, markers="Ann\n")
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_markers_from_env_and_case_insensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_tree(tmp, "contoso\n")
            r = self.run_check(root, env_markers="Fabrikam, CONTOSO")
            self.assertEqual(r.returncode, 1)

    def test_no_markers_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_tree(tmp, "anything\n")
            r = self.run_check(root, markers="# only a comment\n")
            self.assertEqual(r.returncode, 0)
            self.assertIn("nothing checked", r.stdout)
