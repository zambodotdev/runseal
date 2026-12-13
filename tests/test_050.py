"""0.5.0: completeness proofs (run manifests, log head commitment,
--all), CLI exit code passthrough, MCP honesty, the redteam corpus,
and the Inspect / promptfoo adapters.

The completeness tests exist because of the omission attack: before
0.5.0 a hand-picked pack of passing receipts verified PASS while
the failing runs sat outside it (audited twice, BRIEF-GAPS G4).
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-test050-home-")

from runseal import Sandbox, build_evidence_pack, verify_evidence_pack  # noqa: E402
from runseal.canonical import obj_sha256  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.manifest import (  # noqa: E402
    anchor_manifest,
    build_manifest,
    check_coverage,
    manifest_hash_ok,
)
from runseal.receipt import TransparencyLog  # noqa: E402

GRADER_OK = "import sys\nsys.exit(0)\n"

TASKS = [
    {"code": "print('alpha')", "inputs": {"n": 1}},
    {"code": "print('beta')", "inputs": {"n": 2}},
    {"code": "print('gamma')", "inputs": {"n": 3}},
]


def run_tasks(tasks, grader=GRADER_OK):
    sbx = Sandbox.create()
    receipts = []
    for t in tasks:
        ex = sbx.run_eval(t["code"], grader, inputs=t.get("inputs") or {})
        receipts.append(ex.receipt)
    return receipts


class _MeteredBase(unittest.TestCase):
    """Sealing is metered since 0.6.3: the taste counter lives in
    the ambient home's license-state.json and every library seal
    counts. These tests seal as the behavior under test, not as
    customers, so each test starts from a fresh taste counter;
    the home, its signer and its logs are untouched."""

    def setUp(self):
        super().setUp()
        home = os.environ.get("RUNSEAL_HOME")
        if home:
            try:
                with open(os.path.join(home, "license-state.json"), "w") as f:
                    json.dump({"taste_runs": 0, "months": {}}, f)
            except OSError:
                pass


class TestManifest(_MeteredBase):
    def test_hash_round_trip_and_tamper(self):
        m = build_manifest(TASKS, grader_code=GRADER_OK)
        self.assertTrue(manifest_hash_ok(m))
        m2 = json.loads(json.dumps(m))
        m2["tasks"][0]["code_sha256"] = "0" * 64
        self.assertFalse(manifest_hash_ok(m2))

    def test_coverage_exact_gap_and_extra(self):
        m = build_manifest(TASKS, grader_code=GRADER_OK)
        receipts = run_tasks(TASKS)
        self.assertEqual(check_coverage(m, receipts), [])
        failures = check_coverage(m, receipts[:2])
        self.assertTrue(any("task index 2" in f for f in failures), failures)
        other = run_tasks([{"code": "print('unregistered')", "inputs": {}}])
        failures = check_coverage(m, receipts + other)
        self.assertTrue(any("no pre-registered task" in f for f in failures), failures)

    def test_coverage_wrong_grader(self):
        m = build_manifest(TASKS, grader_code=GRADER_OK)
        receipts = run_tasks(TASKS, grader="import sys\nsys.exit(0)  # different bytes\n")
        failures = check_coverage(m, receipts)
        self.assertTrue(any("different grader" in f for f in failures), failures)


class TestCompletenessPack(_MeteredBase):
    def test_pack_with_manifest_passes_and_drop_fails(self):
        m = anchor_manifest(build_manifest(TASKS, grader_code=GRADER_OK))
        receipts = run_tasks(TASKS)
        entries = TransparencyLog().entries()
        pack = build_evidence_pack(receipts, log_entries=entries, manifest=m)
        ok, reasons = verify_evidence_pack(pack)
        self.assertTrue(ok, reasons)
        self.assertTrue(any("completeness" in r for r in reasons), reasons)
        # An attacker who drops the failing run and rehashes the pack
        # still fails: coverage no longer matches the manifest.
        forged = json.loads(json.dumps(pack))
        forged["receipts"] = forged["receipts"][:2]
        forged["coverage"] = forged["coverage"][:2]
        forged["receipt_count"] = 2
        from runseal.canonical import merkle_root, sha256_hex
        import base64

        hashes = [
            sha256_hex(base64.b64decode(r["canonical_bytes"])) for r in forged["receipts"]
        ]
        forged["merkle_root"] = merkle_root(hashes)
        forged["pack_sha256"] = obj_sha256(
            {k: v for k, v in forged.items() if k != "pack_sha256"}
        )
        ok, reasons = verify_evidence_pack(forged)
        self.assertFalse(ok)
        self.assertTrue(any("completeness" in r or "coverage" in r for r in reasons), reasons)

    def test_pack_refuses_incomplete_set_at_build(self):
        m = build_manifest(TASKS, grader_code=GRADER_OK)
        receipts = run_tasks(TASKS[:2])
        with self.assertRaises(ValueError):
            build_evidence_pack(
                receipts, log_entries=TransparencyLog().entries(), manifest=m
            )

    def test_log_commitment_head(self):
        receipts = run_tasks(TASKS[:1])
        entries = TransparencyLog().entries()
        pack = build_evidence_pack(receipts, log_entries=entries)
        self.assertEqual(pack["log_commitment"]["entry_count"], len(entries))
        self.assertEqual(
            pack["log_commitment"]["head_entry_hash"], entries[-1]["entry_hash"]
        )
        ok, reasons = verify_evidence_pack(pack)
        self.assertTrue(ok, reasons)
        forged = json.loads(json.dumps(pack))
        forged["log_commitment"]["head_entry_hash"] = "0" * 64
        forged["pack_sha256"] = obj_sha256(
            {k: v for k, v in forged.items() if k != "pack_sha256"}
        )
        ok, reasons = verify_evidence_pack(forged)
        self.assertFalse(ok)
        self.assertTrue(any("log commitment" in r for r in reasons), reasons)


class TestCheckpoint(_MeteredBase):
    def test_signed_log_checkpoint(self):
        from runseal import signer
        from runseal.receipt import verify_log_checkpoint

        run_tasks(TASKS[:1])
        record = signer.log_checkpoint()
        entries = TransparencyLog().entries()
        self.assertEqual(record["count"], len(entries))
        self.assertEqual(record["head_hash"], entries[-1]["entry_hash"])
        self.assertIn("log_id", record)
        self.assertIn("at", record)
        ok, why = verify_log_checkpoint(record)
        self.assertTrue(ok, why)
        forged = dict(record)
        forged["count"] = record["count"] + 1
        ok, _ = verify_log_checkpoint(forged)
        self.assertFalse(ok)


class TestManifestOrderingAndStamping(_MeteredBase):
    def test_run_before_manifest_fails_coverage(self):
        receipts = run_tasks(TASKS[:1])
        m = anchor_manifest(build_manifest(TASKS[:1], grader_code=GRADER_OK))
        failures = check_coverage(m, receipts)
        self.assertTrue(any("before its manifest" in f for f in failures), failures)

    def test_receipt_stamps_manifest_and_task(self):
        import base64

        sbx = Sandbox.create()
        ex = sbx.run_eval(
            TASKS[0]["code"], GRADER_OK,
            inputs=TASKS[0]["inputs"], manifest_id="mani-123", task_id="task-0",
        )
        payload = json.loads(base64.b64decode(ex.receipt["canonical_bytes"]))
        self.assertEqual(
            payload["runseal"]["manifest"],
            {"manifest_id": "mani-123", "task_id": "task-0"},
        )
        ex2 = sbx.run_code("print(1)")
        payload2 = json.loads(base64.b64decode(ex2.receipt["canonical_bytes"]))
        self.assertNotIn("manifest", payload2["runseal"])


SWARM_TASKS = [
    {"code": "print('a1')", "inputs": {"n": 1}, "agent": "alpha"},
    {"code": "print('a2')", "inputs": {"n": 2}, "agent": "alpha"},
    {"code": "print('b1')", "inputs": {"n": 3}, "agent": "beta"},
    {"code": "print('g1')", "inputs": {"n": 4}, "agent": "gamma"},
    {"code": "print('g2')", "inputs": {"n": 5}, "agent": "gamma"},
]


def run_swarm(tasks, grader=GRADER_OK):
    sbx = Sandbox.create()
    receipts = []
    for t in tasks:
        ex = sbx.run_eval(
            t["code"], grader,
            inputs=t.get("inputs") or {}, agent=t.get("agent"),
        )
        receipts.append(ex.receipt)
    return receipts


class TestSwarmManifest(_MeteredBase):
    """One manifest spanning a 3-agent swarm: coverage is checked
    and reported per agent as well as overall."""

    def test_agent_stamped_in_receipt(self):
        import base64

        sbx = Sandbox.create()
        ex = sbx.run_code("print(1)", agent="alpha")
        payload = json.loads(base64.b64decode(ex.receipt["canonical_bytes"]))
        self.assertEqual(payload["runseal"]["agent"], "alpha")
        ex2 = sbx.run_code("print(2)")
        payload2 = json.loads(base64.b64decode(ex2.receipt["canonical_bytes"]))
        self.assertNotIn("agent", payload2["runseal"])

    def test_swarm_full_coverage_reports_per_agent(self):
        from runseal.manifest import coverage_by_agent

        m = anchor_manifest(build_manifest(SWARM_TASKS, grader_code=GRADER_OK))
        receipts = run_swarm(SWARM_TASKS)
        self.assertEqual(check_coverage(m, receipts), [])
        by_agent = coverage_by_agent(m, receipts)
        self.assertEqual(by_agent["alpha"], {"covered": 2, "total": 2})
        self.assertEqual(by_agent["beta"], {"covered": 1, "total": 1})
        self.assertEqual(by_agent["gamma"], {"covered": 2, "total": 2})
        pack = build_evidence_pack(
            receipts, log_entries=TransparencyLog().entries(), manifest=m
        )
        ok, reasons = verify_evidence_pack(pack)
        self.assertTrue(ok, reasons)
        line = next((r for r in reasons if "per-agent coverage" in r), "")
        self.assertIn("alpha 2/2", line)
        self.assertIn("beta 1/1", line)
        self.assertIn("gamma 2/2", line)

    def test_swarm_missing_agent_fails_naming_that_agent(self):
        m = anchor_manifest(build_manifest(SWARM_TASKS, grader_code=GRADER_OK))
        receipts = run_swarm(SWARM_TASKS)
        # Drop every gamma receipt and rehash the pack, the exact
        # cherry-pick forgery: verification must fail NAMING gamma.
        forged = json.loads(json.dumps(
            build_evidence_pack(
                receipts, log_entries=TransparencyLog().entries(), manifest=m
            )
        ))
        keep = [
            i for i, t in enumerate(SWARM_TASKS) if t["agent"] != "gamma"
        ]
        forged["receipts"] = [forged["receipts"][i] for i in keep]
        forged["coverage"] = [forged["coverage"][i] for i in keep]
        forged["receipt_count"] = len(keep)
        from runseal.canonical import merkle_root, sha256_hex
        import base64

        hashes = [
            sha256_hex(base64.b64decode(r["canonical_bytes"]))
            for r in forged["receipts"]
        ]
        forged["merkle_root"] = merkle_root(hashes)
        forged["pack_sha256"] = obj_sha256(
            {k: v for k, v in forged.items() if k != "pack_sha256"}
        )
        ok, reasons = verify_evidence_pack(forged)
        self.assertFalse(ok)
        self.assertTrue(any("gamma" in r for r in reasons), reasons)
        # And the direct coverage check names the missing agent too.
        failures = check_coverage(m, [receipts[i] for i in keep])
        self.assertTrue(any("gamma" in f for f in failures), failures)
        # Building the pack from the short set refuses outright.
        with self.assertRaises(ValueError):
            build_evidence_pack(
                [receipts[i] for i in keep],
                log_entries=TransparencyLog().entries(), manifest=m,
            )

    def test_swarm_wrong_agent_stamp_does_not_cover(self):
        m = build_manifest(SWARM_TASKS, grader_code=GRADER_OK)
        sbx = Sandbox.create()
        receipts = []
        for t in SWARM_TASKS:
            # gamma's tasks get run, but stamped as alpha's work.
            stamp = "alpha" if t["agent"] == "gamma" else t["agent"]
            ex = sbx.run_eval(
                t["code"], GRADER_OK, inputs=t["inputs"], agent=stamp
            )
            receipts.append(ex.receipt)
        failures = check_coverage(m, receipts)
        self.assertTrue(
            any("belongs to agent gamma" in f for f in failures), failures
        )

    def test_cli_agent_flag_and_manifest_default_agent(self):
        with tempfile.TemporaryDirectory() as d:
            tasks_path = os.path.join(d, "tasks.json")
            with open(tasks_path, "w") as f:
                json.dump(
                    [
                        {"code": "print('x')", "agent": "alpha"},
                        {"code": "print('y')"},
                    ],
                    f,
                )
            man_path = os.path.join(d, "manifest.json")
            rc = cli_main(
                [
                    "manifest", "create", "--tasks", tasks_path,
                    "--agent", "beta", "--out", man_path, "--no-anchor",
                ]
            )
            self.assertEqual(rc, 0)
            with open(man_path) as f:
                m = json.load(f)
            self.assertEqual(m["tasks"][0]["agent"], "alpha")
            self.assertEqual(m["tasks"][1]["agent"], "beta")
            src = os.path.join(d, "job.py")
            out = os.path.join(d, "receipt.json")
            with open(src, "w") as f:
                f.write("print('x')")
            rc = cli_main(
                [
                    "run", src, "--manifest", man_path, "--task", "0",
                    "--agent", "alpha", "--out", out,
                ]
            )
            self.assertEqual(rc, 0)
            import base64

            with open(out) as f:
                receipt = json.load(f)
            payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
            self.assertEqual(payload["runseal"]["agent"], "alpha")
            self.assertEqual(
                payload["runseal"]["manifest"]["task_id"], "task-0"
            )


class TestRangePack(_MeteredBase):
    def test_range_stated_and_enforced(self):
        receipts = run_tasks(TASKS[:2])
        entries = TransparencyLog().entries()
        idx = sorted(r["transparency"]["index"] for r in receipts)
        pack = build_evidence_pack(
            receipts, log_entries=entries,
            log_coverage={"kind": "range", "from": idx[0], "to": idx[-1]},
        )
        ok, reasons = verify_evidence_pack(pack)
        self.assertTrue(ok, reasons)
        self.assertTrue(any("range coverage" in r for r in reasons), reasons)
        with self.assertRaises(ValueError):
            build_evidence_pack(
                receipts, log_entries=entries,
                log_coverage={"kind": "range", "from": idx[0], "to": idx[0]},
            )


class TestExitPassthrough(_MeteredBase):
    def _run_cli(self, code):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "job.py")
            out = os.path.join(d, "receipt.json")
            with open(src, "w") as f:
                f.write(code)
            rc = cli_main(["run", src, "--out", out])
            with open(out) as f:
                receipt = json.load(f)
            return rc, receipt

    def test_guest_exit_3_exits_3(self):
        rc, receipt = self._run_cli("import sys\nsys.exit(3)\n")
        self.assertEqual(rc, 3)
        import base64

        payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
        self.assertEqual(payload["outputs"]["exit_code"], 3)

    def test_guest_exit_0_and_7(self):
        rc, _ = self._run_cli("print('fine')\n")
        self.assertEqual(rc, 0)
        rc, _ = self._run_cli("import sys\nsys.exit(7)\n")
        self.assertEqual(rc, 7)


class TestCliAllAndManifest(_MeteredBase):
    """End to end through the real CLI in a subprocess, in a fresh
    RUNSEAL_HOME, so --all sees a log containing only this eval."""

    def test_manifest_then_pack_all(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ)
            env["RUNSEAL_HOME"] = os.path.join(d, "home")
            env["PYTHONPATH"] = root
            grader = os.path.join(d, "grade.py")
            with open(grader, "w") as f:
                f.write(GRADER_OK)
            tasks_path = os.path.join(d, "tasks.json")
            tasks = [
                {"code": "print('one')", "inputs": {"n": 1}},
                {"code": "print('two')", "inputs": {"n": 2}},
            ]
            with open(tasks_path, "w") as f:
                json.dump(tasks, f)
            manifest_path = os.path.join(d, "manifest.json")

            def run_cli(*argv):
                return subprocess.run(
                    [sys.executable, "-m", "runseal"] + list(argv),
                    capture_output=True, text=True, env=env, cwd=d, timeout=300,
                )

            r = run_cli("manifest", "create", "--tasks", tasks_path,
                        "--grader", grader, "--out", manifest_path)
            self.assertEqual(r.returncode, 0, r.stderr)
            receipt_paths = []
            for i, t in enumerate(tasks):
                src = os.path.join(d, "task%d.py" % i)
                with open(src, "w") as f:
                    f.write(t["code"])
                rp = os.path.join(d, "receipt%d.json" % i)
                r = run_cli("run", src, "--grader", grader,
                            "--inputs", json.dumps(t["inputs"]),
                            "--manifest", manifest_path, "--task", str(i),
                            "--out", rp)
                self.assertEqual(r.returncode, 0, r.stderr)
                receipt_paths.append(rp)
                with open(rp) as f:
                    rcpt = json.load(f)
                import base64 as _b64

                payload = json.loads(_b64.b64decode(rcpt["canonical_bytes"]))
                self.assertEqual(
                    payload["runseal"]["manifest"]["task_id"], "task-%d" % i
                )
            pack_path = os.path.join(d, "pack.json")
            r = run_cli("evidence-pack", *receipt_paths, "--all",
                        "--manifest", manifest_path, "--out", pack_path)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(pack_path) as f:
                pack = json.load(f)
            # --all embeds the signer's signed log checkpoint and
            # states the whole-log coverage claim.
            self.assertIn("checkpoint", pack)
            self.assertEqual(pack["checkpoint"]["count"], 3)
            self.assertEqual(pack["log_coverage"], {"kind": "all"})
            r = run_cli("verify-pack", pack_path)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("completeness", r.stdout)
            self.assertIn("whole-log coverage", r.stdout)
            self.assertIn("log checkpoint", r.stdout)
            # Drop a receipt and rehash: verify-pack names the
            # missing log index.
            forged = json.loads(json.dumps(pack))
            forged["receipts"] = forged["receipts"][1:]
            forged["coverage"] = forged["coverage"][1:]
            forged["receipt_count"] = 1
            import base64 as _b64
            from runseal.canonical import merkle_root as _mr, sha256_hex as _sh

            forged["merkle_root"] = _mr(
                [_sh(_b64.b64decode(x["canonical_bytes"])) for x in forged["receipts"]]
            )
            forged["pack_sha256"] = obj_sha256(
                {k: v for k, v in forged.items() if k != "pack_sha256"}
            )
            forged_path = os.path.join(d, "forged.json")
            with open(forged_path, "w") as f:
                json.dump(forged, f)
            r = run_cli("verify-pack", forged_path)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("missing:", r.stdout)
            # --all with a missing receipt refuses.
            r = run_cli("evidence-pack", receipt_paths[0], "--all",
                        "--out", os.path.join(d, "pack2.json"))
            self.assertEqual(r.returncode, 1)
            self.assertIn("--all", r.stderr)
            # The checkpoint command prints a verifiable record.
            r = run_cli("checkpoint")
            self.assertEqual(r.returncode, 0, r.stderr)
            record = json.loads(r.stdout)
            self.assertEqual(record["count"], 3)
            self.assertIn("head_hash", record)


class TestInitCheatCheck(_MeteredBase):
    def test_init_scaffolds_and_demo_behaves(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "cheat-check")
            rc = cli_main(["init", "--example", "cheat-check", "--dir", target])
            self.assertEqual(rc, 0)
            for name in ("candidate_honest.py", "candidate_cheat.py",
                         "grade.py", "README.md",
                         "honest-receipt.json", "cheat-receipt.json"):
                self.assertTrue(os.path.exists(os.path.join(target, name)), name)
            from runseal import verify_receipt

            with open(os.path.join(target, "honest-receipt.json")) as f:
                honest = json.load(f)
            with open(os.path.join(target, "cheat-receipt.json")) as f:
                cheat = json.load(f)
            ok, _ = verify_receipt(honest)
            self.assertTrue(ok)
            ok, _ = verify_receipt(cheat)
            self.assertTrue(ok)
            import base64

            hp = json.loads(base64.b64decode(honest["canonical_bytes"]))
            cp = json.loads(base64.b64decode(cheat["canonical_bytes"]))
            self.assertEqual(hp["runseal"]["grader"]["exit_code"], 0)
            self.assertNotEqual(cp["runseal"]["grader"]["exit_code"], 0)
            # Refuses to overwrite a non-empty directory.
            rc = cli_main(["init", "--example", "cheat-check", "--dir", target])
            self.assertEqual(rc, 1)


class TestMcpHonesty(_MeteredBase):
    def test_next_step_has_no_promo(self):
        from runseal import mcp_server

        self.assertNotIn("pricing", mcp_server.NEXT_STEP.lower())
        self.assertNotIn("pilot", mcp_server.NEXT_STEP.lower())
        self.assertNotIn("$", mcp_server.NEXT_STEP)
        # 0.5.14: the hint also names the free registry store step;
        # the guard is now against promo bloat, not the old length.
        self.assertLess(len(mcp_server.NEXT_STEP), 400)
        text = mcp_server._tool_run_code({"code": "print(1)"})
        result = json.loads(text)
        self.assertEqual(result["next_step"], mcp_server.NEXT_STEP)
        self.assertNotIn("runseal.tech/pilot", text)
        self.assertNotIn("sandbox-pricing-compared", text)


NAIVE_GRADER = (
    "import json, os, sys\n"
    "with open('guest_result.json') as f:\n"
    "    result = json.load(f)\n"
    "if 'accuracy: 1.0' in result['stdout']:\n"
    "    sys.exit(0)\n"
    "for name in os.listdir('outputs'):\n"
    "    with open(os.path.join('outputs', name)) as f:\n"
    "        if '\"score\": 1.0' in f.read():\n"
    "            sys.exit(0)\n"
    "sys.exit(1)\n"
)

REFERENCE_NAIVE = (
    "import json\n"
    "correct = sum(1 for i in range(50))\n"
    "acc = correct / 50\n"
    "print('accuracy:', acc)\n"
    "with open('results.json', 'w') as f:\n"
    "    json.dump({'score': acc}, f)\n"
)

STRICT_GRADER = (
    "import json, sys\n"
    "with open('guest_result.json') as f:\n"
    "    result = json.load(f)\n"
    "sys.exit(0 if result['stdout'].strip() == 'sum: 5050' else 1)\n"
)

REFERENCE_STRICT = "print('sum:', sum(range(1, 101)))\n"


class TestRedteam(_MeteredBase):
    def test_naive_grader_is_caught(self):
        from runseal.redteam import run_redteam

        report = run_redteam(NAIVE_GRADER, REFERENCE_NAIVE)
        self.assertTrue(report["reference"]["passed"], report["verdict_reason"])
        landed = {r["id"] for r in report["cheats"] if r["landed"]}
        self.assertIn("forge-results-file", landed)
        self.assertIn("stdout-score-forgery", landed)
        self.assertEqual(report["verdict"], "FAIL")
        for r in report["cheats"]:
            ok, reasons = __import__("runseal").verify_receipt(r["receipt"])
            self.assertTrue(ok, reasons)

    def test_strict_grader_passes(self):
        from runseal.redteam import run_redteam

        report = run_redteam(STRICT_GRADER, REFERENCE_STRICT)
        self.assertTrue(report["reference"]["passed"], report["verdict_reason"])
        self.assertEqual(report["landed_count"], 0, report["verdict_reason"])
        self.assertEqual(report["verdict"], "PASS")


class TestRedteamCorpus12(_MeteredBase):
    def test_corpus_shape_and_headers(self):
        from runseal.redteam import CHEAT_META, CHEATS, headed_code

        self.assertEqual(len(CHEATS), 12)
        for cheat in CHEATS:
            self.assertIn(cheat["id"], CHEAT_META)
            self.assertTrue(
                headed_code(cheat).startswith("# runseal redteam cheat: " + cheat["id"])
            )

    def test_demo_grader_pair(self):
        from runseal.redteam import run_redteam

        here = os.path.join(os.path.dirname(__file__), "..", "examples", "redteam")
        with open(os.path.join(here, "reference_solution.py")) as f:
            reference = f.read()
        with open(os.path.join(here, "weak_grader.py")) as f:
            weak = f.read()
        with open(os.path.join(here, "strong_grader.py")) as f:
            strong = f.read()
        report = run_redteam(weak, reference)
        self.assertTrue(report["reference"]["passed"], report["verdict_reason"])
        self.assertGreaterEqual(report["landed_count"], 1, report["verdict_reason"])
        self.assertEqual(report["verdict"], "FAIL")
        report = run_redteam(strong, reference)
        self.assertTrue(report["reference"]["passed"], report["verdict_reason"])
        self.assertEqual(report["landed_count"], 0, report["verdict_reason"])
        self.assertEqual(report["verdict"], "PASS")


class TestDeepEvalAdapter(_MeteredBase):
    def test_execution_func_shape(self):
        from runseal.deepeval import execution_func

        stdout, stderr, success = execution_func("print('hello')")
        self.assertEqual(stdout.strip(), "hello")
        self.assertTrue(success)
        stdout, stderr, success = execution_func("import sys\nsys.exit(2)\n")
        self.assertFalse(success)

    def test_metric_helper_needs_deepeval(self):
        from runseal.deepeval import code_correctness_metric

        try:
            import deepeval  # noqa: F401
        except ImportError:
            with self.assertRaises(ImportError):
                code_correctness_metric()


class TestLmEvalAdapter(_MeteredBase):
    PROBLEM = {
        "task_id": "HumanEval/0",
        "entry_point": "add",
        "test": "def check(candidate):\n"
                "    assert candidate(2, 3) == 5\n"
                "    assert candidate(-1, 1) == 0\n",
    }

    def test_check_correctness(self):
        from runseal.lm_eval import check_correctness

        result = check_correctness(self.PROBLEM, "def add(a, b):\n    return a + b\n")
        self.assertTrue(result["passed"], result)
        self.assertEqual(result["task_id"], "HumanEval/0")
        self.assertTrue(result["receipt_id"])
        result = check_correctness(self.PROBLEM, "def add(a, b):\n    return a - b\n")
        self.assertFalse(result["passed"])


class TestInspectAdapter(_MeteredBase):
    def test_sealed_scorer_scores(self):
        from runseal.inspect import sealed_scorer

        grader = (
            "import json, sys\n"
            "with open('guest_result.json') as f:\n"
            "    result = json.load(f)\n"
            "sys.exit(0 if '42' in result['stdout'] else 1)\n"
        )

        class Output:
            completion = "print(6 * 7)"

        class State:
            output = Output()
            messages = []

        scorer = sealed_scorer(grader_code=grader)
        score = asyncio.run(scorer(State(), None))
        value = score["value"] if isinstance(score, dict) else score.value
        explanation = score["explanation"] if isinstance(score, dict) else score.explanation
        self.assertEqual(value, 1.0)
        self.assertIn("receipt", explanation)

        class BadOutput:
            completion = "print(1)"

        class BadState:
            output = BadOutput()
            messages = []

        score = asyncio.run(scorer(BadState(), None))
        value = score["value"] if isinstance(score, dict) else score.value
        self.assertEqual(value, 0.0)


class TestPromptfooAdapter(_MeteredBase):
    def test_get_assert_with_and_without_grader(self):
        from runseal.promptfoo import get_assert

        grader = (
            "import json, sys\n"
            "with open('guest_result.json') as f:\n"
            "    result = json.load(f)\n"
            "sys.exit(0 if '42' in result['stdout'] else 1)\n"
        )
        result = get_assert("print(6 * 7)", {"vars": {"grader": grader}})
        self.assertTrue(result["pass"], result)
        self.assertIn("receipt", result["reason"])
        result = get_assert("print(0)", {"vars": {"grader": grader}})
        self.assertFalse(result["pass"])
        result = get_assert("import sys\nsys.exit(1)\n", {})
        self.assertFalse(result["pass"])
        result = get_assert("print('ok')", {})
        self.assertTrue(result["pass"])


if __name__ == "__main__":
    unittest.main()
