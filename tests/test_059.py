"""0.5.9: three closes from the 2026-12-11 Grok-prompt adjudication.

1. A manifest's pre-registered grader applies by default. Before:
   `manifest create --grader g.py`, then `run --manifest m.json
   --task N` without --grader, sealed UNGRADED receipts with exit
   0, and evidence-pack --manifest failed later with "receipt
   grader none". Now the manifest carries the grader code (hash
   committed like everything else in it), a run under the manifest
   is graded by it unless --grader is given explicitly, and a
   legacy manifest that carries only the grader hash refuses with
   exit 2 and the remedy instead of sealing an ungraded receipt.

2. The data-analysis template's printed snippet silently printed
   an empty total: it wrote sales.csv in one run_code call and
   read it in a second, but every run gets a fresh directory. The
   snippet now passes the CSV through the run inputs. A suite
   check executes every template page's self-contained printed
   snippet, so a snippet that stops running as written fails the
   suite instead of a reader.

3. Pack speed: verify spent ~0.5 s per receipt in the affine
   Ed25519 reference formulas (two field inversions per point
   operation, ~500 operations per check, all in builtins.pow).
   Point arithmetic now runs in extended coordinates with a
   single inversion at the end; the points computed are identical
   (differential-tested against the reference formulas and the
   RFC 8032 vector), and a 40-receipt pack verifies in well under
   a second instead of ~19 s on this machine class.
"""
import ast
import contextlib
import html
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runseal import signer  # noqa: E402
from runseal.canonical import obj_sha256, sha256_hex  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.manifest import build_manifest, manifest_hash_ok, receipt_grader_sha256  # noqa: E402

GRADER = '''
import sys
lines = open("guest_stdout.txt").read().splitlines()
nums = [int(x) for x in lines[0].split(":", 1)[1].split()]
total = int(lines[1].split(":", 1)[1])
answer = open("outputs/answer.txt").read().strip()
if total == sum(nums) and answer == str(total):
    print("grader: ok")
    sys.exit(0)
print("grader: mismatch")
sys.exit(1)
'''

TASK0 = '''nums = [40, 2]
print("numbers:", *nums)
print("total:", sum(nums))
open("answer.txt", "w").write(str(sum(nums)))
'''

TASK1 = '''nums = [3, 4]
print("numbers:", *nums)
print("total:", sum(nums))
open("answer.txt", "w").write(str(sum(nums)))
'''

OTHER_GRADER = '''
import sys
print("other grader: always fails")
sys.exit(1)
'''


class CliBase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-059-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-059-work-")
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        os.environ["RUNSEAL_HOME"] = self.home
        os.chdir(self.work)
        self.addCleanup(self._restore)

    def _restore(self):
        os.chdir(self._prev_cwd)
        try:
            signer.shutdown_signer(self.home)
        except Exception:
            pass
        if self._prev_home is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = self._prev_home

    def _write(self, name, text):
        with open(os.path.join(self.work, name), "w") as f:
            f.write(text)
        return name

    def _run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(argv)
        return rc, buf.getvalue()

    def _make_manifest(self, grader=True):
        self._write("grader.py", GRADER)
        self._write("task0.py", TASK0)
        self._write("task1.py", TASK1)
        self._write("tasks.json", json.dumps([{"code_file": "task0.py"}, {"code_file": "task1.py"}]))
        argv = ["manifest", "create", "--tasks", "tasks.json", "--out", "m.json"]
        if grader:
            argv += ["--grader", "grader.py"]
        rc, out = self._run_cli(argv)
        self.assertEqual(rc, 0, out)
        with open(os.path.join(self.work, "m.json")) as f:
            return json.load(f)


class TestManifestGraderDefault(CliBase):
    def test_manifest_grader_applies_by_default(self):
        m = self._make_manifest()
        want = m["grader"]["code_sha256"]
        for i in (0, 1):
            rc, out = self._run_cli(
                ["run", "task%d.py" % i, "--manifest", "m.json", "--task", str(i), "--out", "r%d.json" % i]
            )
            self.assertEqual(rc, 0, out)
            self.assertIn("grader exit code 0", out)
            with open(os.path.join(self.work, "r%d.json" % i)) as f:
                receipt = json.load(f)
            self.assertEqual(receipt_grader_sha256(receipt), want)
        rc, out = self._run_cli(
            ["evidence-pack", "r0.json", "r1.json", "--manifest", "m.json", "--out", "pack.json"]
        )
        self.assertEqual(rc, 0, out)

    def test_legacy_manifest_without_code_exits_2(self):
        m = self._make_manifest()
        legacy = json.loads(json.dumps(m))
        del legacy["grader"]["code"]
        legacy.pop("anchor", None)
        body = {k: v for k, v in legacy.items() if k != "manifest_sha256"}
        legacy["manifest_sha256"] = obj_sha256(body)
        self.assertTrue(manifest_hash_ok(legacy))
        self._write("legacy.json", json.dumps(legacy))
        rc, out = self._run_cli(
            ["run", "task0.py", "--manifest", "legacy.json", "--task", "0", "--out", "r0.json"]
        )
        self.assertEqual(rc, 2, out)
        self.assertIn("pass --grader <file> (the manifest pre-registers one)", out)
        self.assertFalse(os.path.exists(os.path.join(self.work, "r0.json")))

    def test_explicit_grader_wins_over_manifest(self):
        self._make_manifest()
        self._write("other_grader.py", OTHER_GRADER)
        rc, out = self._run_cli(
            [
                "run", "task0.py", "--manifest", "m.json", "--task", "0",
                "--grader", "other_grader.py", "--out", "r0.json",
            ]
        )
        self.assertEqual(rc, 1, out)  # the explicit grader's verdict
        self.assertIn("does not match the grader the manifest pre-registered", out)
        with open(os.path.join(self.work, "r0.json")) as f:
            receipt = json.load(f)
        self.assertEqual(receipt_grader_sha256(receipt), sha256_hex(OTHER_GRADER))

    def test_manifest_without_grader_behaves_as_before(self):
        self._make_manifest(grader=False)
        rc, out = self._run_cli(
            ["run", "task0.py", "--manifest", "m.json", "--task", "0", "--out", "r0.json"]
        )
        self.assertEqual(rc, 0, out)
        self.assertNotIn("grader exit code", out)
        with open(os.path.join(self.work, "r0.json")) as f:
            receipt = json.load(f)
        self.assertIsNone(receipt_grader_sha256(receipt))

    def test_manifest_carries_grader_code_committed(self):
        m = build_manifest(
            [{"code": TASK0}, {"code": TASK1}], grader_code=GRADER
        )
        self.assertEqual(m["grader"]["code"], GRADER)
        self.assertEqual(m["grader"]["code_sha256"], sha256_hex(GRADER))
        self.assertTrue(manifest_hash_ok(m))
        m2 = json.loads(json.dumps(m))
        m2["grader"]["code"] = GRADER + "\n# tampered\n"
        self.assertFalse(manifest_hash_ok(m2))


class TestEd25519FastPath(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        from runseal import ed25519 as ed

        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        pk = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ed.publickey(seed), pk)
        self.assertEqual(ed.signature(b"", seed, pk), sig)
        self.assertTrue(ed.checkvalid(sig, b"", pk))
        self.assertFalse(ed.checkvalid(sig, b"x", pk))

    def test_fast_matches_reference(self):
        from runseal import ed25519 as ed

        for e in (1, 7, 12345, 2**200 + 1234567, 2**511 + 987654321):
            P = ed._scalarmult(ed.B, 424242 + e % 1000)
            self.assertEqual(ed._scalarmult_fast(P, e), ed._scalarmult(P, e))
            Q = ed._scalarmult(ed.B, 777 + e % 500)
            self.assertEqual(ed._edwards_fast(P, Q), ed._edwards(P, Q))
        self.assertEqual(ed._scalarmult_fast(ed.B, 0), [0, 1])


def _snippet_blocks(page_path):
    with open(page_path) as f:
        src = f.read()
    blocks = []
    for m in re.finditer(r"<pre>(.*?)</pre>", src, re.S):
        text = html.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip()
        lines = [l for l in text.splitlines() if not l.strip().startswith("pip install")]
        blocks.append("\n".join(lines).strip())
    return blocks


def _imports_of(code):
    roots = set()
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.Import):
            roots.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


# Blocks that are not filled runnable examples, with the reason.
# Everything else that imports runseal and only stdlib must run.
SNIPPET_EXCLUSIONS = {
    # Illustrative fragment: terminal_task is the reader's own task
    # object, defined nowhere on the page by design.
    ("template-terminal-bench.html", 1): "fragment with reader-supplied terminal_task",
}


class TestTemplateSnippets(unittest.TestCase):
    def test_every_self_contained_template_snippet_runs(self):
        site = os.path.join(ROOT, "site")
        if not os.path.isdir(site):
            # Current layout: the repo root is the site root and
            # the template pages live there directly.
            site = ROOT
        pages = sorted(
            f for f in os.listdir(site) if f.startswith("template-") and f.endswith(".html")
        )
        self.assertTrue(pages)
        ran = []
        for page in pages:
            for idx, code in enumerate(_snippet_blocks(os.path.join(site, page))):
                if (page, idx) in SNIPPET_EXCLUSIONS or "runseal" not in code:
                    continue
                try:
                    compile(code, "<snippet>", "exec")
                    imports = _imports_of(code)
                except SyntaxError:
                    continue
                if not imports <= (sys.stdlib_module_names | {"runseal"}):
                    continue  # spec snippet for a third-party framework
                ran.append((page, idx))
                with tempfile.TemporaryDirectory() as td:
                    env = dict(
                        os.environ,
                        PYTHONPATH=ROOT,
                        RUNSEAL_HOME=os.path.join(td, "home"),
                    )
                    p = subprocess.run(
                        [sys.executable, "-c", code],
                        capture_output=True, text=True, env=env, cwd=td, timeout=180,
                    )
                self.assertEqual(
                    p.returncode, 0,
                    "%s block %d failed:\n%s\n%s" % (page, idx, p.stdout, p.stderr),
                )
                if page == "template-data-analysis.html":
                    self.assertIn("north total: 200", p.stdout)
                    self.assertIn("receipt valid: True", p.stdout)
        self.assertTrue(
            any(page == "template-data-analysis.html" for page, _ in ran),
            "the data-analysis snippet must be in the executed set",
        )


if __name__ == "__main__":
    unittest.main()
