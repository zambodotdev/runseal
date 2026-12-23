"""0.5.15: the family-block micro-release (VERIFY-SWEEP D-2).

The core README, which is also the PyPI description, named only
inspect-runseal and langchain-runseal; the shared "The Runseal
family" block the four integration READMEs carry never landed
in the core. 0.5.15's only product change is that block: all
five packages named with their PyPI links, the core's own line
carrying the "(this package)" marker the way each integration's
own line does, placed immediately before Pricing, where the
block sits in the integration READMEs. No code changes.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _declared_version():
    """The version this tree's build metadata declares. The
    version assertions in this file compare the package, the
    CLI and the MCP server against it dynamically (0.6.11), so
    they verify the wiring instead of pinning one release's
    string and failing on every later release."""
    import re

    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as f:
        return re.search(r'(?m)^version = "([^"]+)"', f.read()).group(1)

import runseal  # noqa: E402

FAMILY = [
    ("runsealtech", "https://pypi.org/project/runsealtech/"),
    ("inspect-runseal", "https://pypi.org/project/inspect-runseal/"),
    ("langchain-runseal", "https://pypi.org/project/langchain-runseal/"),
    ("harbor-runseal", "https://pypi.org/project/harbor-runseal/"),
    ("openai-agents-runseal", "https://pypi.org/project/openai-agents-runseal/"),
]


class TestVersion0515(unittest.TestCase):
    def test_version_is_0515(self):
        self.assertEqual(runseal.__version__, _declared_version())


class TestFamilyBlock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            cls.readme = f.read()

    def test_block_present_with_all_five_packages(self):
        self.assertIn("## The Runseal family", self.readme)
        self.assertIn(
            "One core, one receipt format, a package for each stack:",
            self.readme,
        )
        for name, url in FAMILY:
            self.assertIn(f"[{name}]({url})", self.readme)
        self.assertIn(
            "Install only the package your stack uses. "
            "The receipts verify the same way everywhere.",
            self.readme,
        )

    def test_core_line_carries_this_package_marker(self):
        self.assertIn(
            "Every run seals a verifiable receipt (this package).",
            self.readme,
        )

    def test_block_sits_immediately_before_pricing(self):
        family = self.readme.index("## The Runseal family")
        pricing = self.readme.index("## Pricing")
        self.assertLess(family, pricing)
        between = self.readme[family:pricing]
        self.assertNotIn("\n## ", between[len("## The Runseal family"):])


if __name__ == "__main__":
    unittest.main()
