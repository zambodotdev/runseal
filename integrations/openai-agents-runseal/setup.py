"""Build shim: ship examples/ alongside the package in the wheel.

The README's first instruction after `pip install openai-agents-runseal`
is `python examples/run_sealed_session.py`. MANIFEST.in grafts the
example into the sdist, but a wheel only carries packages, modules and
package data, so without this step the installed tree has no examples/
directory and the instruction fails. build_py copies examples/ into
the build root, which places it next to the package in the wheel.
All project metadata lives in pyproject.toml.
"""
import os
import shutil

from setuptools import setup
from setuptools.command.build_py import build_py


class build_py_with_examples(build_py):
    def run(self):
        super().run()
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "examples")
        dst = os.path.join(self.build_lib, "examples")
        if os.path.isdir(src):
            shutil.copytree(src, dst, dirs_exist_ok=True)


setup(cmdclass={"build_py": build_py_with_examples})
