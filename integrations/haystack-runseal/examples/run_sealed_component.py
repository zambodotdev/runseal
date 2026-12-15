"""Acceptance example: drive the component the way a pipeline does.

No language model and no API key are involved: the component is
Haystack's own surface, so this script runs it directly, runs it
inside a Pipeline, and invokes it as an agent tool, then verifies
the receipt offline, the same check any third party can make.

In a real pipeline the wiring is the usual one:

    from haystack import Pipeline
    from haystack_runseal import RunsealCodeRunner

    pipe = Pipeline()
    pipe.add_component("runner", RunsealCodeRunner(receipts_dir="receipts"))

Every run that component executes is then one sealed run.
"""
import sys

from haystack import Pipeline

from haystack_runseal import RunsealCodeRunner, create_runseal_tool
from runseal import verify_receipt


def check(outputs, label: str) -> bool:
    print(label, "stdout:", outputs["stdout"].strip())
    print(label, "exit_code:", outputs["exit_code"])
    print(label, "receipt_id:", outputs["receipt_id"])
    print(label, "verdict:", outputs["verdict"])
    ok, messages = verify_receipt(outputs["receipt"])
    print(label, "offline verify:", "PASS" if ok else "FAIL")
    for message in messages:
        print(" ", message)
    return ok and outputs["exit_code"] == 0


def main() -> int:
    runner = RunsealCodeRunner()
    direct = runner.run(code="print('pipeline total:', 6 * 7)", language="python")
    if not check(direct, "direct:"):
        return 1

    pipe = Pipeline()
    pipe.add_component("runner", RunsealCodeRunner())
    piped = pipe.run(
        {"runner": {"code": "print('pipeline total:', 6 * 7)", "language": "python"}}
    )["runner"]
    if not check(piped, "pipeline:"):
        return 1

    tool = create_runseal_tool()
    invoked = tool.invoke(code="print('tool total:', 2 + 3)", language="python")
    if not check(invoked, "tool:"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
