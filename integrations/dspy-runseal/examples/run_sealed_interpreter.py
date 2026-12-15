"""Acceptance example: drive the interpreter the way a DSPy program does.

No language model and no API key are involved: the interpreter is
the integration point, so this script calls `execute` the way a
CodeAct-style module would, then verifies the receipt offline,
the same check any third party can make.

In a real DSPy program the wiring is the usual one:

    import dspy
    from dspy_runseal import RunsealPythonInterpreter

    interpreter = RunsealPythonInterpreter(receipts_dir="receipts")
    program = dspy.CodeAct("question -> answer", tools=[],
                           interpreter=interpreter)

Every program that module executes is then one sealed run, and
the receipts are on `interpreter.receipts`.

Variables passed to `execute` are the run's recorded inputs; the
guest program reads them from inputs.json, and the program's
printed output is the value `execute` returns.
"""
import json
import sys

from dspy_runseal import RunsealPythonInterpreter, create_tool
from runseal import verify_receipt

PROGRAM = (
    "import json\n"
    "v = json.load(open('inputs.json'))\n"
    "print('total:', v['a'] + v['b'])\n"
)


def main() -> int:
    interpreter = RunsealPythonInterpreter()
    result = interpreter.execute(PROGRAM, variables={"a": 19, "b": 23})
    print("execute returned:", result)
    receipt = interpreter.last_receipt
    print("receipt_id:", receipt["id"])
    ok, messages = verify_receipt(receipt)
    print("offline verify:", "PASS" if ok else "FAIL")
    for message in messages:
        print(" ", message)
    if not (ok and result == "total: 42"):
        return 1

    tool = create_tool()
    tool_result = json.loads(tool(code="print('tool total:', 2 + 3)"))
    print("tool stdout:", tool_result["stdout"].strip())
    print("tool verdict:", tool_result["verdict"])
    ok2, _ = verify_receipt(tool_result["receipt"])
    print("tool receipt offline verify:", "PASS" if ok2 else "FAIL")
    return 0 if ok2 and tool_result["exit_code"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
