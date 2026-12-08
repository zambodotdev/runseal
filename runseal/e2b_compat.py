"""E2B compatible shim.

Existing E2B code:

    from e2b_code_interpreter import Sandbox
    sbx = Sandbox.create()
    execution = sbx.run_code("print(1 + 1)")
    print(execution.text)

runs on Runseal by changing one import line (no API key exists; the
runner is local):

    from runseal.e2b_compat import Sandbox
    sbx = Sandbox.create()
    execution = sbx.run_code("print(1 + 1)")
    print(execution.text)          # same
    print(execution.receipt)       # new: the verifiable receipt

The Execution object mirrors the fields E2B code commonly reads:
.text, .logs.stdout, .logs.stderr, .error, .results.
"""
from .runner import Sandbox as _Sandbox


class _Logs:
    def __init__(self, run):
        self.stdout = [run["stdout"]] if run["stdout"] else []
        self.stderr = [run["stderr"]] if run["stderr"] else []


class Execution:
    def __init__(self, inner):
        self._inner = inner
        run = inner.run
        self.text = run["stdout"].rstrip("\n") if run["stdout"] else None
        self.logs = _Logs(run)
        self.results = []
        self.error = None
        if run["exit_code"] != 0:
            self.error = type("Error", (), {"name": "ExitError", "value": run["stderr"]})()
        self.receipt = inner.receipt
        self.outputs = inner.outputs

    def receipt_json(self):
        return self._inner.receipt_json()


class Sandbox(_Sandbox):
    """Drop-in shape for e2b_code_interpreter.Sandbox."""

    @classmethod
    def create(cls, template=None, timeout=10, **kwargs):
        # E2B callers pass api_key, metadata, envs and friends.
        # There is no account and no key in the local runner, so
        # everything except timeout is accepted and ignored: the
        # swap is one import line, not a call-site rewrite (before
        # 0.4.0 the extra kwargs flowed into the runner's strict
        # __init__ and raised TypeError).
        return cls(timeout=timeout)

    def __init__(self, *args, **kwargs):
        # Direct construction with E2B-shaped arguments
        # (Sandbox(api_key=...)) gets the same treatment.
        timeout = kwargs.pop("timeout", 10)
        super().__init__(timeout=timeout)

    def run_code(self, code, **kwargs):
        language = kwargs.pop("language", "python")
        on_stdout = kwargs.pop("on_stdout", None)
        on_stderr = kwargs.pop("on_stderr", None)
        # E2B run_code accepts more keyword arguments than the
        # runner does (request_timeout_ms, on_result, envs, cwd,
        # ...). Keep the ones the runner understands, ignore the
        # rest rather than raising.
        keep = ("inputs", "timeout", "profile", "grader_code", "grader_language")
        inner = super().run_code(
            code,
            language=language,
            **{k: v for k, v in kwargs.items() if k in keep},
        )
        execution = Execution(inner)
        if callable(on_stdout) and inner.run["stdout"]:
            on_stdout(inner.run["stdout"])
        if callable(on_stderr) and inner.run["stderr"]:
            on_stderr(inner.run["stderr"])
        return execution
