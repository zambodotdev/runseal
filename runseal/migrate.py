"""runseal migrate: scan a project for other sandbox providers and
print the exact line changes needed to move to Runseal. Read only:
it never edits your files.
"""
import os
import re

RULES = [
    (re.compile(r"from\s+e2b(_code_interpreter)?\s+import\s+.*Sandbox"),
     "from runseal.e2b_compat import Sandbox", "E2B import"),
    (re.compile(r"import\s+e2b"),
     "import runseal.e2b_compat as e2b  # compat alias, then migrate call sites", "E2B import"),
    (re.compile(r"from\s+e2b_code_interpreter\s+import"),
     "from runseal.e2b_compat import Sandbox", "E2B code interpreter import"),
    (re.compile(r"Sandbox\.create\("),
     "Sandbox.create(  # Runseal accepts the same call shape", "E2B Sandbox.create"),
    (re.compile(r"\.run_code\("),
     ".run_code(  # same name on Runseal, returns .text, .stdout, .stderr, .receipt", "run_code call"),
    (re.compile(r"from\s+daytona\s+import|import\s+daytona|@daytona|Daytona\("),
     "from runseal import Sandbox  # replace Daytona sandbox creation with Sandbox.create()", "Daytona usage"),
    (re.compile(r"modal\.Sandbox|from\s+modal\s+import.*Sandbox|Sandbox\.create\("),
     "runseal Sandbox.create() replaces modal.Sandbox.create", "Modal Sandbox"),
    (re.compile(r"from\s+runloop_api_client|RunloopSDK"),
     "from runseal.e2b_compat import Sandbox  # Runloop client setup maps to a local Runseal sandbox", "Runloop import"),
    (re.compile(r"devboxes?\.create\s*\("),
     "Sandbox.create()  # a Runloop devbox maps to a Runseal sandbox: sbx = Sandbox.create()", "Runloop devbox.create"),
    (re.compile(r"\.cmd\.exec\s*\(|\.execute_sync\s*\(|\.cmd\.execute\s*\("),
     ".run_code(  # Runloop exec maps to Runseal run_code: stdout, stderr, exit code and a receipt on the execution", "Runloop exec"),
    (re.compile(r"upload_file\s*\(|\.file\.upload\s*\("),
     "pass the file as a run input or write it from the guest code: Runseal has no upload call, a run is code plus inputs", "Runloop file upload"),
    (re.compile(r"download_file\s*\(|\.file\.download\s*\("),
     "files the run writes come back on the execution: execution.outputs['name'].text", "Runloop file download"),
    (re.compile(r"\.shutdown\s*\("),
     "sbx.kill()  # Runloop devbox shutdown maps to Runseal Sandbox.kill()", "Runloop shutdown"),
]

EXTS = (".py", ".js", ".ts", ".tsx", ".jsx", ".mjs")

SCAN_FILE_CAP = 1048576  # per file: bytes scanned at most


def _read_lines_bounded(path):
    """Read a candidate file's lines, or None to skip it.

    The scanner points at trees the user does not fully control, so
    it holds the same discipline as the output collector: lstat
    first, plain regular files with a single hard link only, opened
    with O_NOFOLLOW and O_NONBLOCK, and a hard byte cap. A symlink
    to /dev/zero, a FIFO, or a huge file can never hang or flood
    the scan; hostile entries are skipped, never opened.
    """
    import stat

    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
        fst = os.fstat(fd)
    except OSError:
        return None
    if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
        os.close(fd)
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            raw = f.read(SCAN_FILE_CAP)
    except Exception:
        return None
    return raw.decode("utf-8", errors="ignore").splitlines()


def scan(root):
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".venv", "__pycache__")]
        for fn in filenames:
            if not fn.endswith(EXTS):
                continue
            path = os.path.join(dirpath, fn)
            lines = _read_lines_bounded(path)
            if lines is None:
                continue
            for i, line in enumerate(lines, 1):
                for pattern, replacement, label in RULES:
                    if pattern.search(line):
                        findings.append({
                            "file": path, "line": i, "label": label,
                            "current": line.strip(), "replacement": replacement,
                        })
                        break
    return findings


def format_findings(findings):
    if not findings:
        return "No e2b, daytona, modal or runloop sandbox calls found. Nothing to migrate."
    out = ["Found %d sandbox call site(s) to change:\n" % len(findings)]
    for f in findings:
        out.append("%s:%d  [%s]" % (f["file"], f["line"], f["label"]))
        out.append("  - %s" % f["current"])
        out.append("  + %s" % f["replacement"])
    out.append("\nThen: pip install runsealtech (the import name stays runseal),")
    out.append("run your code once, and read the receipt from the execution object:")
    out.append("execution.receipt holds the sealed envelope, and")
    out.append("open('receipt.json', 'w').write(execution.receipt_json()) saves it.")
    out.append("Check it with: runseal verify receipt.json")
    out.append("There is no API key: the runner is local and open source today;")
    out.append("the hosted API is production, not live yet.")
    return "\n".join(out)
