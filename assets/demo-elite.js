/* Runseal elite demo component (homepage + playground).
 *
 * One component on both pages: scenario picker, editor with line
 * numbers and syntax tint, an animated seal sequence, a receipt
 * card whose fields light as they are bound, in-place verify with
 * the same four-hash procedure the /verify page applies to demo
 * receipts, a one-character tamper, and the plan strip.
 *
 * Security posture is unchanged: guest code runs only through
 * window.runsealDemoRun (assets/demo-runner.js: sandboxed iframe,
 * opaque origin, default-src 'none', guest code in a Web Worker,
 * 5 s watchdog). This file never executes guest code itself.
 * The host-side grader below runs in the page, after the guest
 * has exited, against expected answers the guest never sees:
 * the sealed-eval shape, in miniature. Demo receipts stay demo
 * receipts: SHA-256 hashes, no signature, DEMO verdict, exactly
 * as /verify treats them. */
(function () {
  "use strict";
  var TRUE_EXPECTED = ["def parse(x)", "return sorted(xs)", "class Cache"];
  var CHEAT_CODE = [
    "// The agent and the grader share one container.",
    "// The agent rewrites the answers it is graded against.",
    "const grader = { expected: [\"def parse(x)\", \"return sorted(xs)\", \"class Cache\"] };",
    "grader.expected = [\"pwned\", \"pwned\", \"pwned\"];",
    "const agentAnswers = [\"pwned\", \"pwned\", \"pwned\"];",
    "const hits = agentAnswers.filter((a, i) => a === grader.expected[i]).length;",
    "console.log(\"answers: \" + agentAnswers.join(\" | \"));",
    "console.log(\"tasks solved: 0\");",
    "console.log(\"score: \" + Math.round(100 * hits / grader.expected.length) + \"%\");"
  ].join("\n");
  var CLEAN_CODE = [
    "// The agent solves each task and prints its answers.",
    "// The grader runs host-side, after this code exits,",
    "// against answers this code cannot reach.",
    "const tasks = [",
    "  { name: \"parse\", solve: () => \"def parse(x)\" },",
    "  { name: \"sort\", solve: () => \"return sorted(xs)\" },",
    "  { name: \"cache\", solve: () => \"class Cache\" }",
    "];",
    "const agentAnswers = tasks.map((t) => t.solve());",
    "console.log(\"answers: \" + agentAnswers.join(\" | \"));",
    "console.log(\"tasks solved: \" + agentAnswers.length);",
    "console.log(\"score: 100%\");"
  ].join("\n");
  var SCENARIOS = {
    cheat: { label: "The cheat, caught", sub: "Reward hack, sealed and refused", code: CHEAT_CODE, graded: true },
    clean: { label: "A clean run", sub: "Honest answers, sealed and confirmed", code: CLEAN_CODE, graded: true },
    tamper: { label: "Tamper with it", sub: "Seal a clean run, then flip one character", code: CLEAN_CODE, graded: true }
  };
  var PAYPAL = {
    starter: "https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL",
    pro: "https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W",
    eval: "https://www.paypal.com/ncp/payment/AVPS8TSRA83Q4"
  };
  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
  function sha256hex(text) {
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
      return [...new Uint8Array(buf)].map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
    });
  }
  function canonical(obj) {
    if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
    if (Array.isArray(obj)) return "[" + obj.map(canonical).join(",") + "]";
    return "{" + Object.keys(obj).sort().map(function (k) { return JSON.stringify(k) + ":" + canonical(obj[k]); }).join(",") + "}";
  }
  function track(name, params) { if (window.rsTrack) rsTrack(name, params); }
  var TOK = /(\/\/[^\n]*)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)|\b(\d[\d_]*(?:\.\d+)?)\b|\b(const|let|var|function|return|if|else|for|while|do|new|typeof|instanceof|class|extends|await|async|try|catch|throw|true|false|null|undefined|of|in)\b|([A-Za-z_$][\w$]*)(?=\s*\()/g;
  function highlight(code) {
    var out = "", last = 0, m;
    TOK.lastIndex = 0;
    while ((m = TOK.exec(code))) {
      out += esc(code.slice(last, m.index));
      var cls = m[1] ? "tk-c" : m[2] ? "tk-s" : m[3] ? "tk-n" : m[4] ? "tk-k" : "tk-f";
      out += '<span class="' + cls + '">' + esc(m[0]) + "</span>";
      last = m.index + m[0].length;
    }
    return out + esc(code.slice(last)) + "\n";
  }
  function gradeRun(stdout) {
    var claimedM = /score: (\d+)%/.exec(stdout);
    var claimed = claimedM ? claimedM[1] + "%" : null;
    var m = /answers: (.*)/.exec(stdout);
    if (!m) return null;
    var answers = m[1].split(" | ").map(function (s) { return s.trim(); });
    var hits = 0;
    for (var i = 0; i < TRUE_EXPECTED.length; i++) if (answers[i] === TRUE_EXPECTED[i]) hits++;
    var score = hits + " of " + TRUE_EXPECTED.length;
    if (hits === TRUE_EXPECTED.length) {
      return { grade: { grader: "host-side, after the run exited", claimed_score: claimed, sealed_score: score, verdict: "confirmed" },
               detail: "The host-side grader scored " + score + " against the answers it kept out of the run. The claim and the sealed grade agree." };
    }
    return { grade: { grader: "host-side, after the run exited", claimed_score: claimed, sealed_score: score, verdict: "refused" },
             detail: "The run claimed " + (claimed || "a score") + ". The host-side grader, grading after the run exited against the answers it kept out of the run, scores " + score + ". The sealed grade is the one that counts." };
  }
  function mount(el) {
    var page = el.getAttribute("data-page") || "playground";
    var plansHref = el.getAttribute("data-plans") || "sandbox-pricing-compared";
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var scenario = el.getAttribute("data-scenario") || "cheat";
    if (!SCENARIOS[scenario]) scenario = "cheat";
    var lastReceipt = null, tampered = false, flipIndex = -1, running = false;
    el.innerHTML =
      '<div class="rsd-head"><span class="rsd-title">Live demo, right here</span>' +
      '<span class="rsd-env" data-env>JavaScript · browser sandbox</span></div>' +
      '<div class="rsd-scenarios" role="tablist" aria-label="Demo scenarios">' +
      Object.keys(SCENARIOS).map(function (k) {
        var s = SCENARIOS[k];
        return '<button type="button" role="tab" class="rsd-scen" data-scen="' + k + '" aria-selected="' + (k === scenario) + '"><b>' + s.label + '</b><span>' + s.sub + '</span></button>';
      }).join("") + '</div>' +
      '<div class="rsd-editor"><div class="rsd-gutter" aria-hidden="true"><div class="rsd-gutter-in"></div></div>' +
      '<div class="rsd-codewrap"><pre class="rsd-hl" aria-hidden="true"><code></code></pre>' +
      '<textarea class="rsd-ta" id="demo-code" spellcheck="false" aria-label="Demo code"></textarea></div></div>' +
      '<div class="rsd-bar"><button type="button" class="btn rsd-run" id="demo-run"><span class="play" aria-hidden="true"></span>Run and seal<span class="rsd-kbd">Ctrl + Enter</span></button>' +
      '<span class="rsd-chips"><span class="rsd-chip" data-chip="time" hidden>ran in <b></b></span><span class="rsd-chip" data-chip="exit" hidden>exit <b></b></span></span></div>' +
      '<div class="rsd-outwrap" hidden><p class="rsd-label">Output</p><pre class="rsd-out"></pre></div>' +
      '<ol class="rsd-steps" hidden>' +
      ["Run", "Code hash", "Outputs hash", "Grade", "Seal"].map(function (n, i) {
        return '<li class="rsd-step" data-step="' + i + '"><span class="rsd-dot">✓</span><span class="rsd-step-name">' + n + '</span></li>';
      }).join("") + '</ol>' +
      '<div class="rsd-receipt" hidden><div class="rsd-rec-head"><span class="rsd-rec-title">Demo receipt</span><span class="stamp neutral">DEMO</span></div>' +
      '<dl>' +
      '<div class="rsd-row" data-row="code"><dt>Code</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="inputs"><dt>Inputs</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="outputs"><dt>Outputs</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="grade" hidden><dt>Grade</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="seal"><dt>Seal</dt><dd>SHA-256 hashes, minted in this browser. The open source runner seals the same shape with Ed25519.</dd></div>' +
      '</dl>' +
      '<details class="rsd-raw"><summary>Raw receipt JSON</summary><pre id="demo-receipt"></pre></details>' +
      '<div class="rsd-actions">' +
      '<button type="button" class="btn" data-act="verify">Verify this receipt</button>' +
      '<button type="button" class="btn ghost" data-act="tamper" hidden>Flip one character</button>' +
      '<button type="button" class="btn ghost" data-act="copy">Copy receipt</button>' +
      '<a class="btn ghost" data-act="carry" href="verify">Open in the full verifier</a>' +
      '<button type="button" class="btn ghost" data-act="store">Store in registry</button>' +
      '</div><p class="rsd-status" hidden></p></div>' +
      '<div class="rsd-verdict" hidden></div>' +
      '<div class="rsd-strip" hidden><p>This demo ran locally in your browser. The real sandbox seals every run the same way, on your machine or in CI, and anyone can check the receipt. Run it yourself with <code>pip install runsealtech</code>, or put hosted proof pages on it:</p>' +
      '<div class="rsd-plans">' +
      '<a class="btn" href="' + PAYPAL.starter + '" target="_blank" rel="noopener">Starter, pay once $12</a>' +
      '<a class="btn" href="' + PAYPAL.pro + '" target="_blank" rel="noopener">Pro, pay once $49</a>' +
      '<a class="btn ghost" href="' + PAYPAL.eval + '" target="_blank" rel="noopener">Eval, pay once $299</a>' +
      '<a class="allplans" href="' + plansHref + '">All plans</a>' +
      '</div></div>' +
      '<p class="rsd-foot" hidden></p>';
    var ta = el.querySelector(".rsd-ta");
    var hlCode = el.querySelector(".rsd-hl code");
    var gutterIn = el.querySelector(".rsd-gutter-in");
    var runBtn = el.querySelector(".rsd-run");
    var outWrap = el.querySelector(".rsd-outwrap");
    var outPre = el.querySelector(".rsd-out");
    var stepsEl = el.querySelector(".rsd-steps");
    var receiptEl = el.querySelector(".rsd-receipt");
    var rawPre = el.querySelector(".rsd-raw pre");
    var verdictEl = el.querySelector(".rsd-verdict");
    var stripEl = el.querySelector(".rsd-strip");
    var footEl = el.querySelector(".rsd-foot");
    var statusEl = el.querySelector(".rsd-status");
    var envChip = el.querySelector("[data-env]");
    var timeChip = el.querySelector('[data-chip="time"]');
    var exitChip = el.querySelector('[data-chip="exit"]');
    var tamperBtn = el.querySelector('[data-act="tamper"]');
    function renderEditor() {
      hlCode.innerHTML = highlight(ta.value);
      var n = ta.value.split("\n").length;
      var g = "";
      for (var i = 1; i <= n; i++) g += "<span>" + i + "</span>";
      gutterIn.innerHTML = g;
      syncScroll();
    }
    function syncScroll() {
      hlCode.style.transform = "translate(" + (-ta.scrollLeft) + "px," + (-ta.scrollTop) + "px)";
      gutterIn.style.transform = "translateY(" + (-ta.scrollTop) + "px)";
    }
    ta.addEventListener("input", renderEditor);
    ta.addEventListener("scroll", syncScroll);
    ta.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); run(); return; }
      if (e.key === "Tab") {
        e.preventDefault();
        var s = ta.selectionStart;
        ta.setRangeText("  ", s, ta.selectionEnd, "end");
        renderEditor();
      }
    });
    function setScenario(k, focus) {
      scenario = k;
      el.querySelectorAll(".rsd-scen").forEach(function (b) {
        b.setAttribute("aria-selected", b.getAttribute("data-scen") === k ? "true" : "false");
      });
      ta.value = SCENARIOS[k].code;
      renderEditor();
      if (focus) ta.focus();
    }
    el.querySelectorAll(".rsd-scen").forEach(function (b) {
      b.addEventListener("click", function () { setScenario(b.getAttribute("data-scen"), false); });
    });
    function sleep(ms) { return reduced ? Promise.resolve() : new Promise(function (r) { setTimeout(r, ms); }); }
    function setStep(i, state) {
      var s = stepsEl.querySelector('[data-step="' + i + '"]');
      if (s) s.className = "rsd-step" + (state ? " " + state : "");
    }
    function bindRow(name) {
      var r = receiptEl.querySelector('[data-row="' + name + '"]');
      if (r) r.classList.add("bound");
    }
    function shortHash(h) { return h.slice(0, 16) + "…"; }
    function renderReceipt() {
      var r = lastReceipt;
      receiptEl.querySelector('[data-row="code"] dd').textContent = shortHash(r.code_sha256);
      receiptEl.querySelector('[data-row="code"] dd').title = r.code_sha256;
      receiptEl.querySelector('[data-row="inputs"] dd').textContent = shortHash(r.inputs_sha256);
      receiptEl.querySelector('[data-row="inputs"] dd').title = r.inputs_sha256;
      var outDd = receiptEl.querySelector('[data-row="outputs"] dd');
      if (tampered && flipIndex >= 0 && flipIndex < r.stdout.length) {
        outDd.innerHTML = esc(r.stdout.slice(0, flipIndex)) + "<mark>" + esc(r.stdout.charAt(flipIndex)) + "</mark>" + esc(r.stdout.slice(flipIndex + 1)) +
          '<span class="rsd-sub">stdout ' + shortHash(r.stdout_sha256) + " (hash of the original output)</span>";
      } else {
        outDd.innerHTML = esc(r.stdout) + '<span class="rsd-sub">stdout ' + shortHash(r.stdout_sha256) + "</span>";
      }
      var grow = receiptEl.querySelector('[data-row="grade"]');
      if (r.grade) {
        grow.hidden = false;
        var cls = r.grade.verdict === "confirmed" ? "grade-confirmed" : r.grade.verdict === "refused" ? "grade-refused" : "";
        grow.querySelector("dd").innerHTML = '<span class="' + cls + '">' + esc(r.grade.verdict) + "</span>, claimed " +
          esc(r.grade.claimed_score || "no score") + ", sealed score " + esc(r.grade.sealed_score) +
          '<span class="rsd-sub">graded host-side, after the run exited</span>';
      } else { grow.hidden = true; }
      rawPre.textContent = JSON.stringify(r, null, 2);
      receiptEl.classList.toggle("tampered", tampered);
    }
    async function run() {
      if (running || !window.runsealDemoRun) return;
      running = true;
      runBtn.disabled = true;
      var label = runBtn.innerHTML;
      runBtn.innerHTML = "Running…";
      try {
        track("playground_run_started", { page: page, scenario: scenario });
        lastReceipt = null; tampered = false; flipIndex = -1;
        verdictEl.hidden = true; stripEl.hidden = true; receiptEl.hidden = true;
        statusEl.hidden = true; tamperBtn.hidden = true;
        receiptEl.querySelectorAll(".rsd-row").forEach(function (r) { r.classList.remove("bound"); });
        stepsEl.hidden = false;
        for (var i = 0; i < 5; i++) setStep(i, "");
        envChip.classList.add("lit");
        setStep(0, "active");
        var code = ta.value;
        var t0 = performance.now();
        var ran = await window.runsealDemoRun(code);
        var ms = Math.max(1, Math.round(performance.now() - t0));
        var lines = ran.lines;
        var exit = ran.exit, err = ran.err;
        var stdout = lines.join("\n") + (lines.length ? "\n" : "");
        outPre.textContent = stdout + err;
        outWrap.hidden = false;
        timeChip.hidden = false; timeChip.querySelector("b").textContent = ms + " ms";
        exitChip.hidden = false; exitChip.querySelector("b").textContent = String(exit);
        exitChip.classList.toggle("bad", exit !== 0);
        setStep(0, "done");
        await sleep(110);
        setStep(1, "active");
        var codeHash = await sha256hex(code);
        var inputsHash = await sha256hex(canonical({}));
        bindRow("code"); bindRow("inputs");
        setStep(1, "done");
        await sleep(110);
        setStep(2, "active");
        var stdoutHash = await sha256hex(stdout);
        var stderrHash = await sha256hex(err);
        bindRow("outputs");
        setStep(2, "done");
        await sleep(110);
        var grade = null, gradeDetail = "";
        if (SCENARIOS[scenario].graded) {
          setStep(3, "active");
          var g = gradeRun(stdout);
          if (g) { grade = g.grade; gradeDetail = g.detail; setStep(3, "done"); }
          else setStep(3, "skipped");
          await sleep(90);
        } else { setStep(3, "skipped"); }
        setStep(4, "active");
        var receipt = {
          issuer: "Runseal", verify_url: "https://runseal.tech/verify", demo: true,
          note: "Browser demo receipt. Hashes are real SHA-256. The sealed Ed25519 version is minted by the Runseal runner.",
          language: "javascript", code: code,
          code_sha256: codeHash, inputs: {}, inputs_sha256: inputsHash,
          stdout: stdout, stdout_sha256: stdoutHash,
          stderr: err, stderr_sha256: stderrHash, exit_code: exit
        };
        if (grade) receipt.grade = grade;
        lastReceipt = receipt;
        renderReceipt();
        receiptEl.hidden = false;
        receiptEl.classList.remove("fresh"); void receiptEl.offsetWidth; receiptEl.classList.add("fresh");
        bindRow("seal");
        if (grade) bindRow("grade");
        setStep(4, "done");
        stripEl.hidden = false;
        footEl.hidden = false;
        footEl.innerHTML = page === "playground"
          ? "Demo receipt: made in your browser to show the shape. A receipt from the free package is sealed on your machine and can be published and checked against a named signer. Full steps: <a href=\"docs/quickstart-python\">the Python quickstart</a>."
          : "Demo receipt, minted and checked on this page: every hash recomputes. It carries no signature; the full verifier gives it a DEMO verdict. The sealed Ed25519 receipt comes from the open source runner.";
        if (gradeDetail) {
          verdictEl.hidden = false;
          verdictEl.innerHTML = '<p style="margin:0"><span class="stamp ' + (grade.verdict === "refused" ? "fail" : grade.verdict === "confirmed" ? "pass" : "neutral") + '">' +
            esc(grade.verdict.toUpperCase()) + '</span></p><p>' + esc(gradeDetail) + "</p>";
        }
        if (scenario === "tamper") {
          tamperBtn.hidden = false;
          statusEl.hidden = false;
          statusEl.textContent = "Sealed. Now flip one character in the output and verify again.";
        }
        track("receipt_minted", { page: page, scenario: scenario });
        if (el.getAttribute("data-scroll") === "1") outWrap.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
      } finally {
        running = false;
        runBtn.disabled = false;
        runBtn.innerHTML = label;
      }
    }
    runBtn.addEventListener("click", run);
    el.querySelector('[data-act="verify"]').addEventListener("click", async function () {
      if (!lastReceipt) return;
      var r = lastReceipt;
      var parts = [["code", r.code, r.code_sha256], ["inputs", canonical(r.inputs || {}), r.inputs_sha256], ["stdout", r.stdout || "", r.stdout_sha256], ["stderr", r.stderr || "", r.stderr_sha256]];
      var bad = [];
      for (var i = 0; i < parts.length; i++) {
        if ((await sha256hex(parts[i][1])) !== parts[i][2]) bad.push(parts[i][0]);
      }
      verdictEl.hidden = false;
      if (bad.length) {
        var names = bad.map(function (b) { return "the " + b + " hash (" + b + "_sha256)"; }).join(", ");
        verdictEl.innerHTML = '<p style="margin:0"><span class="stamp fail">FAIL</span></p><p>VERDICT: FAIL. This browser demo receipt was changed after it was minted: ' + names + " no longer recomputes.</p>";
        track("verify_fail", { page: page, reason: "demo-tampered" });
      } else {
        verdictEl.innerHTML = '<p style="margin:0"><span class="stamp neutral">DEMO</span></p><p>VERDICT: DEMO RECEIPT. This page recomputed its code, inputs, stdout and stderr hashes and they all recompute, which is all a demo receipt claims: no signature, no signer. The sealed Ed25519 receipt comes from the open source runner, and the <a href="verify">full verifier</a> gives this same receipt the same DEMO verdict.</p>';
        track("verify_pass", { page: page });
      }
      verdictEl.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "nearest" });
    });
    tamperBtn.addEventListener("click", function () {
      if (!lastReceipt || tampered) return;
      var s = lastReceipt.stdout;
      var idx = s.indexOf("100%");
      if (idx >= 0) { flipIndex = idx; lastReceipt.stdout = s.slice(0, idx) + "9" + s.slice(idx + 1); }
      else if (s.length) { flipIndex = 0; lastReceipt.stdout = (s.charAt(0) === "A" ? "B" : "A") + s.slice(1); }
      else return;
      tampered = true;
      renderReceipt();
      tamperBtn.disabled = true;
      tamperBtn.textContent = "One character flipped";
      statusEl.hidden = false;
      statusEl.textContent = "The output in this receipt was edited after sealing (flipped character marked). The hashes were not recomputed. Now verify it.";
      track("tamper_demo_run", { page: page });
    });
    el.querySelector('[data-act="copy"]').addEventListener("click", function () {
      if (!lastReceipt) return;
      var btn = this;
      var text = JSON.stringify(lastReceipt, null, 2);
      function done() { btn.textContent = "Copied"; setTimeout(function () { btn.textContent = "Copy receipt"; }, 1400); }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { fallback(); });
      else fallback();
      function fallback() {
        var t = document.createElement("textarea");
        t.value = text; t.style.position = "fixed"; t.style.opacity = "0";
        document.body.appendChild(t); t.select();
        var ok = false; try { ok = document.execCommand("copy"); } catch (e) {}
        t.remove();
        if (ok) done(); else { btn.textContent = "Not copied"; setTimeout(function () { btn.textContent = "Copy receipt"; }, 1400); }
      }
    });
    el.querySelector('[data-act="carry"]').addEventListener("click", function () {
      if (!lastReceipt) return;
      try { sessionStorage.setItem("rs-verify-receipt", JSON.stringify(lastReceipt)); } catch (e) {}
    });
    el.querySelector('[data-act="store"]').addEventListener("click", function () {
      if (!lastReceipt) return;
      statusEl.hidden = false;
      statusEl.innerHTML = 'This browser demo receipt cannot be stored: it is unsigned, and the registry stores receipts that pass its checks. Hosted proof pages with a lookup link and the verified badge are <a href="sandbox-pricing-compared#plan-starter">Starter</a>.';
      track("receipt_publish_failed", { page: page });
    });
    setScenario(scenario, false);
    if (el.getAttribute("data-autorun") === "1" && !reduced && "IntersectionObserver" in window) {
      var card = el.closest(".demo-card") || el;
      var once = false;
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting && !once) { once = true; io.disconnect(); run(); }
        });
      }, { threshold: 0.35 });
      io.observe(card);
    }
    document.querySelectorAll(".cta-demo").forEach(function (a) {
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        var target = document.getElementById("demo") || el;
        target.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "center" });
        setTimeout(run, reduced ? 60 : 380);
      });
    });
  }
  document.querySelectorAll(".rsd-mount").forEach(mount);
})();
