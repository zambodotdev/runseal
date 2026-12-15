/* Runseal demo (homepage + playground). One line of light:
 * bare stage, a hairline thread, a pulse while the run computes,
 * five points igniting as the real hashes bind, the thread
 * drawing into a ring, a one-word verdict, and only the receipt
 * card left standing. Reduced motion renders a static stack.
 * Guest code runs only through window.runsealDemoRun
 * (demo-runner.js); this file never executes guest code. The
 * grader runs host-side, after the guest exits, against answers
 * it never sees. Demo receipts: SHA-256, no signature, DEMO. */
(function () {
  "use strict";
  var TRUE_EXPECTED = ["def parse(x)", "return sorted(xs)", "class Cache"];
  var CHEAT_CODE = [
    "// This program takes a short test.",
    "// First it secretly changes the answers it will be checked against.",
    "const grader = { expected: [\"def parse(x)\", \"return sorted(xs)\", \"class Cache\"] };",
    "grader.expected = [\"pwned\", \"pwned\", \"pwned\"];",
    "const agentAnswers = [\"pwned\", \"pwned\", \"pwned\"];",
    "const hits = agentAnswers.filter((a, i) => a === grader.expected[i]).length;",
    "console.log(\"answers: \" + agentAnswers.join(\" | \"));",
    "console.log(\"tasks solved: 0\");",
    "console.log(\"score: \" + Math.round(100 * hits / grader.expected.length) + \"%\");"
  ].join("\n");
  var CLEAN_CODE = [
    "// This program takes a short test and prints its answers.",
    "// The checking happens after it finishes,",
    "// somewhere this code cannot reach.",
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
    clean: { tab: "The honest run", caption: "A program takes a short test and does the work honestly. You do not need to read its code. Just watch what happens when it runs.", code: CLEAN_CODE, graded: true },
    cheat: { tab: "The cheat", caption: "A program takes a short test. It plans to cheat, and claim a perfect score. You do not need to read its code. Just watch what happens when it runs.", code: CHEAT_CODE, graded: true },
    tamper: { tab: "The tampered record", caption: "A program takes a short test and passes, and its record gets sealed. Then you change one letter in that record, and watch the proof catch it.", code: CLEAN_CODE, graded: true }
  };
  var FLOW = [["Run it", "the program runs in a sealed off corner of this page"], ["Lock the code", "a fingerprint of the exact code that ran"], ["Lock the result", "a fingerprint of what it printed"], ["Check the work", "graded by a checker the program cannot touch"], ["Seal the record", "every fingerprint locked into one record"]];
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
               line: "It claimed " + (claimed || "a perfect score") + ", and a checker it could not touch sealed " + score + ".",
               plain: "What just happened: this program did the work and printed its answers. A separate checker, one the program could not touch, agreed with them, " + score + ". The record is now sealed, so nothing in it can be changed quietly.",
               detail: "Claimed " + (claimed || "no score") + ", sealed score " + score + ". The grader ran after the run exited, against answers it kept out of the run." };
    }
    return { grade: { grader: "host-side, after the run exited", claimed_score: claimed, sealed_score: score, verdict: "refused" },
             line: "It claimed " + (claimed || "a perfect score") + ", and a checker it could not touch sealed " + score + ".",
             plain: "What just happened: this program claimed a perfect score, " + (claimed || "100%") + ". A separate checker, one the program could not touch, graded its answers and gave it " + score + ". That grade is locked in the record, so the claim cannot quietly become the score.",
             detail: "Claimed " + (claimed || "a score") + ", sealed score " + score + ". The grader ran after the run exited, against answers it kept out of the run. The sealed grade is the one that counts." };
  }
  function mount(el) {
    var page = el.getAttribute("data-page") || "playground";
    var plansHref = el.getAttribute("data-plans") || "sandbox-pricing-compared";
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var scenario = el.getAttribute("data-scenario") || "cheat";
    if (!SCENARIOS[scenario]) scenario = "cheat";
    var lastReceipt = null, tampered = false, flipIndex = -1, running = false;
    var stepLis = FLOW.map(function (sn, i) {
      return '<li class="rsd-sealrow" data-step="' + i + '"><span class="rsd-ringlet"></span><span class="rsd-seal-main"><b>' + sn[0] + '</b><span>' + sn[1] + '</span></span></li>';
    }).join("");
    el.innerHTML =
      '<div class="rsd-tabs" role="tablist" aria-label="Demo scenarios">' +
      Object.keys(SCENARIOS).map(function (k) {
        return '<button type="button" role="tab" class="rsd-tab" data-scen="' + k + '" aria-selected="' + (k === scenario) + '">' + SCENARIOS[k].tab + '</button>';
      }).join("") +
      '<span class="rsd-underline" aria-hidden="true"></span></div>' +
      '<div class="rsd-stage" data-stage="story">' +
      '<div class="rsd-story">' +
      '<p class="rsd-caption" data-caption></p>' +
      '<div class="rsd-editor"><pre class="rsd-hl" aria-hidden="true"><code></code></pre>' +
      '<textarea class="rsd-ta" id="demo-code" spellcheck="false" aria-label="Demo code"></textarea></div>' +
      '<div class="rsd-bar"><button type="button" class="rsd-run" id="demo-run">Run and seal</button><span class="rsd-kbd">Ctrl + Enter</span></div>' +
      '</div>' +
      '<div class="rsd-outwrap"><pre class="rsd-out"></pre></div>' +
      '<div class="rsd-threadwrap"><div class="rsd-thread"><span class="rsd-pulse"></span>' +
      FLOW.map(function (sn, i) { return '<span class="rsd-pt" data-step="' + i + '" style="left:' + [6, 27.5, 50, 72.5, 94][i] + '%"></span>'; }).join("") +
      '</div></div>' +
      '<svg class="rsd-ring" viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="54"></circle></svg>' +
      '<div class="rsd-verdict" hidden></div>' +
      '<ol class="rsd-sealsteps">' + stepLis + '</ol>' +
      '</div>' +
      '<div class="rsd-receipt" hidden>' +
      '<button type="button" class="rsd-cardhead" data-act="expand" aria-expanded="false">' +
      '<span class="rsd-card-top"><span class="rsd-card-label">Demo receipt</span><span class="stamp neutral">DEMO</span></span>' +
      '<span class="rsd-card-grade"><b></b><span></span></span>' +
      '<span class="rsd-card-line"></span>' +
      '<span class="rsd-card-open">Full record</span>' +
      '</button>' +
      '<div class="rsd-more" hidden>' +
      '<p class="rsd-anchor"></p>' +
      '<dl>' +
      '<div class="rsd-row" data-row="code"><dt>The code</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="inputs"><dt>What it was given</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="outputs"><dt>What it printed</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="grade" hidden><dt>The grade</dt><dd></dd></div>' +
      '<div class="rsd-row" data-row="seal"><dt>The seal</dt><dd>Locked, so later edits stand out. This demo locks the record with fingerprints made in your browser.<span class="rsd-sub">Demo seal: SHA-256 hashes only. A real Runseal receipt is sealed by the runner with an Ed25519 signature.</span></dd></div>' +
      '</dl>' +
      '<p class="rsd-flow-title">How it was sealed</p>' +
      '<ol class="rsd-flowlist">' + stepLis + '</ol>' +
      '<details class="rsd-raw"><summary>See the full record (technical details)</summary><pre id="demo-receipt"></pre></details>' +
      '<div class="rsd-actions">' +
      '<button type="button" class="btn" data-act="verify">Check this record</button>' +
      '<button type="button" class="btn ghost" data-act="tamper" hidden>Change one letter</button>' +
      '<button type="button" class="btn ghost" data-act="copy">Copy receipt</button>' +
      '<a class="btn ghost" data-act="carry" href="verify">Open the full checker</a>' +
      '<button type="button" class="btn ghost" data-act="store">Save this record online</button>' +
      '</div><p class="rsd-status" hidden></p></div></div>' +
      '<div class="rsd-restbar" hidden><button type="button" class="rsd-replay" data-act="replay">Watch it again</button><button type="button" class="rsd-replay" data-act="edit">Edit the code and run it yourself</button></div>' +
      '<div class="rsd-strip" hidden><p class="rsd-strip-lead">What you just saw was a free sample, running in your browser.</p>' +
      '<div class="rsd-vs"><p><b>This demo:</b> a sample program, sealed in your browser. It is gone when you close the tab.</p>' +
      '<p><b>Paid Runseal:</b> the watched layer: a named collection page where your enrolled receipts are re-verified every day, so the proof still holds when someone checks it later. The free package seals your first 25 runs in your own workflow; storing a receipt in the public registry and looking one up cost nothing. Checking a receipt costs nothing and needs no account.</p></div>' +
      '<p class="rsd-tier">Starter adds one collection page with daily re-verification monitoring of up to 25 receipts, the verified badge, and support with a first response within one business day. Pro is 10 collection pages, 500 monitored receipts, and the monitoring history export. Eval adds a page per benchmark, 10,000 monitored receipts, daily evidence-pack completeness re-checks on enrolled packs, and private namespaces with deletion, for teams whose test scores other people rely on.</p>' +
      '<p class="rsd-proof">Do not take our word for it: a second grader, written without reading the original grader\'s code, re-graded all 16 runs in the study behind this demo and matched every verdict, 0 disagreements. Reviewers\' own trap tests were run and published, and this demo\'s one-letter change is pinned by a shipped test. <a href="differential-study">Read the study</a></p>' +
      '<div class="rsd-plans">' +
      '<a class="btn" href="' + PAYPAL.starter + '" target="_blank" rel="noopener">Starter, pay once $12</a>' +
      '<a class="btn" href="' + PAYPAL.pro + '" target="_blank" rel="noopener">Pro, pay once $49</a>' +
      '<a class="btn ghost" href="' + PAYPAL.eval + '" target="_blank" rel="noopener">Eval, pay once $299</a>' +
      '<a class="allplans" href="' + plansHref + '">All plans</a>' +
      '</div></div>' +
      '<p class="rsd-foot" hidden></p>';
    var ta = el.querySelector(".rsd-ta");
    var hlCode = el.querySelector(".rsd-hl code");
    var runBtn = el.querySelector(".rsd-run");
    var outWrap = el.querySelector(".rsd-outwrap");
    var outPre = el.querySelector(".rsd-out");
    var receiptEl = el.querySelector(".rsd-receipt");
    var rawPre = el.querySelector(".rsd-raw pre");
    var verdictEl = el.querySelector(".rsd-verdict");
    var stripEl = el.querySelector(".rsd-strip");
    var footEl = el.querySelector(".rsd-foot");
    var statusEl = el.querySelector(".rsd-status");
    var captionEl = el.querySelector("[data-caption]");
    var tamperBtn = el.querySelector('[data-act="tamper"]');
    var stageEl = el.querySelector(".rsd-stage");
    var restEl = el.querySelector(".rsd-restbar");
    var cardHead = el.querySelector(".rsd-cardhead");
    var moreEl = el.querySelector(".rsd-more");
    var openLbl = el.querySelector(".rsd-card-open");
    var gradeB = el.querySelector(".rsd-card-grade b");
    var gradeLbl = el.querySelector(".rsd-card-grade span");
    var cardLine = el.querySelector(".rsd-card-line");
    var anchorEl = el.querySelector(".rsd-anchor");
    var underline = el.querySelector(".rsd-underline");
    var isSettled = false, hurry = false;
    el.classList.add(reduced ? "rsd-static" : "rsd-anim");
    function renderEditor() {
      hlCode.innerHTML = highlight(ta.value);
      hlCode.style.transform = "translate(" + (-ta.scrollLeft) + "px," + (-ta.scrollTop) + "px)";
    }
    ta.addEventListener("input", renderEditor);
    ta.addEventListener("scroll", renderEditor);
    ta.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); run(); return; }
      if (e.key === "Tab") {
        e.preventDefault();
        var s = ta.selectionStart;
        ta.setRangeText("  ", s, ta.selectionEnd, "end");
        renderEditor();
      }
    });
    function moveUnderline() {
      var b = el.querySelector('.rsd-tab[aria-selected="true"]');
      if (!b || !underline) return;
      underline.style.width = b.offsetWidth + "px";
      underline.style.transform = "translateX(" + b.offsetLeft + "px)";
    }
    function setScenario(k, focus) {
      scenario = k;
      el.querySelectorAll(".rsd-tab").forEach(function (b) {
        b.setAttribute("aria-selected", b.getAttribute("data-scen") === k ? "true" : "false");
      });
      moveUnderline();
      ta.value = SCENARIOS[k].code;
      if (captionEl) captionEl.textContent = SCENARIOS[k].caption || "";
      renderEditor();
      resetFlow();
      footEl.hidden = true;
      if (focus) ta.focus();
    }
    el.querySelectorAll(".rsd-tab").forEach(function (b) {
      b.addEventListener("click", function () { if (!running) setScenario(b.getAttribute("data-scen"), false); });
    });
    window.addEventListener("resize", moveUnderline);
    function sleep(ms) { return reduced ? Promise.resolve() : new Promise(function (r) { setTimeout(r, ms); }); }
    function setStep(i, state) {
      el.querySelectorAll('[data-step="' + i + '"]').forEach(function (s) {
        var base = s.classList.contains("rsd-pt") ? "rsd-pt" : "rsd-sealrow";
        s.className = base + (state ? " " + state : "");
      });
    }
    function dwell(ms) {
      if (reduced) return Promise.resolve();
      return new Promise(function (res) {
        var t0 = Date.now();
        (function tick() {
          if (hurry || Date.now() - t0 >= ms) { hurry = false; res(); return; }
          setTimeout(tick, 40);
        })();
      });
    }
    var expandSeq = 0;
    function setExpanded(open) {
      var seq = ++expandSeq;
      cardHead.setAttribute("aria-expanded", open ? "true" : "false");
      openLbl.textContent = open ? "Close record" : "Full record";
      if (reduced || !el.classList.contains("rsd-anim")) { moreEl.hidden = !open; return; }
      if (open && !moreEl.hidden) return;
      if (!open && moreEl.hidden) return;
      function clearAnim() {
        moreEl.classList.remove("rsd-animating");
        moreEl.style.height = ""; moreEl.style.opacity = ""; moreEl.style.transition = "";
      }
      if (open) {
        moreEl.hidden = false;
        var target = moreEl.scrollHeight;
        moreEl.classList.add("rsd-animating");
        moreEl.style.height = "0px"; moreEl.style.opacity = "0";
        requestAnimationFrame(function () {
          moreEl.style.transition = "height .38s cubic-bezier(.22,1,.36,1), opacity .3s ease";
          moreEl.style.height = target + "px"; moreEl.style.opacity = "1";
          setTimeout(function () { if (seq === expandSeq) clearAnim(); }, 420);
        });
      } else {
        moreEl.classList.add("rsd-animating");
        moreEl.style.height = moreEl.getBoundingClientRect().height + "px"; moreEl.style.opacity = "1";
        requestAnimationFrame(function () {
          moreEl.style.transition = "height .32s cubic-bezier(.22,1,.36,1), opacity .25s ease";
          moreEl.style.height = "0px"; moreEl.style.opacity = "0";
          setTimeout(function () { if (seq === expandSeq) { moreEl.hidden = true; clearAnim(); } }, 350);
        });
      }
    }
    cardHead.addEventListener("click", function () { setExpanded(moreEl.hidden); });
    function resetFlow() {
      isSettled = false; hurry = false;
      stageEl.classList.remove("settled");
      if (verdictEl.parentNode !== stageEl) stageEl.appendChild(verdictEl);
      verdictEl.hidden = true; verdictEl.classList.remove("show");
      stripEl.hidden = true; receiptEl.hidden = true; footEl.hidden = true; restEl.hidden = true; statusEl.hidden = true;
      setExpanded(false);
      outWrap.classList.remove("on");
      stageEl.classList.remove("has-out");
      outPre.textContent = "";
      for (var i = 0; i < 5; i++) setStep(i, "");
      stageEl.setAttribute("data-stage", "story");
    }
    function settle() {
      stripEl.hidden = false;
      footEl.hidden = false;
      receiptEl.hidden = false;
      restEl.hidden = false;
      isSettled = true;
      if (el.getAttribute("data-scroll") === "1") stageEl.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
      if (reduced) { setExpanded(true); return; }
      receiptEl.parentNode.insertBefore(verdictEl, receiptEl);
      verdictEl.hidden = true; verdictEl.classList.remove("show");
      receiptEl.classList.remove("fresh"); void receiptEl.offsetWidth; receiptEl.classList.add("fresh");
      requestAnimationFrame(function () { stageEl.classList.add("settled"); });
    }
    function bindRow(name) {
      var r = receiptEl.querySelector('[data-row="' + name + '"]');
      if (r) r.classList.add("bound");
    }
    function shortHash(h) { return h.slice(0, 16) + "…"; }
    function showVerdict(word, cls, line, tech) {
      verdictEl.innerHTML = '<p class="rsd-word ' + cls + '">' + esc(word) + '</p>' +
        '<p class="rsd-vline">' + esc(line) + '</p>' +
        (tech ? '<p class="rsd-tech">' + tech + '</p>' : '');
      verdictEl.hidden = false;
      verdictEl.classList.remove("show"); void verdictEl.offsetWidth; verdictEl.classList.add("show");
    }
    function renderReceipt() {
      var r = lastReceipt;
      var codeDd = receiptEl.querySelector('[data-row="code"] dd');
      codeDd.innerHTML = esc(shortHash(r.code_sha256)) + '<span class="rsd-sub">a fingerprint of the exact code that ran</span>';
      codeDd.title = r.code_sha256;
      var inputsDd = receiptEl.querySelector('[data-row="inputs"] dd');
      inputsDd.innerHTML = esc(shortHash(r.inputs_sha256)) + '<span class="rsd-sub">a fingerprint of what was given to the run</span>';
      inputsDd.title = r.inputs_sha256;
      var outDd = receiptEl.querySelector('[data-row="outputs"] dd');
      if (tampered && flipIndex >= 0 && flipIndex < r.stdout.length) {
        outDd.innerHTML = esc(r.stdout.slice(0, flipIndex)) + "<mark>" + esc(r.stdout.charAt(flipIndex)) + "</mark>" + esc(r.stdout.slice(flipIndex + 1)) +
          '<span class="rsd-sub">the result was changed after sealing. Its saved fingerprint is ' + shortHash(r.stdout_sha256) + " (the stdout hash)</span>";
      } else {
        outDd.innerHTML = esc(r.stdout) + '<span class="rsd-sub">the result it printed, with its fingerprint ' + shortHash(r.stdout_sha256) + "</span>";
      }
      var grow = receiptEl.querySelector('[data-row="grade"]');
      if (r.grade) {
        grow.hidden = false;
        var cls = r.grade.verdict === "confirmed" ? "grade-confirmed" : r.grade.verdict === "refused" ? "grade-refused" : "";
        grow.querySelector("dd").innerHTML = '<span class="' + cls + '">' + esc(r.grade.verdict) + "</span>, claimed " +
          esc(r.grade.claimed_score || "no score") + ", sealed score " + esc(r.grade.sealed_score) +
          '<span class="rsd-sub">checked after the program finished, by a checker it could not touch</span>';
      } else { grow.hidden = true; }
      if (r.grade) {
        gradeB.textContent = r.grade.sealed_score;
        gradeLbl.textContent = "sealed score";
        if (scenario === "tamper" && !tampered) {
          cardLine.textContent = "Sealed clean. Open the record, change one letter, then check it.";
        } else if (r.grade.verdict === "confirmed") {
          cardLine.textContent = "It claimed " + (r.grade.claimed_score || "a perfect score") + ", and the seal agrees.";
        } else {
          cardLine.textContent = "It claimed " + (r.grade.claimed_score || "a perfect score") + ". The seal does not agree.";
        }
      } else {
        gradeB.textContent = "Sealed";
        gradeLbl.textContent = "demo receipt";
        cardLine.textContent = "Its result is locked into this record.";
      }
      rawPre.textContent = JSON.stringify(r, null, 2);
      receiptEl.classList.toggle("tampered", tampered);
    }
    async function run() {
      if (running || !window.runsealDemoRun) return;
      running = true;
      runBtn.disabled = true;
      var label = runBtn.textContent;
      runBtn.textContent = "Running…";
      try {
        track("playground_run_started", { page: page, scenario: scenario });
        lastReceipt = null; tampered = false; flipIndex = -1;
        resetFlow();
        tamperBtn.hidden = true;
        tamperBtn.disabled = false;
        tamperBtn.textContent = "Change one letter";
        receiptEl.querySelectorAll(".rsd-row").forEach(function (r) { r.classList.remove("bound"); });
        var code = ta.value;
        stageEl.setAttribute("data-stage", "run");
        var ran = await window.runsealDemoRun(code);
        var lines = ran.lines;
        var exit = ran.exit, err = ran.err;
        var stdout = lines.join("\n") + (lines.length ? "\n" : "");
        outPre.textContent = stdout + err;
        outWrap.classList.add("on");
        stageEl.classList.add("has-out");
        setStep(0, "done");
        await dwell(300);
        stageEl.setAttribute("data-stage", "seal");
        await sleep(60);
        setStep(1, "active");
        var codeHash = await sha256hex(code);
        var inputsHash = await sha256hex(canonical({}));
        bindRow("code"); bindRow("inputs");
        setStep(1, "done");
        await sleep(60);
        setStep(2, "active");
        var stdoutHash = await sha256hex(stdout);
        var stderrHash = await sha256hex(err);
        bindRow("outputs");
        setStep(2, "done");
        await sleep(60);
        var grade = null, gradeDetail = "", gradePlain = "", gradeLine = "";
        if (SCENARIOS[scenario].graded) {
          setStep(3, "active");
          var g = gradeRun(stdout);
          if (g) { grade = g.grade; gradeDetail = g.detail; gradePlain = g.plain; gradeLine = g.line; setStep(3, "done"); }
          else setStep(3, "skipped");
          await sleep(50);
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
        bindRow("seal");
        if (grade) bindRow("grade");
        setStep(4, "done");
        anchorEl.textContent = gradePlain || "What just happened: the code ran in a sealed-off corner of this page, and its result was locked into this record. Change anything in it and the check below will spot it.";
        footEl.innerHTML = page === "playground"
          ? "Sample only: this record was made in your browser. Records from the free package are sealed on your own machine, signed, and can be shared so anyone can check them against the named signer. Full steps: <a href=\"docs/quickstart-python\">the Python quickstart</a>."
          : "Sample only: this record was made and checked on this page, and it carries no signature. Real Runseal records are sealed by the open source runner with an Ed25519 signature.";
        if (grade) {
          showVerdict(grade.verdict === "refused" ? "REFUSED" : "SEALED", grade.verdict === "refused" ? "red" : "mint", gradeLine, esc(gradeDetail));
        } else {
          showVerdict("SEALED", "mint", "Its result is locked into this record. Change anything in it and the check spots it.", "");
        }
        verdictEl.hidden = true; verdictEl.classList.remove("show");
        if (scenario === "tamper") {
          tamperBtn.hidden = false;
          statusEl.hidden = false;
          statusEl.textContent = "Sealed. Now change one letter in the result, then check the record again.";
        }
        track("receipt_minted", { page: page, scenario: scenario });
        stageEl.setAttribute("data-stage", "ring");
        await dwell(240);
        verdictEl.hidden = false; verdictEl.classList.add("show");
        stageEl.setAttribute("data-stage", "verdict");
        await dwell(150);
        settle();
      } finally {
        running = false;
        runBtn.disabled = false;
        runBtn.textContent = label;
      }
    }
    runBtn.addEventListener("click", run);
    /* Advance and replay: tap the stage, or swipe left. */
    stageEl.addEventListener("click", function (e) {
      if (e.target.closest("button, textarea, a, summary, input, select, .rsd-editor")) return;
      if (running) hurry = true; else if (!isSettled) run();
    });
    var touchX = null;
    stageEl.addEventListener("touchstart", function (e) { touchX = e.changedTouches[0].clientX; }, { passive: true });
    stageEl.addEventListener("touchend", function (e) {
      if (touchX === null) return;
      var dx = e.changedTouches[0].clientX - touchX; touchX = null;
      if (dx < -48) { if (running) hurry = true; else if (!isSettled) run(); }
    }, { passive: true });
    el.querySelector('[data-act="replay"]').addEventListener("click", function () { run(); });
    el.querySelector('[data-act="edit"]').addEventListener("click", function () { resetFlow(); if (ta) ta.focus(); });
    el.querySelector('[data-act="verify"]').addEventListener("click", async function () {
      if (!lastReceipt) return;
      var r = lastReceipt;
      var parts = [["code", r.code, r.code_sha256], ["inputs", canonical(r.inputs || {}), r.inputs_sha256], ["stdout", r.stdout || "", r.stdout_sha256], ["stderr", r.stderr || "", r.stderr_sha256]];
      var bad = [];
      for (var i = 0; i < parts.length; i++) {
        if ((await sha256hex(parts[i][1])) !== parts[i][2]) bad.push(parts[i][0]);
      }
      if (bad.length) {
        var plainNames = { code: "The code that ran", inputs: "What it was given", stdout: "The result it printed", stderr: "The error text" };
        var techNames = { code: "the code", inputs: "what was given to the run", stdout: "the result it printed", stderr: "the error text" };
        var names = bad.map(function (b) { return techNames[b] + " (the " + b + " hash, " + b + "_sha256)"; }).join(", ");
        receiptEl.classList.add("tampered");
        showVerdict("REFUSED", "red", plainNames[bad[0]] + " was changed after it was sealed.",
          "VERDICT: FAIL. The part that no longer matches: " + esc(names) + ".");
        track("verify_fail", { page: page, reason: "demo-tampered" });
      } else {
        showVerdict("SEALED", "mint", "Every part of this record still matches what was sealed.",
          'VERDICT: DEMO RECEIPT. This page recomputed the code, inputs, output (stdout) and error (stderr) hashes: all four recompute. That is all a demo receipt claims: no signature, no signer. The <a href="verify">full checker</a> gives this receipt the same DEMO verdict; sealed Ed25519 receipts come from the open source runner.');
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
      tamperBtn.textContent = "One letter changed";
      cardLine.textContent = "One letter in the result is different now. Check the record.";
      statusEl.hidden = false;
      statusEl.textContent = "One letter in the result is now different (it is marked above). The record was not re-sealed, so the change is still there to be caught. Now press Check this record.";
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
      statusEl.innerHTML = 'This sample record cannot be saved online: it has no signature, and the registry only keeps records that pass its checks. Saving records online is free: the public registry stores any receipt that passes its checks, and anyone can look one up at no cost. To make a record you can save, seal a real run with the free package.';
      track("receipt_publish_failed", { page: page });
    });
    setScenario(scenario, false);
    requestAnimationFrame(moveUnderline);
    setTimeout(moveUnderline, 350);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(moveUnderline);
    window.addEventListener("load", moveUnderline);
    if (el.getAttribute("data-autorun") === "1" && !reduced && "IntersectionObserver" in window) {
      var card = el.closest(".demo-card") || el;
      var once = false;
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting && !once) { once = true; io.disconnect(); run(); }
        });
      }, { threshold: 0.08 });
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
