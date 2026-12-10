// Sandboxed browser-demo runner (security audit 2026-12-08;
// worker execution 2026-12-10).
//
// Demo code used to run via new Function in the page's own realm,
// where code a visitor pasted could read and rewrite the page's
// DOM, storage and cookies, and call the network as this origin.
// It now runs inside a sandboxed iframe with an opaque origin
// (sandbox="allow-scripts", no allow-same-origin) whose document
// carries a Content-Security-Policy of default-src 'none', so demo
// code cannot reach the page, its storage, or the network. The
// frame returns only console lines, an exit code and an error
// string. A run that does not answer within the limit is torn
// down and reported as stopped.
//
// Guest code itself runs in a Web Worker created inside that
// frame, from a Blob (the frame CSP adds worker-src blob: for
// exactly this; default-src 'none' is unchanged and still governs
// every network load, including loads attempted from the worker).
// A worker has no DOM at all, and it runs on its own thread, so a
// busy-loop program can no longer freeze the tab: the frame's
// relay thread stays responsive, its watchdog terminates the
// worker at the limit, and the parent page limit below stays as
// the backstop that tears the whole frame down.
(function () {
  var LIMIT_MS = 5000;
  var frame = null, ready = null, seq = 0, pending = null;
  var WORKER_SRC =
    "self.addEventListener(\"message\", function (e) {" +
    "  var d = e.data; if (!d || d.type !== \"runseal-worker-run\") return;" +
    "  var lines = [];" +
    "  var fakeConsole = { log: function () { lines.push([].map.call(arguments, String).join(\" \")); } };" +
    "  var exit = 0, err = \"\";" +
    "  try { new Function(\"console\", d.code)(fakeConsole); } catch (ex) { exit = 1; err = String(ex); }" +
    "  self.postMessage({ type: \"runseal-worker-result\", id: d.id, lines: lines, exit: exit, err: err });" +
    "});";
  var SRCDOC =
    "<!DOCTYPE html><meta http-equiv=\"Content-Security-Policy\" " +
    "content=\"default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval'; worker-src blob:\">" +
    "<script>" +
    "var WORKER_SRC = " + JSON.stringify(WORKER_SRC) + ";" +
    "var worker = null, workerUrl = null, cur = null;" +
    "function endWorker() {" +
    "  if (worker) { try { worker.terminate(); } catch (e) {} worker = null; }" +
    "  if (workerUrl) { try { URL.revokeObjectURL(workerUrl); } catch (e) {} workerUrl = null; }" +
    "}" +
    "function reply(id, lines, exit, err) {" +
    "  parent.postMessage({ type: \"runseal-demo-result\", id: id, lines: lines, exit: exit, err: err }, \"*\");" +
    "}" +
    "window.addEventListener(\"message\", function (e) {" +
    "  var d = e.data; if (!d || d.type !== \"runseal-demo-run\") return;" +
    "  if (cur) { clearTimeout(cur.timer); cur = null; }" +
    "  endWorker();" +
    "  var id = d.id;" +
    "  var timer = setTimeout(function () {" +
    "    if (cur && cur.id === id) {" +
    "      cur = null; endWorker();" +
    "      reply(id, [], 1, \"runseal demo: stopped after 5 s (browser demo limit)\");" +
    "    }" +
    "  }, 4990);" +
    "  cur = { id: id, timer: timer };" +
    "  try {" +
    "    workerUrl = URL.createObjectURL(new Blob([WORKER_SRC], { type: \"text/javascript\" }));" +
    "    worker = new Worker(workerUrl);" +
    "  } catch (ex) {" +
    "    clearTimeout(timer); cur = null; endWorker();" +
    "    reply(id, [], 1, String(ex));" +
    "    return;" +
    "  }" +
    "  worker.onmessage = function (m) {" +
    "    var r = m.data;" +
    "    if (!r || r.type !== \"runseal-worker-result\" || !cur || r.id !== id) return;" +
    "    clearTimeout(timer); cur = null;" +
    "    var lines = [];" +
    "    if (Array.isArray(r.lines)) { for (var i = 0; i < r.lines.length; i++) lines.push(String(r.lines[i])); }" +
    "    var exit = r.exit === 1 ? 1 : 0;" +
    "    var err = typeof r.err === \"string\" ? r.err : String(r.err);" +
    "    endWorker();" +
    "    reply(id, lines, exit, err);" +
    "  };" +
    "  worker.onerror = function () {" +
    "    if (!cur || cur.id !== id) return;" +
    "    clearTimeout(timer); cur = null; endWorker();" +
    "    reply(id, [], 1, \"runseal demo: worker failed to start\");" +
    "  };" +
    "  worker.postMessage({ type: \"runseal-worker-run\", id: id, code: d.code });" +
    "});</" + "script>";
  function ensureFrame() {
    if (frame) return ready;
    frame = document.createElement("iframe");
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("aria-hidden", "true");
    frame.style.display = "none";
    ready = new Promise(function (resolve) {
      frame.addEventListener("load", function () { resolve(); });
    });
    frame.srcdoc = SRCDOC;
    document.body.appendChild(frame);
    return ready;
  }
  function dropFrame() {
    if (frame) frame.remove();
    frame = null; ready = null;
  }
  window.addEventListener("message", function (e) {
    if (!frame || e.source !== frame.contentWindow) return;
    var d = e.data;
    if (!d || d.type !== "runseal-demo-result" || !pending || d.id !== pending.id) return;
    var p = pending; pending = null; p.resolve(d);
  });
  window.runsealDemoRun = function (code) {
    return ensureFrame().then(function () {
      return new Promise(function (resolve) {
        var id = ++seq;
        var timer = setTimeout(function () {
          if (pending && pending.id === id) {
            pending = null;
            dropFrame();
            resolve({ lines: [], exit: 1, err: "runseal demo: stopped after 5 s (browser demo limit)" });
          }
        }, LIMIT_MS);
        pending = {
          id: id,
          resolve: function (d) { clearTimeout(timer); resolve(d); }
        };
        frame.contentWindow.postMessage({ type: "runseal-demo-run", id: id, code: code }, "*");
      });
    });
  };
})();
