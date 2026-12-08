// Sandboxed browser-demo runner (security audit 2026-12-08).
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
(function () {
  var LIMIT_MS = 5000;
  var frame = null, ready = null, seq = 0, pending = null;
  var SRCDOC =
    "<!DOCTYPE html><meta http-equiv=\"Content-Security-Policy\" " +
    "content=\"default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval'\">" +
    "<script>window.addEventListener(\"message\", function (e) {" +
    "  var d = e.data; if (!d || d.type !== \"runseal-demo-run\") return;" +
    "  var lines = [];" +
    "  var fakeConsole = { log: function () { lines.push([].map.call(arguments, String).join(\" \")); } };" +
    "  var exit = 0, err = \"\";" +
    "  try { new Function(\"console\", d.code)(fakeConsole); } catch (ex) { exit = 1; err = String(ex); }" +
    "  parent.postMessage({ type: \"runseal-demo-result\", id: d.id, lines: lines, exit: exit, err: err }, \"*\");" +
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
