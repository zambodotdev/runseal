/* Runseal code copy buttons. Vanilla, no dependencies.
   Adds a small COPY button to every static code block (pre) so a
   builder can take a snippet without hand-selecting it. Runs under
   reduced motion too: this is function, not motion. */
(function () {
  function textOf(pre) {
    var clone = pre.cloneNode(true);
    var btns = clone.querySelectorAll(".copy-btn");
    for (var i = 0; i < btns.length; i++) btns[i].remove();
    return (clone.innerText || clone.textContent || "").replace(/\s+$/, "") + "\n";
  }
  function done(b) {
    b.textContent = "COPIED";
    b.classList.add("ok");
    setTimeout(function () { b.textContent = "COPY"; b.classList.remove("ok"); }, 1400);
  }
  function add(pre) {
    if (pre.querySelector(".copy-btn")) return;
    var b = document.createElement("button");
    b.type = "button";
    b.className = "copy-btn";
    b.textContent = "COPY";
    b.setAttribute("aria-label", "Copy this code block");
    b.addEventListener("click", function () {
      var text = textOf(pre);
      function ok() {
        done(b);
        if (typeof gtag === "function") {
          try { gtag("event", "code_copy", { page: location.pathname }); } catch (e) {}
        }
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(ok, function () { fallback(); });
      } else { fallback(); }
      function fallback() {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed"; ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        // COPIED shows only when the copy command reports success;
        // it used to run unconditionally, claiming a copy that
        // never happened when both clipboard paths failed.
        var copied = false;
        try { copied = document.execCommand("copy"); } catch (e) {}
        ta.remove();
        if (copied) { ok(); return; }
        b.textContent = "NOT COPIED";
        setTimeout(function () { b.textContent = "COPY"; }, 1400);
      }
    });
    pre.appendChild(b);
  }
  function run() {
    var pres = document.querySelectorAll("pre");
    for (var i = 0; i < pres.length; i++) add(pres[i]);
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", run);
  } else { run(); }
})();
