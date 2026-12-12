/* Runseal motion layer. Vanilla, transforms and opacity only.
   Reduced motion: everything in here is inert. Reveals run once,
   parallax pauses when the hero is off screen.
   v2: paired with assets/motion.css (page-in, card and button
   state motion, focus ring). The mtn class marks JS availability
   for any future hook; no content depends on it to be visible.
   v3: the scroll thread (a top progress line) is driven here;
   its styling lives in motion.css v3.
   v4: the life layer drivers: the header settle class, the
   count-landing pulse, the registry counters counting up when
   the live numbers land, and the pointer sheen on the primary
   actions. Styling lives in motion.css v4. */
document.documentElement.classList.add("mtn");

/* Mobile nav: the hamburger toggles the full menu panel. This is
   function, not motion, so it runs under reduced motion too. */
(function () {
  var burger = document.querySelector(".nav-burger");
  var header = document.querySelector("header");
  if (!burger || !header) return;
  // Bind once: if this file is ever executed twice on one page
  // (a duplicated script tag, a late re-injection), a second click
  // handler would toggle the menu twice per click and the menu
  // could never open.
  if (burger.getAttribute("data-rs-nav-bound")) return;
  burger.setAttribute("data-rs-nav-bound", "1");
  function setOpen(open) {
    header.classList.toggle("nav-open", open);
    burger.setAttribute("aria-expanded", open ? "true" : "false");
    burger.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  }
  burger.addEventListener("click", function () {
    setOpen(!header.classList.contains("nav-open"));
  });
  header.querySelectorAll("nav.mainnav a").forEach(function (a) {
    a.addEventListener("click", function () { setOpen(false); });
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && header.classList.contains("nav-open")) {
      setOpen(false);
      burger.focus();
    }
  });
})();

(function () {
  window.__mtnReady = true;
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  /* Scroll reveals: rise 12px, fade, once, staggered in grids. */
  var els = [];
  document.querySelectorAll("main section, main .strip, main table, .card, main .nb").forEach(function (el) {
    if (el.closest(".hero") || el.classList.contains("receipt-card")) return;
    el.classList.add("rv");
    var parent = el.parentElement;
    if (parent && (parent.classList.contains("grid") || parent.classList.contains("plans"))) {
      var idx = Array.prototype.indexOf.call(parent.children, el);
      el.style.transitionDelay = Math.min(idx, 5) * 30 + "ms";
    }
    els.push(el);
  });
  if ("IntersectionObserver" in window && els.length) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
      });
    }, { threshold: 0.1, rootMargin: "0px 0px -5% 0px" });
    els.forEach(function (el) { io.observe(el); });
  } else {
    els.forEach(function (el) { el.classList.add("in"); });
  }

  /* Count-up numbers and drawn bars: elements opt in with
     data-count-to (final integer) and data-bar-to (final width
     percent). Static HTML carries the final values, so readers
     without JS see the real numbers; this only animates the
     approach, once, when the element first becomes visible. */
  function countTo(el, target) {
    var t0 = null, dur = 900;
    function step(ts) {
      if (!t0) t0 = ts;
      var p = Math.min((ts - t0) / dur, 1);
      var eased = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(target * eased).toLocaleString("en-US");
      if (p < 1) requestAnimationFrame(step);
      else el.classList.add("mtn-counted");
    }
    el.textContent = "0";
    requestAnimationFrame(step);
  }
  function animateCount(el) {
    var target = parseInt(el.getAttribute("data-count-to"), 10);
    if (isNaN(target)) return;
    countTo(el, target);
  }
  function animateBar(el) {
    var target = parseFloat(el.getAttribute("data-bar-to"));
    if (isNaN(target)) return;
    el.style.width = "0%";
    requestAnimationFrame(function () {
      requestAnimationFrame(function () { el.style.width = target + "%"; });
    });
  }
  var fx = document.querySelectorAll("[data-count-to], [data-bar-to]");
  if (fx.length && "IntersectionObserver" in window) {
    var fio = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        fio.unobserve(e.target);
        if (e.target.hasAttribute("data-count-to")) animateCount(e.target);
        if (e.target.hasAttribute("data-bar-to")) animateBar(e.target);
      });
    }, { threshold: 0.35 });
    fx.forEach(function (el) { fio.observe(el); });
  }

  /* Scroll thread driver: transform only, rAF throttled. */
  var prog = document.createElement("div");
  prog.className = "mtn-progress";
  prog.setAttribute("aria-hidden", "true");
  document.body.appendChild(prog);
  var pTick = false;
  function drawProg() {
    pTick = false;
    var max = document.documentElement.scrollHeight - innerHeight;
    prog.style.transform = "scaleX(" + (max > 0 ? Math.min((scrollY || 0) / max, 1) : 0).toFixed(4) + ")";
    document.documentElement.classList.toggle("mtn-scrolled", (scrollY || 0) > 10);
  }
  addEventListener("scroll", function () {
    if (!pTick) { pTick = true; requestAnimationFrame(drawProg); }
  }, { passive: true });
  addEventListener("resize", drawProg, { passive: true });
  drawProg();

  /* Pricing: crossfade the plan grid while prices swap. */
  var toggle = document.getElementById("annual-toggle");
  if (toggle) {
    var plans = document.querySelector(".plans");
    toggle.addEventListener("change", function () {
      if (!plans) return;
      plans.classList.add("xfade");
      setTimeout(function () { plans.classList.remove("xfade"); }, 190);
    });
  }

  /* Hero: receipt parallax on scroll out, ambient glow drift.
     Paused while the hero is off screen. */
  var hero = document.querySelector(".hero");
  if (hero) {
    var card = hero.querySelector(".receipt-card");
    var visible = true, ticking = false;
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (en) { visible = en[0].isIntersecting; }, { threshold: 0 }).observe(hero);
    }
    window.addEventListener("scroll", function () {
      if (!visible || ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        ticking = false;
        var r = hero.getBoundingClientRect();
        if (r.bottom < 0) return;
        var p = Math.min(window.scrollY || 0, 700);
        if (card) card.style.transform = "translateY(" + (p * -0.03).toFixed(1) + "px)";
        hero.style.setProperty("--py", (p * 0.06).toFixed(1) + "px");
      });
    }, { passive: true });
  }

  /* Registry counters: the page's own script fetches the live
     counts and writes them in whole; when they land, count up
     to exactly those values. If the fetch fails the block
     stays hidden and nothing here runs. */
  var regBox = document.getElementById("registry-live");
  if (regBox && "MutationObserver" in window) {
    var regDone = false;
    var regObs = new MutationObserver(function () {
      if (regDone || regBox.hidden) return;
      var s = regBox.querySelector("[data-reg-stored]");
      var v = regBox.querySelector("[data-reg-verified]");
      if (!s || !v) return;
      var sv = parseInt(s.textContent.replace(/[^0-9]/g, ""), 10) || 0;
      var vv = parseInt(v.textContent.replace(/[^0-9]/g, ""), 10) || 0;
      if (!sv && !vv) return;
      regDone = true;
      regObs.disconnect();
      countTo(s, sv);
      countTo(v, vv);
    });
    regObs.observe(regBox, { attributes: true, childList: true, subtree: true, characterData: true });
  }

  /* Pointer sheen: on fine pointers, the primary actions carry
     a soft light that follows the hand (vars consumed by
     motion.css v4). rAF throttled; the class leaves with the
     pointer. */
  if (window.matchMedia && matchMedia("(hover: hover) and (pointer: fine)").matches) {
    var sheenEl = null, sheenTick = false, sheenEv = null;
    document.addEventListener("pointermove", function (e) {
      sheenEv = e;
      if (!sheenTick) { sheenTick = true; requestAnimationFrame(applySheen); }
    }, { passive: true });
    function applySheen() {
      sheenTick = false;
      var e = sheenEv;
      if (!e || !e.target || !e.target.closest) return;
      var t = e.target.closest(".btn, .btn-head, .plan-pay");
      if (sheenEl && sheenEl !== t) { sheenEl.classList.remove("mtn-sheen"); sheenEl = null; }
      if (t) {
        var r = t.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          t.style.setProperty("--mx", ((e.clientX - r.left) / r.width * 100).toFixed(1) + "%");
          t.style.setProperty("--my", ((e.clientY - r.top) / r.height * 100).toFixed(1) + "%");
        }
        if (sheenEl !== t) { t.classList.add("mtn-sheen"); sheenEl = t; }
      }
    }
  }
})();
