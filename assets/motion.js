/* Runseal motion layer. Vanilla, transforms and opacity only.
   Reduced motion: everything in here is inert. Reveals run once,
   parallax pauses when the hero is off screen. */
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
      el.style.transitionDelay = Math.min(idx, 5) * 60 + "ms";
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
})();
