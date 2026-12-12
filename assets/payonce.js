/* Runseal one-tap checkout for one-time purchases.
 *
 * Every pay-once button on the site used to be a PayPal Payment
 * Link (paypal.com/ncp/payment/...): one tap took the buyer off
 * the page to paypal.com. This module keeps the buyer here. It
 * intercepts clicks on the five canon payment-link URLs, opens an
 * on-page overlay, and renders PayPal Smart Buttons inside it
 * (client-side createOrder / capture through the JS SDK). The
 * stack is wallet-first, built from dedicated per-funding-source
 * Buttons instances in a fixed order: Apple Pay, Google Pay,
 * card, then PayPal, Pay Later and Venmo. Each instance renders
 * only when the SDK finds the buyer eligible for that source, so
 * an ineligible wallet simply leaves no button and the rest of
 * the stack is unchanged. The buyer pays without leaving the
 * page, and lands on the confirmation page with the item in the
 * URL.
 *
 * The link itself is never removed: it stays as the failure path.
 * With JavaScript off, the link works exactly as before. If the
 * SDK cannot load or render, the overlay offers the same link as
 * the classic checkout page. No click is ever dead.
 *
 * Amounts are fixed in the table below, keyed by the link URL the
 * buyer actually clicked (on the pricing page the Pro pay-once
 * link swaps between the monthly and annual URLs with the billing
 * toggle, so the item always follows the price on the label).
 * The values match PAYMENTS.md and the registry orders endpoint's
 * server table exactly. Nothing in this file accepts an amount
 * from a caller, a page, or a URL parameter.
 *
 * SDK source: pages load a capture-intent SDK under the
 * paypalOnce namespace for this module, with the buttons and
 * funding-eligibility components. The load deliberately carries
 * NO enable-funding parameter: on 2026-12-12 the live SDK
 * endpoint answered the enable-funding=applepay,googlepay,card
 * load with HTTP 400 and PayPal's own validation error
 * ("Invalid query value for enable-funding: googlepay"), so the
 * script threw before defining the namespace and no button ever
 * rendered on a real device, while the stubbed harness (which
 * never validates the query string) passed every check. The
 * same URL without enable-funding returns the full SDK, and
 * each per-source Buttons instance gates itself through
 * isEligible(), so the parameter bought nothing. One page (the
 * verdict page) already loads a capture-intent SDK as the
 * global paypal object; its script tag for this module carries
 * data-paypal-global="1" to opt into that instance. The
 * subscription SDK instance (vault / intent=subscription) is
 * never used here.
 *
 * Failure states are kept strictly separate. If the buttons
 * cannot load or none renders, the overlay says exactly that
 * (nothing was charged or attempted) and promotes the classic
 * checkout link to the primary action. The "did not go through"
 * line is reserved for a payment attempt that actually errored
 * after a button rendered.
 */
(function () {
  "use strict";

  var ITEMS = {
    "https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL": {
      key: "starter_once", name: "Runseal Starter",
      desc: "Runseal Starter: one month", value: "12.00",
      line: "One payment of $12 buys one month of Starter. Nothing auto-renews and no subscription starts."
    },
    "https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W": {
      key: "pro_once", name: "Runseal Pro",
      desc: "Runseal Pro: one month", value: "49.00",
      line: "One payment of $49 buys one month of Pro. Nothing auto-renews and no subscription starts."
    },
    "https://www.paypal.com/ncp/payment/P9N6VEX8KR43L": {
      key: "pro_annual_once", name: "Runseal Pro",
      desc: "Runseal Pro: one year", value: "490.00",
      line: "One payment of $490 buys one year of Pro. Nothing auto-renews and no subscription starts."
    },
    "https://www.paypal.com/ncp/payment/AVPS8TSRA83Q4": {
      key: "eval_once", name: "Runseal Eval",
      desc: "Runseal Eval: one month", value: "299.00",
      line: "One payment of $299 buys one month of Eval. Nothing auto-renews and no subscription starts."
    },
    "https://www.paypal.com/ncp/payment/67W2R6KSJZFLW": {
      key: "verdict", name: "Runseal Cheat-Corpus Verdict",
      desc: "Runseal Cheat-Corpus Verdict", value: "49.00",
      line: "One payment of $49 buys one sealed verdict run: your grader against the 12-cheat corpus."
    }
  };
  var SUCCESS_URL = "https://runseal.tech/checkout-success";

  var allowGlobal = false;
  var selfTag = document.currentScript;
  if (selfTag && selfTag.getAttribute("data-paypal-global") === "1") allowGlobal = true;

  function sdk() {
    if (window.paypalOnce && window.paypalOnce.Buttons) return window.paypalOnce;
    if (allowGlobal && window.paypal && window.paypal.Buttons) return window.paypal;
    return null;
  }

  var CSS = [
    ".po-scrim{position:fixed;inset:0;z-index:200;background:rgba(5,10,15,.68);display:flex;align-items:flex-start;justify-content:center;overflow-y:auto;padding:28px 16px 40px;box-sizing:border-box}",
    ".po-scrim[hidden]{display:none}",
    ".po-panel{position:relative;width:100%;max-width:432px;box-sizing:border-box;background:var(--panel,#21303F);color:var(--body,#C7D5CE);border:1px solid var(--line,#2E4356);border-radius:16px;padding:26px 24px 22px;box-shadow:0 24px 70px rgba(0,0,0,.5);margin:auto 0}",
    ".po-title{font-family:var(--disp,inherit);font-size:22px;font-weight:600;color:var(--txt,#F4FAF6);margin:0 44px 6px 0;letter-spacing:-.02em}",
    ".po-line{font-size:14.5px;line-height:1.55;margin:0 0 4px}",
    ".po-sub{font-size:13px;color:var(--mut,#8FA8A0);margin:0 0 16px}",
    ".po-x{position:absolute;top:10px;right:10px;width:40px;height:40px;border:0;border-radius:10px;background:transparent;color:var(--mut,#8FA8A0);font-size:24px;line-height:1;cursor:pointer}",
    ".po-x:hover{color:var(--txt,#F4FAF6);background:rgba(255,255,255,.06)}",
    ".po-btns{min-height:52px}",
    ".po-slot:empty{display:none}",
    ".po-slot + .po-slot{margin-top:8px}",
    ".po-wait{font-size:13.5px;color:var(--mut,#8FA8A0);margin:6px 0 0}",
    ".po-err{font-size:13.5px;line-height:1.55;margin:12px 0 0;color:var(--txt,#F4FAF6)}",
    ".po-loaderr{font-size:13.5px;line-height:1.55;margin:12px 0 0;color:var(--txt,#F4FAF6)}",
    ".po-classic{display:block;text-align:center;background:var(--acc,#3EF2B2);color:#0B1520;font-weight:600;font-size:15px;line-height:1.3;padding:13px 16px;border-radius:10px;text-decoration:none;margin-top:12px}",
    ".po-fb{font-size:13px;color:var(--mut,#8FA8A0);margin:16px 0 0;border-top:1px solid var(--line2,#26384A);padding-top:13px}",
    ".po-fb a,.po-err a{color:var(--acc,#3EF2B2)}",
    ".po-notnow{display:block;margin:14px auto 0;background:none;border:0;color:var(--mut,#8FA8A0);font-size:13.5px;cursor:pointer;padding:6px 10px}",
    ".po-notnow:hover{color:var(--txt,#F4FAF6)}",
    "body.po-lock{overflow:hidden}",
    "@media (prefers-reduced-motion: no-preference){.po-panel{animation:po-in .18s ease-out}}",
    "@keyframes po-in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}"
  ].join("\n");

  var scrim = null, titleEl = null, lineEl = null, btnsEl = null,
      waitEl = null, errEl = null, loadErrEl = null, fbLink = null,
      errLink = null, classicLink = null,
      closeBtn = null, notNowBtn = null, buttonsInsts = [],
      lastFocus = null, waitTimer = null, watchTimer = null,
      anyRenderedNow = false;

  function closeAllButtons() {
    for (var i = 0; i < buttonsInsts.length; i++) {
      var b = buttonsInsts[i];
      if (b && b.close) { try { b.close(); } catch (e) {} }
    }
    buttonsInsts = [];
  }

  function build() {
    var st = document.createElement("style");
    st.id = "payonce-style";
    st.textContent = CSS;
    document.head.appendChild(st);

    scrim = document.createElement("div");
    scrim.className = "po-scrim";
    scrim.hidden = true;
    scrim.innerHTML =
      '<div class="po-panel" role="dialog" aria-modal="true" aria-labelledby="po-title">' +
      '<button type="button" class="po-x" aria-label="Close checkout">&times;</button>' +
      '<h3 class="po-title" id="po-title"></h3>' +
      '<p class="po-line"></p>' +
      '<p class="po-sub">Checkout stays on this page, handled by PayPal.</p>' +
      '<div class="po-btns"></div>' +
      '<p class="po-wait">Loading the secure PayPal buttons.</p>' +
      '<p class="po-err" hidden>That payment did not go through, and nothing was charged. You can try again here, or use the <a class="po-alt" target="_blank" rel="noopener">classic PayPal checkout page</a>.</p>' +
      '<p class="po-loaderr" hidden>The payment buttons could not load here. Nothing was charged or attempted.<a class="po-classic" target="_blank" rel="noopener">Open the classic PayPal checkout page</a></p>' +
      '<p class="po-fb">Buttons not appearing? Open the <a class="po-alt" target="_blank" rel="noopener">classic PayPal checkout page</a> instead.</p>' +
      '<button type="button" class="po-notnow">Not now</button>' +
      "</div>";
    document.body.appendChild(scrim);
    titleEl = scrim.querySelector(".po-title");
    lineEl = scrim.querySelector(".po-line");
    btnsEl = scrim.querySelector(".po-btns");
    waitEl = scrim.querySelector(".po-wait");
    errEl = scrim.querySelector(".po-err");
    loadErrEl = scrim.querySelector(".po-loaderr");
    fbLink = scrim.querySelector(".po-fb .po-alt");
    errLink = scrim.querySelector(".po-err .po-alt");
    classicLink = scrim.querySelector(".po-loaderr .po-classic");
    closeBtn = scrim.querySelector(".po-x");
    closeBtn.addEventListener("click", closeOverlay);
    notNowBtn = scrim.querySelector(".po-notnow");
    notNowBtn.addEventListener("click", closeOverlay);
    scrim.addEventListener("click", function (e) { if (e.target === scrim) closeOverlay(); });
    document.addEventListener("keydown", function (e) {
      if (!scrim || scrim.hidden) return;
      if (e.key === "Escape") { closeOverlay(); return; }
      if (e.key !== "Tab") return;
      var panel = scrim.querySelector(".po-panel");
      var f = panel.querySelectorAll('a[href], button:not([disabled]), iframe, [tabindex]:not([tabindex="-1"])');
      var vis = [];
      for (var i = 0; i < f.length; i++) {
        var elx = f[i];
        if (elx.offsetParent !== null || elx === document.activeElement) vis.push(elx);
      }
      if (!vis.length) return;
      var first = vis[0], last = vis[vis.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    });
  }

  // Payment-attempt error: shown only after a rendered button's
  // attempt actually errored. Never used for a load failure.
  function showError() {
    if (waitEl) waitEl.hidden = true;
    if (loadErrEl) loadErrEl.hidden = true;
    if (errEl) errEl.hidden = false;
  }

  // Load failure: the SDK never arrived, or no funding source
  // rendered. Nothing was charged or attempted in this state,
  // and the copy says exactly that; the classic checkout link
  // becomes the primary action.
  function showLoadError() {
    if (anyRenderedNow) return;
    if (waitEl) waitEl.hidden = true;
    if (errEl) errEl.hidden = true;
    if (loadErrEl) loadErrEl.hidden = false;
  }

  // A button rendered: the wait is over, any load-failure state
  // is withdrawn, and the watchdog stands down.
  function noteRendered() {
    anyRenderedNow = true;
    if (watchTimer) { clearTimeout(watchTimer); watchTimer = null; }
    if (waitEl) waitEl.hidden = true;
    if (loadErrEl) loadErrEl.hidden = true;
  }

  // The wallet-first stack, in render order. Apple Pay and
  // Google Pay lead because Brennan ordered the wallets and the
  // card as the main buttons (2026-12-12); the PayPal sources
  // follow. Every entry is a dedicated Buttons instance for one
  // funding source, per PayPal's standalone-buttons pattern: the
  // instance renders only when button.isEligible() says the SDK
  // found the buyer eligible for that source, so a wallet that
  // cannot run on this device or browser leaves no trace and the
  // rest of the stack is exactly as before.
  var STACK = ["APPLEPAY", "GOOGLEPAY", "CARD", "PAYPAL", "PAYLATER", "VENMO"];

  function fundingValue(S, name) {
    if (S.FUNDING && S.FUNDING[name]) return S.FUNDING[name];
    return name.toLowerCase();
  }

  function buttonStyle(name) {
    var st = { shape: "rect", height: 48 };
    if (name === "PAYPAL") { st.color = "gold"; st.label = "paypal"; }
    if (name === "PAYLATER") { st.color = "gold"; }
    return st;
  }

  function renderButtons(item) {
    var S = sdk();
    if (!S) {
      var tries = 0;
      clearInterval(waitTimer);
      waitTimer = setInterval(function () {
        tries += 1;
        var s2 = sdk();
        if (s2) { clearInterval(waitTimer); renderButtons(item); }
        else if (tries >= 40) { clearInterval(waitTimer); showLoadError(); }
      }, 150);
      return;
    }
    var pending = 0, anyRendered = false, allSettled = false, started = 0;
    function settle() {
      // Only once every instance has been constructed AND every
      // render has finished: pending returns to zero between
      // instances while the loop is still constructing the rest,
      // and settling there would call the outcome before the
      // later sources were even tried.
      if (allSettled || started < STACK.length || pending > 0) return;
      allSettled = true;
      if (anyRendered) { noteRendered(); }
      else showLoadError();
    }
    STACK.forEach(function (name) {
      started += 1;
      var slot = document.createElement("div");
      slot.className = "po-slot";
      slot.setAttribute("data-po-slot", name.toLowerCase());
      btnsEl.appendChild(slot);
      pending += 1;
      var finished = false;
      function finish(ok) {
        if (finished) return;
        finished = true;
        if (!ok && slot.parentNode) slot.parentNode.removeChild(slot);
        pending -= 1;
        settle();
      }
      var inst = null;
      try {
        inst = S.Buttons({
          fundingSource: fundingValue(S, name),
          style: buttonStyle(name),
          // The wallet funding sources run their sheet through
          // the same order contract as every other source: the
          // SDK calls createOrder when the buyer taps, presents
          // the wallet sheet against that order, and calls
          // onApprove once the buyer authorizes in the sheet.
          // Same payload, same capture, same success route.
          createOrder: function (data, actions) {
            return actions.order.create({
              purchase_units: [{
                description: item.desc,
                custom_id: item.key,
                amount: { currency_code: "USD", value: item.value }
              }],
              application_context: { shipping_preference: "NO_SHIPPING", user_action: "PAY_NOW" }
            });
          },
          onApprove: function (data, actions) {
            return actions.order.capture().then(function () {
              window.location.href = SUCCESS_URL + "?item=" + item.key;
            }).catch(function () { showError(); });
          },
          onCancel: function () { closeOverlay(); },
          onError: function () { if (inst && inst.__poRendered) showError(); }
        });
      } catch (err) {
        finish(false);
        return;
      }
      buttonsInsts.push(inst);
      var eligible = true;
      if (typeof inst.isEligible === "function") {
        try { eligible = !!inst.isEligible(); } catch (e) { eligible = true; }
      }
      if (!eligible) { finish(false); return; }
      var p = null;
      try { p = inst.render(slot); } catch (e) { finish(false); return; }
      if (p && p.then) {
        p.then(function () {
          inst.__poRendered = true;
          anyRendered = true;
          noteRendered();
          finish(true);
        }, function () { finish(false); });
      } else {
        inst.__poRendered = true;
        anyRendered = true;
        noteRendered();
        finish(true);
      }
    });
  }

  function openOverlay(item, href) {
    if (!scrim) build();
    closeAllButtons();
    clearInterval(waitTimer);
    if (watchTimer) { clearTimeout(watchTimer); watchTimer = null; }
    anyRenderedNow = false;
    btnsEl.innerHTML = "";
    errEl.hidden = true;
    loadErrEl.hidden = true;
    waitEl.hidden = false;
    titleEl.textContent = item.name;
    lineEl.textContent = item.line;
    fbLink.href = href;
    errLink.href = href;
    classicLink.href = href;
    lastFocus = document.activeElement;
    scrim.hidden = false;
    document.body.classList.add("po-lock");
    if (closeBtn) closeBtn.focus();
    renderButtons(item);
    // Watchdog: if no button has rendered about six seconds
    // after the overlay opened (slow or hung SDK, renders that
    // never settle), stop waiting and promote the classic
    // checkout to the primary action.
    watchTimer = setTimeout(function () {
      watchTimer = null;
      if (!scrim.hidden) showLoadError();
    }, 6000);
  }

  function closeOverlay() {
    if (!scrim) return;
    clearInterval(waitTimer);
    if (watchTimer) { clearTimeout(watchTimer); watchTimer = null; }
    scrim.hidden = true;
    document.body.classList.remove("po-lock");
    closeAllButtons();
    if (lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (e) {} }
  }

  document.addEventListener("click", function (e) {
    if (e.defaultPrevented) return;
    if (typeof e.button === "number" && e.button !== 0) return;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    var t = e.target;
    var a = t && t.closest ? t.closest("a[href]") : null;
    if (!a) return;
    var item = ITEMS[a.href];
    if (!item) return;
    e.preventDefault();
    openOverlay(item, a.href);
  });
})();
