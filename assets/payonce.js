/* Runseal one-tap checkout for one-time purchases.
 *
 * Every pay-once button on the site used to be a PayPal Payment
 * Link (paypal.com/ncp/payment/...): one tap took the buyer off
 * the page to paypal.com. This module keeps the buyer here. It
 * intercepts clicks on the five canon payment-link URLs, opens an
 * on-page overlay, and renders PayPal Smart Buttons inside it
 * (client-side createOrder / capture through the JS SDK). The
 * buyer picks PayPal, Venmo, Pay Later, Apple Pay, Google Pay or
 * a card in the button stack, pays without leaving the page, and
 * lands on the confirmation page with the item in the URL.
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
 * paypalOnce namespace for this module. One page (the verdict
 * page) already loads a capture-intent SDK as the global paypal
 * object; its script tag for this module carries
 * data-paypal-global="1" to opt into that instance. The
 * subscription SDK instance (vault / intent=subscription) is
 * never used here.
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
    ".po-wait{font-size:13.5px;color:var(--mut,#8FA8A0);margin:6px 0 0}",
    ".po-err{font-size:13.5px;line-height:1.55;margin:12px 0 0;color:var(--txt,#F4FAF6)}",
    ".po-fb{font-size:13px;color:var(--mut,#8FA8A0);margin:16px 0 0;border-top:1px solid var(--line2,#26384A);padding-top:13px}",
    ".po-fb a,.po-err a{color:var(--acc,#3EF2B2)}",
    ".po-notnow{display:block;margin:14px auto 0;background:none;border:0;color:var(--mut,#8FA8A0);font-size:13.5px;cursor:pointer;padding:6px 10px}",
    ".po-notnow:hover{color:var(--txt,#F4FAF6)}",
    "body.po-lock{overflow:hidden}",
    "@media (prefers-reduced-motion: no-preference){.po-panel{animation:po-in .18s ease-out}}",
    "@keyframes po-in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}"
  ].join("\n");

  var scrim = null, titleEl = null, lineEl = null, btnsEl = null,
      waitEl = null, errEl = null, fbLink = null, errLink = null,
      closeBtn = null, notNowBtn = null, buttonsInst = null,
      lastFocus = null, waitTimer = null;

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
      '<p class="po-fb">Buttons not appearing? Open the <a class="po-alt" target="_blank" rel="noopener">classic PayPal checkout page</a> instead.</p>' +
      '<button type="button" class="po-notnow">Not now</button>' +
      "</div>";
    document.body.appendChild(scrim);
    titleEl = scrim.querySelector(".po-title");
    lineEl = scrim.querySelector(".po-line");
    btnsEl = scrim.querySelector(".po-btns");
    waitEl = scrim.querySelector(".po-wait");
    errEl = scrim.querySelector(".po-err");
    fbLink = scrim.querySelector(".po-fb .po-alt");
    errLink = scrim.querySelector(".po-err .po-alt");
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

  function showError() {
    if (waitEl) waitEl.hidden = true;
    if (errEl) errEl.hidden = false;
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
        else if (tries >= 40) { clearInterval(waitTimer); showError(); }
      }, 150);
      return;
    }
    try {
      buttonsInst = S.Buttons({
        style: { layout: "vertical", color: "gold", shape: "rect", label: "paypal" },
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
          });
        },
        onCancel: function () { closeOverlay(); },
        onError: function () { showError(); }
      });
      var p = buttonsInst.render(btnsEl);
      if (p && p.then) {
        p.then(function () { if (waitEl) waitEl.hidden = true; }, function () { showError(); });
      } else if (waitEl) {
        waitEl.hidden = true;
      }
    } catch (err) {
      showError();
    }
  }

  function openOverlay(item, href) {
    if (!scrim) build();
    if (buttonsInst && buttonsInst.close) {
      try { buttonsInst.close(); } catch (e) {}
      buttonsInst = null;
    }
    clearInterval(waitTimer);
    btnsEl.innerHTML = "";
    errEl.hidden = true;
    waitEl.hidden = false;
    titleEl.textContent = item.name;
    lineEl.textContent = item.line;
    fbLink.href = href;
    errLink.href = href;
    lastFocus = document.activeElement;
    scrim.hidden = false;
    document.body.classList.add("po-lock");
    if (closeBtn) closeBtn.focus();
    renderButtons(item);
  }

  function closeOverlay() {
    if (!scrim) return;
    clearInterval(waitTimer);
    scrim.hidden = true;
    document.body.classList.remove("po-lock");
    if (buttonsInst && buttonsInst.close) {
      try { buttonsInst.close(); } catch (e) {}
      buttonsInst = null;
    }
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
