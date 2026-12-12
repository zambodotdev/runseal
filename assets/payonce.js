/* Runseal one-tap checkout for one-time purchases.
 *
 * Every pay-once button on the site used to be a PayPal Payment
 * Link (paypal.com/ncp/payment/...): one tap took the buyer off
 * the page to paypal.com. This module keeps the buyer here. It
 * intercepts clicks on the five canon payment-link URLs, opens an
 * on-page overlay, and renders the payment stack inside it. The
 * buyer pays without leaving the page, and lands on the
 * confirmation page with the item in the URL.
 *
 * The stack is wallet-first, in Brennan's order: Apple Pay,
 * Google Pay, card, PayPal, Pay Later, Venmo.
 *
 * Apple Pay and Google Pay are built on PayPal's dedicated
 * wallet components (paypal.Applepay() / paypal.Googlepay()),
 * the same mechanism assets/wallets.js runs on the pricing
 * cards, because that is the only integration PayPal documents
 * for either wallet and the one proven on this site: on
 * 2026-12-08 the component stack rendered both wallet buttons
 * on Brennan's iPhone on this domain and account. Eligibility
 * is each component's own verdict (Applepay().config()
 * isEligible; Googlepay().config() plus the Google Pay API's
 * isReadyToPay), the buttons are the platforms' own (the native
 * Apple Pay button; Google's createButton), and the money runs
 * through the registry's server order endpoints (create and
 * capture need the client secret, so they live server side;
 * the client names an item and the server prices it). A wallet
 * the component finds ineligible, or one whose order endpoint
 * is not live, leaves no trace in the stack.
 *
 * The wallet sources are NOT built as Buttons funding-source
 * instances. That was the wallet-first build of 2026-12-12, and
 * in real browsers (desktop cloud, the device browser on
 * Brennan's iPhone, the homepage overlay) the Apple Pay,
 * Google Pay and Venmo Buttons instances rendered nothing at
 * all, while the component stack on the same pricing page
 * rendered both wallet buttons on the same device at the same
 * hour. The SDK loads this module depends on did not even
 * include the wallet components at the time. Diagnosis and
 * evidence: ONE-TAP.md, "WALLET OVERLAY FIX 2026-12-12".
 *
 * Card, PayPal, Pay Later and Venmo are dedicated
 * per-funding-source Buttons instances (PayPal's documented
 * standalone-buttons pattern): each renders only when the SDK
 * finds the buyer eligible for that source, and each runs the
 * client-side createOrder / capture contract below. Venmo has
 * no wallet component; where it is genuinely ineligible its
 * slot disappears without a trace, as before.
 *
 * The link itself is never removed: it stays as the failure
 * path. With JavaScript off, the link works exactly as before.
 * If the SDK cannot load or render, the overlay offers the same
 * link as the classic checkout page. No click is ever dead.
 *
 * Amounts are fixed in the table below, keyed by the link URL
 * the buyer actually clicked (on the pricing page the Pro
 * pay-once link swaps between the monthly and annual URLs with
 * the billing toggle, so the item always follows the price on
 * the label). The values match PAYMENTS.md and the registry
 * orders endpoint's server table exactly. Nothing in this file
 * accepts an amount from a caller, a page, or a URL parameter.
 * The wallet flows send only the item key to the server, which
 * prices it; the amounts in the table label their sheets.
 *
 * SDK source: pages load a capture-intent SDK under the
 * paypalOnce namespace for this module, with the buttons,
 * applepay, googlepay and funding-eligibility components. The
 * load deliberately carries NO enable-funding parameter: on
 * 2026-12-12 the live SDK endpoint answered the
 * enable-funding=applepay,googlepay,card load with HTTP 400 and
 * PayPal's own validation error ("Invalid query value for
 * enable-funding: googlepay"), so the script threw before
 * defining the namespace and no button ever rendered on a real
 * device, while the stubbed harness (which never validates the
 * query string) passed every check. The same URL without
 * enable-funding returns the full SDK, and eligibility is each
 * component's or instance's own verdict, so the parameter
 * bought nothing. One page (the verdict page) already loads a
 * capture-intent SDK as the global paypal object; its script
 * tag for this module carries data-paypal-global="1" to opt
 * into that instance. The subscription SDK instance (vault /
 * intent=subscription) is never used here.
 *
 * Failure states are kept strictly separate. If the buttons
 * cannot load or none renders, the overlay says exactly that
 * (nothing was charged or attempted) and promotes the classic
 * checkout link to the primary action. The "did not go through"
 * line is reserved for a payment attempt that actually errored
 * after a button rendered.
 *
 * Diagnostics: with ?po_diag=1 in the page URL (or
 * window.__poDiagMode set before the overlay opens), the panel
 * gains a readout of every eligibility verdict this module
 * receives (wallet component configs, the order-endpoint probe,
 * and a legacy probe that constructs the old Buttons
 * funding-source instances for the two wallets and Venmo in a
 * separate box and records their isEligible() answers and
 * render outcomes). The verdicts themselves are logged to
 * window.__poDiagLog and the console on every open; the readout
 * box and the legacy probes exist only with the flag.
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
  var REGISTRY_API = "https://runseal-registry.netlify.app";

  var allowGlobal = false;
  var selfTag = document.currentScript;
  if (selfTag && selfTag.getAttribute("data-paypal-global") === "1") allowGlobal = true;

  function sdk() {
    if (window.paypalOnce && window.paypalOnce.Buttons) return window.paypalOnce;
    if (allowGlobal && window.paypal && window.paypal.Buttons) return window.paypal;
    return null;
  }

  function errMsg(e) {
    return String((e && e.message) || e || "unknown").slice(0, 200);
  }

  // ---------- diagnostics (flag-gated; see the header) ----------
  function diagEnabled() {
    return /[?&]po_diag=1(&|#|$)/.test(window.location.search) || window.__poDiagMode === true;
  }
  var diagEl = null;
  function poDiag(label, value) {
    var line = label + " = " + value;
    if (!window.__poDiagLog) window.__poDiagLog = [];
    window.__poDiagLog.push(line);
    if (typeof console !== "undefined" && console.log) {
      try { console.log("[payonce-diag] " + line); } catch (e) {}
    }
    if (diagEl) diagEl.textContent = window.__poDiagLog.join("\n");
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
    ".po-applepay{-webkit-appearance:-apple-pay-button;apple-pay-button-type:buy;apple-pay-button-style:black;appearance:none;display:block;width:100%;height:48px;border:0;border-radius:10px;padding:0;margin:0;background:#000;color:#fff;font-size:16px;font-weight:600;cursor:pointer}",
    ".po-gpay{min-height:48px}",
    ".po-wait{font-size:13.5px;color:var(--mut,#8FA8A0);margin:6px 0 0}",
    ".po-err{font-size:13.5px;line-height:1.55;margin:12px 0 0;color:var(--txt,#F4FAF6)}",
    ".po-loaderr{font-size:13.5px;line-height:1.55;margin:12px 0 0;color:var(--txt,#F4FAF6)}",
    ".po-classic{display:block;text-align:center;background:var(--acc,#3EF2B2);color:#0B1520;font-weight:600;font-size:15px;line-height:1.3;padding:13px 16px;border-radius:10px;text-decoration:none;margin-top:12px}",
    ".po-fb{font-size:13px;color:var(--mut,#8FA8A0);margin:16px 0 0;border-top:1px solid var(--line2,#26384A);padding-top:13px}",
    ".po-fb a,.po-err a{color:var(--acc,#3EF2B2)}",
    ".po-notnow{display:block;margin:14px auto 0;background:none;border:0;color:var(--mut,#8FA8A0);font-size:13.5px;cursor:pointer;padding:6px 10px}",
    ".po-notnow:hover{color:var(--txt,#F4FAF6)}",
    ".po-diag{font:11px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all;background:rgba(0,0,0,.25);border:1px solid var(--line2,#26384A);border-radius:8px;padding:10px;margin:14px 0 0;color:var(--mut,#8FA8A0);max-height:240px;overflow:auto;text-align:left}",
    "body.po-lock{overflow:hidden}",
    "@media (prefers-reduced-motion: no-preference){.po-panel{animation:po-in .18s ease-out}}",
    "@keyframes po-in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}"
  ].join("\n");

  var scrim = null, titleEl = null, lineEl = null, btnsEl = null,
      waitEl = null, errEl = null, loadErrEl = null, fbLink = null,
      errLink = null, classicLink = null, diagSlotsEl = null,
      closeBtn = null, notNowBtn = null, buttonsInsts = [],
      diagInsts = [], lastFocus = null, waitTimer = null,
      watchTimer = null, anyRenderedNow = false, openSeq = 0;

  function closeAllButtons() {
    var i, b;
    for (i = 0; i < buttonsInsts.length; i++) {
      b = buttonsInsts[i];
      if (b && b.close) { try { b.close(); } catch (e) {} }
    }
    buttonsInsts = [];
    for (i = 0; i < diagInsts.length; i++) {
      b = diagInsts[i];
      if (b && b.close) { try { b.close(); } catch (e) {} }
    }
    diagInsts = [];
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
    ensureDiag();
  }

  // The diagnostics readout lives inside the panel, below the
  // Not now button, and exists only when the flag is on.
  function ensureDiag() {
    if (!diagEnabled() || diagEl || !scrim) return;
    var panel = scrim.querySelector(".po-panel");
    diagEl = document.createElement("pre");
    diagEl.className = "po-diag";
    diagEl.id = "po-diag";
    panel.appendChild(diagEl);
    diagSlotsEl = document.createElement("div");
    diagSlotsEl.className = "po-diag-slots";
    panel.appendChild(diagSlotsEl);
    if (window.__poDiagLog && window.__poDiagLog.length) {
      diagEl.textContent = window.__poDiagLog.join("\n");
    }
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

  // ---------- registry order endpoints (the wallet money path) ----------
  // The wallet components confirm against orders created with
  // the client secret, so creation and capture live server side
  // (registry/netlify/netlify/functions/orders.mjs). The client
  // names an item; the server prices it. The probe below is the
  // same liveness contract wallets.js uses: an unknown item
  // answers 400 on a configured endpoint, 503 on an
  // unconfigured one, and only a 400 means orders can be
  // created.
  var liveOk = false, livePromise = null;
  function endpointLive() {
    if (liveOk) return Promise.resolve(true);
    if (livePromise) return livePromise;
    livePromise = fetch(REGISTRY_API + "/api/order", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ item: "__probe__" })
    }).then(function (r) {
      liveOk = (r.status === 400);
      poDiag("endpoint.probe", "HTTP " + r.status + (liveOk ? " (live)" : " (not live)"));
      if (!liveOk) livePromise = null;
      return liveOk;
    }).catch(function (err) {
      livePromise = null;
      poDiag("endpoint.probe", "fetch failed: " + errMsg(err));
      return false;
    });
    return livePromise;
  }

  function serverCreateOrder(itemKey) {
    return fetch(REGISTRY_API + "/api/order", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ item: itemKey })
    }).then(function (r) {
      if (!r.ok) throw new Error("order " + r.status);
      return r.json();
    }).then(function (d) {
      return d && d.id ? d.id : null;
    }).catch(function () { return null; });
  }

  function serverCaptureOrder(orderID) {
    return fetch(REGISTRY_API + "/api/order/capture", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ orderID: orderID })
    }).then(function (r) {
      return r.ok ? r.json() : null;
    }).catch(function () { return null; });
  }

  var gpayJsPromise = null;
  function loadGooglePayJs() {
    if (window.google && google.payments && google.payments.api) return Promise.resolve();
    if (gpayJsPromise) return gpayJsPromise;
    gpayJsPromise = new Promise(function (resolve, reject) {
      var s = document.createElement("script");
      s.src = "https://pay.google.com/gp/p/js/pay.js";
      s.onload = function () { resolve(); };
      s.onerror = function () { gpayJsPromise = null; reject(new Error("pay.js failed to load")); };
      document.head.appendChild(s);
    });
    return gpayJsPromise;
  }

  // ---------- the Buttons sources (card, PayPal, Pay Later, Venmo) ----------
  var BUTTONS_STACK = ["CARD", "PAYPAL", "PAYLATER", "VENMO"];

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

  function buttonsConfig(item, instRef) {
    return {
      // Client-side createOrder / capture: the pattern this
      // module has always run for the non-wallet sources.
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
      onError: function () { if (instRef.inst && instRef.inst.__poRendered) showError(); }
    };
  }

  function renderButtonsSlot(S, name, slot, item, finish) {
    var finished = false;
    function fin(ok) {
      if (finished) return;
      finished = true;
      if (!ok && slot.parentNode) slot.parentNode.removeChild(slot);
      finish(ok);
    }
    var instRef = { inst: null };
    var inst = null;
    try {
      var cfg = buttonsConfig(item, instRef);
      cfg.fundingSource = fundingValue(S, name);
      cfg.style = buttonStyle(name);
      inst = S.Buttons(cfg);
    } catch (err) {
      fin(false);
      return;
    }
    instRef.inst = inst;
    buttonsInsts.push(inst);
    var eligible = true;
    if (typeof inst.isEligible === "function") {
      try { eligible = !!inst.isEligible(); } catch (e) { eligible = true; }
    }
    poDiag("buttons." + name.toLowerCase() + ".isEligible", String(eligible));
    if (!eligible) { fin(false); return; }
    var p = null;
    try { p = inst.render(slot); } catch (e) { fin(false); return; }
    if (p && p.then) {
      p.then(function () {
        inst.__poRendered = true;
        poDiag("buttons." + name.toLowerCase() + ".render", "resolved");
        noteRendered();
        fin(true);
      }, function (err) {
        poDiag("buttons." + name.toLowerCase() + ".render", "rejected: " + errMsg(err));
        fin(false);
      });
    } else {
      inst.__poRendered = true;
      noteRendered();
      fin(true);
    }
  }

  // ---------- Apple Pay (the dedicated component, as on the cards) ----------
  function renderAppleSlot(S, slot, item, alive, finish) {
    var finished = false;
    function fin(ok) {
      if (finished) return;
      finished = true;
      if (!ok && slot.parentNode) slot.parentNode.removeChild(slot);
      finish(ok);
    }
    if (!window.ApplePaySession) {
      poDiag("applepay.platform", "ApplePaySession absent in this browser");
      fin(false);
      return;
    }
    if (typeof S.Applepay !== "function") {
      poDiag("applepay.component", "absent on this SDK namespace (not in the load's components)");
      fin(false);
      return;
    }
    endpointLive().then(function (live) {
      if (!alive()) { fin(false); return; }
      if (!live) { fin(false); return; }
      var component;
      try { component = S.Applepay(); } catch (e) { fin(false); return; }
      component.config().then(function (cfg) {
        poDiag("applepay.config.isEligible", String(!!(cfg && cfg.isEligible)));
        if (!alive()) { fin(false); return; }
        if (!cfg || !cfg.isEligible) { fin(false); return; }
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "po-applepay";
        btn.textContent = "\uF8FF Pay";
        btn.setAttribute("aria-label", "Buy with Apple Pay");
        btn.addEventListener("click", function () { applePayFlow(item, cfg, component); });
        slot.appendChild(btn);
        noteRendered();
        fin(true);
      }).catch(function (err) {
        poDiag("applepay.config", "error: " + errMsg(err));
        fin(false);
      });
    });
  }

  function applePayFlow(item, cfg, component) {
    serverCreateOrder(item.key).then(function (orderId) {
      if (!orderId) { showError(); return; }
      var session;
      try {
        session = new ApplePaySession(3, {
          countryCode: cfg.countryCode,
          currencyCode: cfg.currencyCode,
          merchantCapabilities: cfg.merchantCapabilities,
          supportedNetworks: cfg.supportedNetworks,
          total: { label: "Runseal", amount: item.value, type: "final" },
          requiredBillingContactFields: ["postalAddress"]
        });
      } catch (e) { return; }
      session.onvalidatemerchant = function (event) {
        component.validateMerchant({
          validationUrl: event.validationURL,
          displayName: "Runseal"
        }).then(function (payload) {
          session.completeMerchantValidation(payload.merchantSession);
        }).catch(function () {
          try { session.abort(); } catch (e) {}
        });
      };
      session.onpaymentauthorized = function (event) {
        component.confirmOrder({
          orderId: orderId,
          token: event.payment.token,
          billingContact: event.payment.billingContact,
          shippingContact: event.payment.shippingContact
        }).then(function () {
          return serverCaptureOrder(orderId);
        }).then(function (cap) {
          if (cap && cap.status === "COMPLETED") {
            try { session.completePayment(ApplePaySession.STATUS_SUCCESS); } catch (e) {}
            window.location.href = SUCCESS_URL + "?item=" + item.key;
          } else {
            try { session.completePayment(ApplePaySession.STATUS_FAILURE); } catch (e) {}
            showError();
          }
        }).catch(function () {
          try { session.completePayment(ApplePaySession.STATUS_FAILURE); } catch (e) {}
          showError();
        });
      };
      session.oncancel = function () {};
      session.begin();
    });
  }

  // ---------- Google Pay (the dedicated component, as on the cards) ----------
  function renderGoogleSlot(S, slot, item, alive, finish) {
    var finished = false;
    function fin(ok) {
      if (finished) return;
      finished = true;
      if (!ok && slot.parentNode) slot.parentNode.removeChild(slot);
      finish(ok);
    }
    if (typeof S.Googlepay !== "function") {
      poDiag("googlepay.component", "absent on this SDK namespace (not in the load's components)");
      fin(false);
      return;
    }
    endpointLive().then(function (live) {
      if (!alive()) { fin(false); return; }
      if (!live) { fin(false); return; }
      var component;
      try { component = S.Googlepay(); } catch (e) { fin(false); return; }
      component.config().then(function (cfg) {
        poDiag("googlepay.config", "isEligible=" + String(cfg && cfg.isEligible) +
          " allowedPaymentMethods=" + String(!!(cfg && cfg.allowedPaymentMethods)));
        if (!alive()) { fin(false); return; }
        if (!cfg || !cfg.allowedPaymentMethods) { fin(false); return; }
        return loadGooglePayJs().then(function () {
          var client = new google.payments.api.PaymentsClient({ environment: "PRODUCTION" });
          return client.isReadyToPay({
            apiVersion: 2,
            apiVersionMinor: 0,
            allowedPaymentMethods: cfg.allowedPaymentMethods
          }).then(function (ready) {
            poDiag("googlepay.isReadyToPay", String(!!(ready && ready.result)));
            if (!alive()) { fin(false); return; }
            if (!ready || !ready.result) { fin(false); return; }
            var wrap = document.createElement("div");
            wrap.className = "po-gpay";
            var btn = client.createButton({
              buttonColor: "black",
              buttonType: "buy",
              buttonSizeMode: "fill",
              onClick: function () { googlePayFlow(item, cfg, component, client); }
            });
            wrap.appendChild(btn);
            slot.appendChild(wrap);
            noteRendered();
            fin(true);
          });
        });
      }).catch(function (err) {
        poDiag("googlepay.config", "error: " + errMsg(err));
        fin(false);
      });
    });
  }

  function googlePayFlow(item, cfg, component, client) {
    serverCreateOrder(item.key).then(function (orderId) {
      if (!orderId) { showError(); return null; }
      var request = {
        apiVersion: 2,
        apiVersionMinor: 0,
        allowedPaymentMethods: cfg.allowedPaymentMethods,
        transactionInfo: {
          countryCode: "US",
          currencyCode: "USD",
          totalPriceStatus: "FINAL",
          totalPrice: item.value
        }
      };
      if (cfg.merchantInfo) request.merchantInfo = cfg.merchantInfo;
      var confirmed = false, errorShown = false;
      return client.loadPaymentData(request).then(function (paymentData) {
        return component.confirmOrder({
          orderId: orderId,
          paymentData: paymentData
        }).then(function (confirm) {
          if (confirm && confirm.status === "PAYER_ACTION_REQUIRED") {
            // The funding source needs one more step inside
            // PayPal; nothing was captured. Say so through the
            // payment-error state, whose classic checkout link
            // is the way through, exactly as wallets.js leaves
            // its note on the card.
            errorShown = true;
            showError();
            return null;
          }
          confirmed = true;
          return serverCaptureOrder(orderId);
        });
      }).then(function (cap) {
        if (cap && cap.status === "COMPLETED") {
          window.location.href = SUCCESS_URL + "?item=" + item.key;
        } else if (confirmed && !errorShown) {
          showError();
        }
      });
    }).catch(function () { /* buyer closed the sheet, or a handled failure above */ });
  }

  // ---------- diagnostics: the legacy Buttons wallet probe ----------
  // Constructs the pre-fix construction (one Buttons instance
  // per wallet funding source) in a separate box and records
  // what the SDK answers: isEligible() per source and whether
  // render() resolves, rejects, or resolves with nothing in the
  // slot. Runs only in diag mode and never touches the real
  // stack.
  function diagLegacyProbes(S, item) {
    if (!diagEnabled() || !diagSlotsEl) return;
    ["APPLEPAY", "GOOGLEPAY", "VENMO"].forEach(function (name) {
      var lower = name.toLowerCase();
      var slot = document.createElement("div");
      slot.className = "po-slot";
      slot.setAttribute("data-po-diag-slot", lower);
      diagSlotsEl.appendChild(slot);
      var instRef = { inst: null };
      var inst = null;
      try {
        var cfg = buttonsConfig(item, instRef);
        cfg.fundingSource = fundingValue(S, name);
        cfg.style = buttonStyle(name);
        inst = S.Buttons(cfg);
      } catch (err) {
        poDiag("legacy.buttons." + lower + ".construct", "threw: " + errMsg(err));
        return;
      }
      instRef.inst = inst;
      diagInsts.push(inst);
      var eligible = "(no isEligible)";
      if (typeof inst.isEligible === "function") {
        try { eligible = String(!!inst.isEligible()); } catch (e) { eligible = "threw: " + errMsg(e); }
      }
      poDiag("legacy.buttons." + lower + ".isEligible", eligible);
      var p = null;
      try { p = inst.render(slot); } catch (e) {
        poDiag("legacy.buttons." + lower + ".render", "threw: " + errMsg(e));
        return;
      }
      if (p && p.then) {
        p.then(function () {
          poDiag("legacy.buttons." + lower + ".render", "resolved, slot children=" + slot.childNodes.length);
          setTimeout(function () {
            poDiag("legacy.buttons." + lower + ".domAfterSettle", "descendants=" + slot.querySelectorAll("*").length);
          }, 2500);
        }, function (err) {
          poDiag("legacy.buttons." + lower + ".render", "rejected: " + errMsg(err));
        });
      } else {
        poDiag("legacy.buttons." + lower + ".render", "returned no promise, slot children=" + slot.childNodes.length);
      }
    });
  }

  // ---------- the stack ----------
  // Slot order is Brennan's: Apple Pay, Google Pay (the wallet
  // components), then card, PayPal, Pay Later, Venmo (Buttons
  // instances). All six slots are created in that DOM order
  // before any of them starts, so the rendered order never
  // depends on which eligibility answer lands first; a slot
  // that cannot render is removed without a trace.
  var SLOT_NAMES = ["applepay", "googlepay", "card", "paypal", "paylater", "venmo"];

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
    var seq = openSeq;
    function alive() { return seq === openSeq && scrim && !scrim.hidden; }
    poDiag("sdk.components", "Buttons=" + (typeof S.Buttons) +
      " Applepay=" + (typeof S.Applepay) + " Googlepay=" + (typeof S.Googlepay));
    poDiag("platform.ApplePaySession", String(!!window.ApplePaySession));

    var slots = {};
    SLOT_NAMES.forEach(function (name) {
      var slot = document.createElement("div");
      slot.className = "po-slot";
      slot.setAttribute("data-po-slot", name);
      btnsEl.appendChild(slot);
      slots[name] = slot;
    });

    var pending = SLOT_NAMES.length, anyRendered = false, allSettled = false;
    function finish(ok) {
      if (ok) anyRendered = true;
      pending -= 1;
      // Only once every slot has been started AND every render
      // has finished: a fast slot finishing early must not call
      // the outcome before the slower sources were even tried.
      if (allSettled || pending > 0) return;
      allSettled = true;
      if (anyRendered) { noteRendered(); }
      else showLoadError();
    }

    renderAppleSlot(S, slots.applepay, item, alive, finish);
    renderGoogleSlot(S, slots.googlepay, item, alive, finish);
    BUTTONS_STACK.forEach(function (name) {
      renderButtonsSlot(S, name, slots[name.toLowerCase()], item, finish);
    });
    diagLegacyProbes(S, item);
  }

  function openOverlay(item, href) {
    if (!scrim) build();
    ensureDiag();
    openSeq += 1;
    closeAllButtons();
    clearInterval(waitTimer);
    if (watchTimer) { clearTimeout(watchTimer); watchTimer = null; }
    anyRenderedNow = false;
    btnsEl.innerHTML = "";
    if (diagSlotsEl) diagSlotsEl.innerHTML = "";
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
    poDiag("overlay.open", item.key + " ua=" + navigator.userAgent.slice(0, 120));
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
    openSeq += 1;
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
