// Runseal wallet buttons: Apple Pay and Google Pay for ONE TIME
// purchases, through PayPal's Orders V2 wallet components and the
// registry deployment's /api/order endpoints (the create and capture
// calls need the client secret, so they live server side; see
// registry/netlify/netlify/functions/orders.mjs).
//
// Rules this file lives by:
// - A wallet button renders only when PayPal's documented
//   eligibility check says this device and this merchant can
//   complete that wallet flow, AND the order endpoint answers live
//   (a probe item gets a 400; the unconfigured endpoint answers 503
//   and this file renders nothing, so the Payment Link buttons stay
//   the working route with no broken UI and no visitor facing
//   errors).
// - For Apple Pay the render decision is PayPal's own:
//   paypal.Applepay().config() resolving with isEligible true.
//   ApplePaySession only has to exist (that is Apple's platform
//   surface, absent entirely in browsers Apple does not support).
//   There is deliberately NO ApplePaySession.canMakePayments()
//   pre-gate: it answers a different question (whether this
//   browser context reports it can pay right now) and returns
//   false in in-app webviews and for users who would add a card
//   inside the Apple Pay sheet, even when PayPal's config says
//   the merchant is eligible. Gating on it hid the button from
//   exactly the iPhone users it was built for (2026-12-08).
// - On pages that also carry subscription buttons, the SDK is
//   loaded twice: the subscription instance (vault=true,
//   intent=subscription) and a namespaced wallet instance
//   (data-namespace="paypalWallets", intent=capture), which is
//   PayPal's documented way to run two SDK configurations on one
//   page. Apple Pay uses the wallet instance when it is present,
//   so the subscription load is never a variable in its gating.
//   Google Pay keeps using the main instance, exactly as before.
// - Amounts are never sent. The client names an item; the server
//   prices it. The amounts below only label the wallet sheets.
// - Subscriptions are never touched: PayPal offers no wallet
//   component for them, and nothing here fakes one.
(function () {
  var API = "https://runseal-registry.netlify.app";
  var ITEM_INFO = {
    starter_once: { amount: "12.00", label: "Runseal Starter, one month" },
    pro_once: { amount: "49.00", label: "Runseal Pro, one month" },
    pro_annual_once: { amount: "490.00", label: "Runseal Pro, one year" },
    eval_once: { amount: "299.00", label: "Runseal Eval, one month" },
    verdict: { amount: "49.00", label: "Runseal Cheat-Corpus Verdict" }
  };

  var style = document.createElement("style");
  style.textContent =
    ".wallet-area{margin-top:10px}" +
    ".wallet-area[hidden]{display:none}" +
    ".rs-applepay{-webkit-appearance:-apple-pay-button;apple-pay-button-type:buy;apple-pay-button-style:black;appearance:none;display:block;width:100%;height:44px;border:0;border-radius:10px;padding:0;margin:0 0 8px;background:#000;color:#fff;font-size:16px;font-weight:600;cursor:pointer}" +
    ".rs-gpay{margin:0 0 8px}" +
    ".rs-wallet-note{font-size:13px;margin:4px 0 0}";
  document.head.appendChild(style);

  function track(name, data) {
    try { if (typeof rsTrack === "function") rsTrack(name, data || {}); } catch (e) {}
  }

  function slotItem(slot) {
    if (slot === "verdict") return "verdict";
    if (slot === "starter") return "starter_once";
    if (slot === "eval") return "eval_once";
    if (slot === "pro") {
      var t = document.getElementById("annual-toggle");
      return (t && t.checked) ? "pro_annual_once" : "pro_once";
    }
    return null;
  }

  // The unconfigured endpoint answers 503; a configured one answers
  // 400 to an unknown item. Only a 400 means orders can be created.
  var liveOk = false;
  function endpointLive() {
    if (liveOk) return Promise.resolve(true);
    return fetch(API + "/api/order", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ item: "__probe__" })
    }).then(function (r) {
      liveOk = (r.status === 400);
      return liveOk;
    }).catch(function () { return false; });
  }

  function createOrder(item) {
    return fetch(API + "/api/order", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ item: item })
    }).then(function (r) {
      if (!r.ok) throw new Error("order " + r.status);
      return r.json();
    }).then(function (d) {
      return d && d.id ? d.id : null;
    }).catch(function () { return null; });
  }

  function captureOrder(orderID) {
    return fetch(API + "/api/order/capture", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ orderID: orderID })
    }).then(function (r) {
      return r.ok ? r.json() : null;
    }).catch(function () { return null; });
  }

  function paid(cap, item) {
    if (cap && cap.status === "COMPLETED") {
      track("wallet_paid", { item: item });
      window.location.href = "checkout-success";
      return true;
    }
    return false;
  }

  function noteIn(container, text) {
    var p = container.querySelector(".rs-wallet-note");
    if (!p) {
      p = document.createElement("p");
      p.className = "rs-wallet-note";
      container.appendChild(p);
    }
    p.textContent = text;
  }

  // ---- Apple Pay (PayPal's documented Applepay component flow) ----
  var apCfg = null;
  var apNS = null;
  var apWaitSince = 0;
  // The SDK instance that owns the Applepay component here: the
  // namespaced wallet instance when the page loads one, else the
  // main instance.
  function appleNS() {
    if (window.paypalWallets && window.paypalWallets.Applepay) return window.paypalWallets;
    if (window.paypal && window.paypal.Applepay) return window.paypal;
    return null;
  }
  function renderApple(containers) {
    containers.forEach(function (c) {
      if (c.querySelector(".rs-applepay")) return;
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "rs-applepay";
      btn.textContent = "\uF8FF Pay";
      btn.setAttribute("aria-label", "Buy with Apple Pay");
      btn.addEventListener("click", function () { applePayClicked(c); });
      c.appendChild(btn);
      c.hidden = false;
      track("wallet_rendered", { wallet: "applepay", slot: c.getAttribute("data-wallet-slot") });
    });
  }
  function applePayClicked(container) {
    var item = slotItem(container.getAttribute("data-wallet-slot"));
    if (!item || !apCfg || !apNS) return;
    track("wallet_click", { wallet: "applepay", item: item });
    createOrder(item).then(function (orderId) {
      if (!orderId) { container.hidden = true; return; }
      var info = ITEM_INFO[item];
      var session;
      try {
        session = new ApplePaySession(3, {
          countryCode: apCfg.countryCode,
          currencyCode: apCfg.currencyCode,
          merchantCapabilities: apCfg.merchantCapabilities,
          supportedNetworks: apCfg.supportedNetworks,
          total: { label: "Runseal", amount: info.amount, type: "final" },
          requiredBillingContactFields: ["postalAddress"]
        });
      } catch (e) { return; }
      var applepay = apNS.Applepay();
      session.onvalidatemerchant = function (event) {
        applepay.validateMerchant({
          validationUrl: event.validationURL,
          displayName: "Runseal"
        }).then(function (payload) {
          session.completeMerchantValidation(payload.merchantSession);
        }).catch(function () {
          try { session.abort(); } catch (e) {}
        });
      };
      session.onpaymentauthorized = function (event) {
        applepay.confirmOrder({
          orderId: orderId,
          token: event.payment.token,
          billingContact: event.payment.billingContact,
          shippingContact: event.payment.shippingContact
        }).then(function () {
          return captureOrder(orderId);
        }).then(function (cap) {
          if (cap && cap.status === "COMPLETED") {
            session.completePayment(ApplePaySession.STATUS_SUCCESS);
            paid(cap, item);
          } else {
            session.completePayment(ApplePaySession.STATUS_FAILURE);
          }
        }).catch(function () {
          try { session.completePayment(ApplePaySession.STATUS_FAILURE); } catch (e) {}
        });
      };
      session.oncancel = function () {};
      session.begin();
    });
  }

  // ---- Google Pay (PayPal's documented Googlepay component flow) ----
  var gpCfg = null;
  var gpClient = null;
  function loadGooglePayJs() {
    return new Promise(function (resolve, reject) {
      if (window.google && google.payments && google.payments.api) return resolve();
      var s = document.createElement("script");
      s.src = "https://pay.google.com/gp/p/js/pay.js";
      s.onload = resolve;
      s.onerror = reject;
      document.head.appendChild(s);
    });
  }
  function renderGoogle(containers) {
    containers.forEach(function (c) {
      if (c.querySelector(".rs-gpay")) return;
      var wrap = document.createElement("div");
      wrap.className = "rs-gpay";
      var btn = gpClient.createButton({
        buttonColor: "black",
        buttonType: "buy",
        buttonSizeMode: "fill",
        onClick: function () { googlePayClicked(c); }
      });
      wrap.appendChild(btn);
      c.appendChild(wrap);
      c.hidden = false;
      track("wallet_rendered", { wallet: "googlepay", slot: c.getAttribute("data-wallet-slot") });
    });
  }
  function googlePayClicked(container) {
    var item = slotItem(container.getAttribute("data-wallet-slot"));
    if (!item || !gpCfg || !gpClient) return;
    track("wallet_click", { wallet: "googlepay", item: item });
    createOrder(item).then(function (orderId) {
      if (!orderId) { container.hidden = true; return null; }
      var info = ITEM_INFO[item];
      var request = {
        apiVersion: 2,
        apiVersionMinor: 0,
        allowedPaymentMethods: gpCfg.allowedPaymentMethods,
        transactionInfo: {
          countryCode: "US",
          currencyCode: "USD",
          totalPriceStatus: "FINAL",
          totalPrice: info.amount
        }
      };
      if (gpCfg.merchantInfo) request.merchantInfo = gpCfg.merchantInfo;
      return gpClient.loadPaymentData(request).then(function (paymentData) {
        return window.paypal.Googlepay().confirmOrder({
          orderId: orderId,
          paymentData: paymentData
        }).then(function (confirm) {
          if (confirm && confirm.status === "PAYER_ACTION_REQUIRED") {
            // The funding source needs one more step inside PayPal.
            // Say so plainly and leave the pay once route on the
            // card as the way through; never fake a completion.
            noteIn(container, "One more step: this payment method finishes through the pay once button on this card.");
            return null;
          }
          return captureOrder(orderId);
        });
      }).then(function (cap) {
        if (cap) paid(cap, item);
      });
    }).catch(function () { /* buyer closed the sheet, or a handled failure above */ });
  }

  // ---- Init: probe the endpoint, run the eligibility checks, render ----
  var apTried = false;
  var gpTried = false;
  async function rsWalletsInit() {
    var containers = Array.prototype.slice.call(document.querySelectorAll("[data-wallet-slot]"));
    if (!containers.length || (!window.paypal && !window.paypalWallets)) return;
    var live = await endpointLive();
    if (!live) return;
    if (!apTried && window.ApplePaySession) {
      var ns = appleNS();
      if (ns && ns !== window.paypalWallets &&
          document.querySelector('script[data-namespace="paypalWallets"]')) {
        // This page loads a namespaced wallet SDK. Give that
        // instance a short window to arrive before settling for
        // the subscription intent instance; if it never arrives,
        // fall back to the main instance rather than rendering
        // nothing.
        if (!apWaitSince) apWaitSince = Date.now();
        if (Date.now() - apWaitSince < 4000) ns = null;
      }
      if (ns) {
        apTried = true;
        apNS = ns;
        try {
          apCfg = await ns.Applepay().config();
          if (apCfg && apCfg.isEligible) renderApple(containers);
        } catch (e) { apCfg = null; window.__rsApErr = String(e && e.message || e).slice(0, 200); }
      }
    }
    if (!gpTried && window.paypal && window.paypal.Googlepay) {
      gpTried = true;
      try {
        gpCfg = await window.paypal.Googlepay().config();
        if (gpCfg && gpCfg.allowedPaymentMethods) {
          await loadGooglePayJs();
          gpClient = new google.payments.api.PaymentsClient({ environment: "PRODUCTION" });
          var ready = await gpClient.isReadyToPay({
            apiVersion: 2,
            apiVersionMinor: 0,
            allowedPaymentMethods: gpCfg.allowedPaymentMethods
          });
          if (ready && ready.result) renderGoogle(containers);
          else gpClient = null;
        }
      } catch (e) { gpCfg = null; gpClient = null; }
    }
  }

  window.rsWalletsInit = rsWalletsInit;
  rsWalletsInit();
  var polls = 0;
  var timer = setInterval(function () {
    polls += 1;
    rsWalletsInit();
    var anyRendered = !!document.querySelector("[data-wallet-slot] .rs-applepay, [data-wallet-slot] .rs-gpay");
    if (polls > 40 || (anyRendered && apTried && gpTried)) {
      clearInterval(timer);
      if (window.runsealDiagSend) window.runsealDiagSend({
        appleEligible: (typeof apCfg !== "undefined" && apCfg) ? !!apCfg.isEligible : null,
        appleError: window.__rsApErr || ""
      });
    }
  }, 500);
})();

// One silent diagnostic report per load: what this browser exposed
// for the wallets (ApplePaySession, PayPal eligibility, what
// rendered), so visibility problems are diagnosed from real devices.
window.runsealDiag = { sent: 0 };
window.runsealDiagSend = async function (extra) {
  if (window.runsealDiag.sent >= 2) return; window.runsealDiag.sent += 1;
  try {
    var d = { ua: navigator.userAgent, applePaySession: !!window.ApplePaySession,
      canMakePayments: null, appleEligible: null, appleError: "",
      renderedApple: !!document.querySelector("[data-wallet-slot] .rs-applepay"),
      renderedGoogle: !!document.querySelector("[data-wallet-slot] .rs-gpay"),
      slots: Array.prototype.map.call(document.querySelectorAll("[data-wallet-slot]"), function (s) {
        var a = s.querySelector(".rs-applepay"), g = s.querySelector(".rs-gpay");
        return (s.getAttribute("data-wallet-slot") || "?") + ":a" + (a ? a.offsetHeight : "-") + "/g" + (g ? g.offsetHeight : "-");
      }).join(",").slice(0, 200) };
    if (window.ApplePaySession && ApplePaySession.canMakePayments) {
      try { d.canMakePayments = !!ApplePaySession.canMakePayments(); } catch (e) {}
    }
    if (extra) { for (var k in extra) d[k] = extra[k]; }
    fetch("https://runseal-registry.netlify.app/diag", { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify(d),
      keepalive: true }).catch(function () {});
  } catch (e) {}
}
