(function () {
  var cfg = window.WEBBOTAUTH_CONFIG || {};
  var paddleCfg = cfg.paddle || {};

  function hasValue(value) {
    return typeof value === "string" && value.trim().length > 0 && value.indexOf("[") === -1;
  }

  function ready(fn) {
    if (document.readyState !== "loading") { fn(); } else { document.addEventListener("DOMContentLoaded", fn); }
  }

  function newCheckoutReference() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return window.crypto.randomUUID();
    }
    return "wba-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);
  }

  var buyEnabled =
    hasValue(paddleCfg.clientToken) &&
    hasValue(paddleCfg.priceId) &&
    hasValue(cfg.termsVersion) &&
    hasValue(cfg.licenseVersion) &&
    hasValue(cfg.termsHash) &&
    hasValue(cfg.licenseHash);
  var paddlePromise = null;

  function loadScript(src) {
    return new Promise(function (resolve, reject) {
      var existing = document.querySelector('script[data-webbotauth-paddle]');
      if (existing) {
        if (existing.dataset.loaded === "true") { resolve(); return; }
        existing.addEventListener("load", function () { resolve(); });
        existing.addEventListener("error", function () { reject(new Error("Paddle.js failed to load")); });
        return;
      }
      var script = document.createElement("script");
      script.src = src;
      script.async = true;
      script.dataset.webbotauthPaddle = "true";
      script.addEventListener("load", function () { script.dataset.loaded = "true"; resolve(); });
      script.addEventListener("error", function () { script.remove(); reject(new Error("Paddle.js failed to load")); });
      document.head.appendChild(script);
    });
  }

  function ensurePaddle() {
    if (window.Paddle) { return Promise.resolve(window.Paddle); }
    if (!paddlePromise) {
      paddlePromise = loadScript("https://cdn.paddle.com/paddle/v2/paddle.js")
        .then(function () {
          if (paddleCfg.environment === "sandbox" && window.Paddle.Environment) {
            window.Paddle.Environment.set("sandbox");
          }
          window.Paddle.Initialize({ token: paddleCfg.clientToken });
          return window.Paddle;
        })
        .catch(function (error) {
          paddlePromise = null;
          throw error;
        });
    }
    return paddlePromise;
  }

  ready(function () {
    document.querySelectorAll("[data-buy]").forEach(function (el) {
      if (buyEnabled) { el.removeAttribute("hidden"); } else { el.setAttribute("hidden", ""); }
    });
    document.querySelectorAll("[data-sales-paused]").forEach(function (el) {
      if (buyEnabled) { el.setAttribute("hidden", ""); } else { el.removeAttribute("hidden"); }
    });

    // Checkout acceptance gate: purchaser confirmation, Terms/License
    // acceptance and the immediate-performance consent are all required.
    var accept = document.getElementById("accept-terms");
    var purchaser = document.getElementById("purchaser-confirm");
    var consumerConsent = document.getElementById("consumer-consent");
    var continueBtn = document.getElementById("continue-to-checkout");
    var message = document.getElementById("checkout-message");
    if (!accept || !purchaser || !consumerConsent || !continueBtn) { return; }

    function update() {
      if (!buyEnabled) {
        continueBtn.disabled = true;
        if (message) {
          message.hidden = false;
          message.textContent = "Online checkout is temporarily unavailable. Please contact " + (cfg.salesEmail || "sales@codeblinders.dev") + " for a manual invoice or quote.";
        }
        return;
      }
      if (message) { message.hidden = true; }
      continueBtn.disabled = !(accept.checked && purchaser.checked && consumerConsent.checked);
    }

    accept.addEventListener("change", update);
    purchaser.addEventListener("change", update);
    consumerConsent.addEventListener("change", update);

    continueBtn.addEventListener("click", function () {
      if (!accept.checked || !purchaser.checked || !consumerConsent.checked || !buyEnabled) { return; }

      var acceptedAt = new Date().toISOString();
      var checkoutReference = newCheckoutReference();
      continueBtn.disabled = true;

      ensurePaddle().then(function (Paddle) {
        Paddle.Checkout.open({
          items: [{ priceId: paddleCfg.priceId, quantity: 1 }],
          customData: {
            terms_version: cfg.termsVersion || "",
            license_version: cfg.licenseVersion || "",
            terms_hash: cfg.termsHash || "",
            license_hash: cfg.licenseHash || "",
            accepted_at: acceptedAt,
            checkout_reference: checkoutReference,
            purchaser_confirmed: true,
            immediate_performance_consent: true,
            source: "website_checkout"
          }
        });
        // If the visitor closes the overlay, allow another attempt.
        window.setTimeout(update, 1500);
      }).catch(function () {
        if (message) {
          message.hidden = false;
          message.textContent = "Checkout could not be loaded. Please check your connection or contact " + (cfg.salesEmail || "sales@codeblinders.dev") + " for a manual invoice.";
        }
        continueBtn.disabled = false;
      });
    });

    update();
  });
})();
