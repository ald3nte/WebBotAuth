(function () {
  var cfg = window.WEBBOTAUTH_CONFIG || {};
  var paddleCfg = cfg.paddle || {};

  function hasValue(value) {
    return typeof value === "string" && value.trim().length > 0 && value.indexOf("[") === -1;
  }

  function ready(fn) {
    if (document.readyState !== "loading") { fn(); } else { document.addEventListener("DOMContentLoaded", fn); }
  }

  var buyEnabled = hasValue(paddleCfg.clientToken) && hasValue(paddleCfg.priceId);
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

    // Checkout acceptance gate
    var accept = document.getElementById("accept-terms");
    var continueBtn = document.getElementById("continue-to-checkout");
    var message = document.getElementById("checkout-message");
    if (!accept || !continueBtn) { return; }

    function update() {
      if (!buyEnabled) {
        continueBtn.disabled = true;
        if (message) {
          message.hidden = false;
          message.textContent = "Sales are opening soon. Please contact " + (cfg.salesEmail || "sales@codeblinders.dev") + " for a manual invoice or quote.";
        }
        return;
      }
      if (message) { message.hidden = true; }
      continueBtn.disabled = !accept.checked;
    }

    accept.addEventListener("change", update);

    continueBtn.addEventListener("click", function () {
      if (!accept.checked || !buyEnabled) { return; }

      var acceptedAt = new Date().toISOString();
      continueBtn.disabled = true;

      ensurePaddle().then(function (Paddle) {
        Paddle.Checkout.open({
          items: [{ priceId: paddleCfg.priceId, quantity: 1 }],
          customData: {
            terms_version: cfg.termsVersion || "",
            license_version: cfg.licenseVersion || "",
            accepted_at: acceptedAt,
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
