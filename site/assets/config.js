// Site configuration. Fill these values before publishing the site.
// Leave the Paddle values empty until Paddle approves your account (G1); the Buy
// buttons stay hidden and a "sales are opening soon" message is shown instead.
//
// Paddle Billing (Paddle.js) is loaded only when the visitor clicks
// "Continue to payment" and only after terms/license acceptance. The acceptance
// metadata (terms version, license version, timestamp) is sent as customData on
// the Paddle transaction so it can be recorded in the license register.
window.WEBBOTAUTH_CONFIG = {
  paddle: {
    environment: "sandbox", // "sandbox" or "production"
    clientToken: "",        // Paddle client-side token (test_... or live_...)
    priceId: ""             // Paddle price ID for Commercial Standard (pri_...)
  },
  termsVersion: "[TERMS_VERSION]",
  licenseVersion: "[LICENSE_VERSION]",
  salesEmail: "sales@codeblinders.dev",
  supportEmail: "support@codeblinders.dev"
};
