// Site configuration. Fill these values before publishing the site.
// Leave the Paddle values empty until Paddle approves your account (G1); the Buy
// buttons stay hidden and a "sales are opening soon" message is shown instead.
//
// Paddle Billing (Paddle.js) is loaded only when the visitor clicks
// "Continue to payment" and only after both confirmation checkboxes are ticked.
// The acceptance metadata (document versions and SHA-256 hashes, timestamp,
// checkout reference, purchaser confirmation and source) is sent as customData
// on the Paddle transaction so it can be recorded in the license register.
// After any change to site/terms.html or LICENSE-COMMERCIAL.md, run
// scripts/update-legal-hashes.ps1 to refresh termsHash and licenseHash.
window.WEBBOTAUTH_CONFIG = {
  paddle: {
    environment: "production", // "sandbox" or "production"
    clientToken: "live_7ff91de75deba7054ba3b8bed69", // Paddle client-side token (test_... or live_...)
    priceId: "pri_01maxxg60tnvwafcsjyh42p296" // Paddle price ID for Commercial Standard (pri_...)
  },
  termsVersion: "2026-12-27",
  licenseVersion: "2026-12-27",
  termsHash: "d178e6304cff19b84cfc44aad727851197880bd817379e8ee66291e95a6a7380",
  licenseHash: "6efbeace864512f5783c72c3aeeb84a26f1b679981d34c6822c29c3e4a6fb14e",
  salesEmail: "sales@codeblinders.dev",
  supportEmail: "support@codeblinders.dev"
};
