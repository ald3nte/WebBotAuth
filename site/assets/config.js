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
    environment: "sandbox", // "sandbox" or "production"
    clientToken: "",        // Paddle client-side token (test_... or live_...)
    priceId: ""             // Paddle price ID for Commercial Standard (pri_...)
  },
  termsVersion: "[TERMS_VERSION]",
  licenseVersion: "[LICENSE_VERSION]",
  termsHash: "b21dc6ce7c92c0184a233450fd9edef269b3183e3aa7c6839de7438524728d96",
  licenseHash: "371a008d0ea64ce38e8de157a9c8e04bb799ff5953fec92fc06ceb56aac402f9",
  salesEmail: "sales@codeblinders.dev",
  supportEmail: "support@codeblinders.dev"
};
