// Site configuration for the WebBotAuth site (Small Business / Commercial license model).
// If a required Paddle, document-version or hash value is empty or a placeholder,
// the Buy buttons stay hidden and the checkout shows a temporarily-unavailable
// message instead. The Paddle values below are for the live Commercial Standard checkout.
//
// Paddle Billing (Paddle.js) is loaded only when the visitor clicks
// "Continue to payment" and only after all required checkboxes are ticked.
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
  termsVersion: "2027-01-01",
  licenseVersion: "2027-01-01",
  termsHash: "efad8a897cc3ce89c0e917e051751362f92024d08fe761addd01b93374e0de18",
  licenseHash: "7af59bc010a63414abe759d623289caebfd3d5a033e30959df4cfaec97c5c00a",
  salesEmail: "sales@codeblinders.dev",
  supportEmail: "support@codeblinders.dev"
};
