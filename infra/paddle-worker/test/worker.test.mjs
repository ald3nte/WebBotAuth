import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import {
  hmacSha256Hex,
  verifyPaddleSignature,
  formatLicenseId,
  termEndDate,
  moneyFromCents,
  buildCertificateData,
  renderCertificateText,
  renderCertificateHtml,
  renderLicenseEmailHtml,
  renderLicenseEmailText,
  escapeHtml,
  toBase64Utf8,
} from "../src/index.js";

const SECRET = "pdl_ntfset_test_secret";

function sign(body, ts, secret = SECRET) {
  const signature = createHmac("sha256", secret).update(`${ts}:${body}`, "utf8").digest("hex");
  return `ts=${ts};h1=${signature}`;
}

test("hmacSha256Hex matches node crypto", async () => {
  const value = await hmacSha256Hex(SECRET, "123:{\"ok\":true}");
  const expected = createHmac("sha256", SECRET).update("123:{\"ok\":true}", "utf8").digest("hex");
  assert.equal(value, expected);
});

test("verifyPaddleSignature accepts a valid signature", async () => {
  const body = JSON.stringify({ event_id: "evt_1", event_type: "transaction.completed" });
  const now = 1_800_000_000;
  assert.equal(await verifyPaddleSignature(body, sign(body, now), SECRET, { nowSeconds: now }), true);
});

test("verifyPaddleSignature accepts multiple h1 signatures during rotation", async () => {
  const body = "{\"a\":1}";
  const now = 1_800_000_000;
  const oldSign = sign(body, now, "old_secret").split(";h1=")[1];
  const newHeader = `${sign(body, now)};h1=${oldSign}`;
  assert.equal(await verifyPaddleSignature(body, newHeader, SECRET, { nowSeconds: now }), true);
});

test("verifyPaddleSignature rejects tampered body, wrong secret and stale timestamps", async () => {
  const body = "{\"a\":1}";
  const now = 1_800_000_000;
  const header = sign(body, now);
  assert.equal(await verifyPaddleSignature("{\"a\":2}", header, SECRET, { nowSeconds: now }), false);
  assert.equal(await verifyPaddleSignature(body, sign(body, now, "wrong_secret"), SECRET, { nowSeconds: now }), false);
  assert.equal(await verifyPaddleSignature(body, header, SECRET, { nowSeconds: now + 301 }), false);
  assert.equal(await verifyPaddleSignature(body, "", SECRET, { nowSeconds: now }), false);
  assert.equal(await verifyPaddleSignature(body, "garbage", SECRET, { nowSeconds: now }), false);
});

test("license id and term helpers", () => {
  assert.equal(formatLicenseId(2026, 1), "WBA-2026-0001");
  assert.equal(formatLicenseId(2026, 1234), "WBA-2026-1234");
  assert.equal(termEndDate("2026-12-28T15:30:00.000Z"), "2027-12-27");
  assert.equal(termEndDate("2027-01-15T00:00:00.000Z"), "2028-01-14");
  assert.equal(moneyFromCents("19900"), "199.00");
  assert.equal(moneyFromCents("9950"), "99.50");
  assert.equal(moneyFromCents(null), "0.00");
});

test("certificate data and rendering include accepted order and license details", () => {
  const data = buildCertificateData({
    tx: {
      id: "txn_01test",
      customer_email: "buyer@example.com",
      subscription_id: "sub_01test",
      currency_code: "USD",
      invoice_number: "INV-10001",
      details: { totals: { grand_total: "19900", currency_code: "USD" } },
    },
    customer: { email: "buyer@example.com", name: "ACME <Sp. z o.o.>" },
    licenseId: "WBA-2026-0001",
    issuedAt: "2026-12-28T10:00:00.000Z",
    customData: {
      terms_version: "2027-01-01",
      license_version: "2027-01-01",
      checkout_reference: "ref-123",
      accepted_at: "2026-12-28T09:59:00.000Z",
    },
    env: {
      PUBLIC_SITE_URL: "https://webbotauth.codeblinders.dev",
      SUPPORT_EMAIL: "support@codeblinders.dev",
      ADMIN_EMAIL: "sales@codeblinders.dev",
    },
  });
  assert.equal(data.termStart, "2026-12-28");
  assert.equal(data.termEnd, "2027-12-27");
  assert.equal(data.amount, "199.00");
  assert.equal(data.checkoutReference, "ref-123");

  const text = renderCertificateText(data);
  assert.match(text, /License ID:\s+WBA-2026-0001/);
  assert.match(text, /Term:\s+2026-12-28 to 2027-12-27 \(12 months\)/);
  assert.match(text, /Purchase reference: txn_01test/);
  assert.match(text, /VAT ID:\s+PL7773396742/);
  assert.match(text, /Terms version:\s+2027-01-01/);
  assert.match(text, /License version:\s+2027-01-01/);
  assert.match(text, /License scope:\s+Commercial License/);
  assert.match(text, /USD 1,000,000 Annual Gross\s+Revenue/);
  assert.match(text, /Small Business License is self-certified/);
  assert.match(text, /Pricing\/licenses:\s+https:\/\/webbotauth\.codeblinders\.dev\/pricing\.html/);
  assert.doesNotMatch(text, /Community License/);

  const html = renderCertificateHtml(data);
  assert.match(html, /WBA-2026-0001/);
  assert.match(html, /ACME &lt;Sp\. z o\.o\.&gt;/);
  assert.match(html, /2027-12-27/);
  assert.match(html, /2027-01-01/);
  assert.match(html, /USD 1,000,000 Annual Gross Revenue/);
  assert.match(html, /Small Business License is self-certified/);
  assert.match(html, /https:\/\/webbotauth\.codeblinders\.dev\/pricing\.html/);
  assert.doesNotMatch(html, /Community License/);
  assert.doesNotMatch(html, /ACME <Sp/);
  assert.equal(escapeHtml("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
});

test("license email clearly highlights the License ID and explains how to use it", () => {
  const license = {
    license_id: "WBA-2026-0001",
    customer_email: "buyer@example.com",
    customer_name: "ACME <Sp. z o.o.>",
    licensed_entity: "ACME <Sp. z o.o.>",
    tier: "Commercial Standard",
    amount_cents: 19900,
    currency_code: "USD",
    term_start: "2026-12-28",
    term_end: "2027-12-27",
    invoice_number: "169599-10005",
    paddle_transaction_id: "txn_01test",
    terms_version: "2027-01-01",
    license_version: "2027-01-01",
  };
  const managementHtml = '<div id="manage">Manage your subscription</div>';
  const managementText = "Manage your subscription: https://example.test/manage";
  const html = renderLicenseEmailHtml(license, managementHtml, {
    PUBLIC_SITE_URL: "https://webbotauth.codeblinders.dev",
    SUPPORT_EMAIL: "support@codeblinders.dev",
    ADMIN_EMAIL: "sales@codeblinders.dev",
  });
  assert.match(html, /Your license ID/);
  assert.match(html, /WBA-2026-0001/);
  assert.match(html, /Enter this License ID in your WebBotAuth configuration/);
  assert.match(html, /required configuration step/);
  assert.match(html, /does not validate or enforce/);
  assert.match(html, /options\.LicenseId = "WBA-2026-0001";/);
  assert.match(html, /ACME &lt;Sp\. z o\.o\.&gt;/);
  assert.match(html, /Manage your subscription/);
  assert.match(html, /2026-12-28 to 2027-12-27/);
  assert.match(html, /2027-01-01 \/ 2027-01-01/);
  assert.match(html, /USD 1,000,000 Annual Gross Revenue/);
  assert.match(html, /https:\/\/webbotauth\.codeblinders\.dev\/pricing\.html/);
  assert.doesNotMatch(html, /Community License/);

  const text = renderLicenseEmailText(license, managementText, {
    PUBLIC_SITE_URL: "https://webbotauth.codeblinders.dev",
    SUPPORT_EMAIL: "support@codeblinders.dev",
    ADMIN_EMAIL: "sales@codeblinders.dev",
  });
  assert.match(text, /YOUR LICENSE ID: WBA-2026-0001/);
  assert.match(text, /Enter this License ID in your WebBotAuth configuration/);
  assert.match(text, /required configuration step/);
  assert.match(text, /does not validate or enforce/);
  assert.match(text, /options\.LicenseId = "WBA-2026-0001";/);
  assert.match(text, /Manage your subscription: https:\/\/example\.test\/manage/);
  assert.match(text, /Terms \/ License:\s+2027-01-01 \/ 2027-01-01/);
  assert.match(text, /License scope:\s+Commercial License/);
  assert.match(text, /USD 1,000,000 Annual Gross Revenue/);
  assert.match(text, /Pricing\/licenses:\s+https:\/\/webbotauth\.codeblinders\.dev\/pricing\.html/);
  assert.doesNotMatch(text, /Community License/);
});

test("toBase64Utf8 round-trips Polish characters", () => {
  const value = "Łódzka 103 — zażółć";
  const encoded = toBase64Utf8(value);
  const decoded = Buffer.from(encoded, "base64").toString("utf8");
  assert.equal(decoded, value);
});
