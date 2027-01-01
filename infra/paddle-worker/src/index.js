// WebBotAuth license fulfillment Worker.
// Paddle webhook -> certificate generation -> Resend email -> D1 register.
// Secrets (set with `wrangler secret put`): PADDLE_API_KEY, PADDLE_WEBHOOK_SECRET, RESEND_API_KEY.

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const DEFAULT_SIGNATURE_TOLERANCE_SECONDS = 300;
const PROCESSING_STALE_MINUTES = 10;
const HEALTH_ALERT_RETRY_MINUTES = 5;
const HEALTH_ALERT_REPEAT_HOURS = 24;

export function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...extraHeaders } });
}

function toHex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function hmacSha256Hex(secret, payload) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return toHex(signature);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text)));
  return toHex(digest);
}

function constantTimeEqualHex(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Verify Paddle-Signature: header format `ts=<unix>;h1=<hex>`, signed payload `<ts>:<rawBody>`.
 * The raw request body must not be parsed or transformed before calling this function.
 */
export async function verifyPaddleSignature(rawBody, signatureHeader, secret, options = {}) {
  if (!rawBody || !signatureHeader || !secret) return false;
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_SIGNATURE_TOLERANCE_SECONDS;

  let timestamp = "";
  const signatures = [];
  for (const part of String(signatureHeader).split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key === "ts") timestamp = value;
    else if (key === "h1" && value) signatures.push(value.toLowerCase());
  }
  if (!/^\d+$/.test(timestamp) || signatures.length === 0) return false;
  if (Math.abs(nowSeconds - Number(timestamp)) > toleranceSeconds) return false;

  const expected = await hmacSha256Hex(secret, `${timestamp}:${rawBody}`);
  return signatures.some((candidate) => constantTimeEqualHex(candidate, expected));
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatLicenseId(year, number) {
  return `WBA-${year}-${String(number).padStart(4, "0")}`;
}

export function termEndDate(issuedAt) {
  // 12-month term: 2027-01-01 -> 2027-12-31 (inclusive first/last day).
  const start = new Date(issuedAt);
  if (Number.isNaN(start.getTime())) throw new Error(`Invalid date: ${issuedAt}`);
  const end = new Date(Date.UTC(start.getUTCFullYear() + 1, start.getUTCMonth(), start.getUTCDate() - 1));
  return end.toISOString().slice(0, 10);
}

export function dateOnly(iso) {
  return String(iso || "").slice(0, 10);
}

export function moneyFromCents(value) {
  const n = Number(value);
  return Number.isFinite(n) ? (n / 100).toFixed(2) : "0.00";
}

export function toBase64Utf8(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

export function redactSecrets(value, maxLength = 500) {
  let text = String(value ?? "");
  text = text.replace(/Bearer\s+[^\s"',;]+/gi, "Bearer [redacted]");
  text = text.replace(/\bpdl_[A-Za-z0-9_]+/g, "[redacted_paddle]");
  text = text.replace(/\bre_[A-Za-z0-9_]+/g, "[redacted_resend]");
  text = text.replace(/\bwhsec_[A-Za-z0-9_]+/g, "[redacted_secret]");
  text = text.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[redacted_email]");
  return text.slice(0, maxLength);
}

export function allowedPriceIds(env = {}) {
  const prices = new Set();
  if (env.STANDARD_PRICE_ID) prices.add(String(env.STANDARD_PRICE_ID).trim());
  for (const part of String(env.ALLOWED_PRICE_IDS || "").split(/[\s,]+/)) {
    const value = part.trim();
    if (value) prices.add(value);
  }
  return prices;
}

export function periodEndFromIso(endsAt) {
  const ms = Date.parse(String(endsAt || ""));
  if (!Number.isFinite(ms)) return null;
  return new Date(ms - 86_400_000).toISOString().slice(0, 10);
}

export function termDurationMonths(termStart, termEnd) {
  const start = new Date(`${termStart}T00:00:00.000Z`);
  const end = new Date(`${termEnd}T00:00:00.000Z`);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return null;
  const endExclusive = new Date(end.getTime() + 86_400_000);
  let months = (endExclusive.getUTCFullYear() - start.getUTCFullYear()) * 12 + (endExclusive.getUTCMonth() - start.getUTCMonth());
  if (endExclusive.getUTCDate() < start.getUTCDate()) months -= 1;
  return months > 0 ? months : null;
}

export function termNote(d) {
  const months = termDurationMonths(d.termStart, d.termEnd);
  return months ? ` (${months} month${months === 1 ? "" : "s"})` : "";
}

export function buildCertificateData({ tx, customer, licenseId, issuedAt, customData, env, termStart, termEnd, latestRenewal }) {
  const totals = tx.details?.totals || {};
  const customerEmail = customer?.email || tx.customer_email || "";
  const licenseeName = customer?.name || customerEmail;
  const tier = "Commercial Standard";
  const resolvedTermStart = termStart || dateOnly(issuedAt);
  const resolvedTermEnd = termEnd || termEndDate(issuedAt);
  return {
    licenseId,
    issuedAt,
    issuedDate: dateOnly(issuedAt),
    termStart: resolvedTermStart,
    termEnd: resolvedTermEnd,
    tier,
    licenseeName,
    licenseeEmail: customerEmail,
    licensedEntity: licenseeName,
    amount: moneyFromCents(totals.grand_total ?? totals.total ?? 0),
    currency: tx.currency_code || totals.currency_code || "USD",
    transactionId: tx.id || "",
    subscriptionId: tx.subscription_id || "",
    invoiceNumber: tx.invoice_number || "",
    checkoutReference: customData?.checkout_reference || "",
    termsVersion: customData?.terms_version || env.TERMS_VERSION || "",
    licenseVersion: customData?.license_version || env.LICENSE_VERSION || "",
    acceptedAt: customData?.accepted_at || "",
    latestRenewal: latestRenewal || null,
    siteUrl: (env.PUBLIC_SITE_URL || "https://webbotauth.codeblinders.dev").replace(/\/+$/, ""),
    supportEmail: env.SUPPORT_EMAIL || "support@codeblinders.dev",
    adminEmail: env.ADMIN_EMAIL || "sales@codeblinders.dev",
  };
}

export function renderCertificateText(d) {
  return `WebBotAuth Commercial License Certificate
========================================

License ID:         ${d.licenseId}
Issued to:          ${d.licenseeName}
Email:              ${d.licenseeEmail}
Licensed Entity:    ${d.licensedEntity}
Tier:               ${d.tier}
Products:           WebBotAuth, WebBotAuth.HttpClient, WebBotAuth.AspNetCore (1.x)

Term:               ${d.termStart} to ${d.termEnd}${termNote(d)}
Amount paid:        ${d.amount} ${d.currency}
Purchase reference: ${d.transactionId}${d.invoiceNumber ? `\nInvoice number:     ${d.invoiceNumber}` : ""}${d.checkoutReference ? `\nCheckout reference: ${d.checkoutReference}` : ""}${d.subscriptionId ? `\nSubscription ID:    ${d.subscriptionId}` : ""}${d.latestRenewal ? `\nLatest renewal:     ${d.latestRenewal.transactionId} (${d.latestRenewal.date}, ${d.latestRenewal.amount} ${d.latestRenewal.currency})` : ""}
Terms version:      ${d.termsVersion}
License version:    ${d.licenseVersion}
License scope:      Commercial License. Required for organizations (with
                    Affiliates) at or above USD 1,000,000 Annual Gross
                    Revenue; smaller organizations may choose it. The free
                    Small Business License is self-certified.

Included:           Production use by the Licensed Entity, unlimited developers,
                    all updates released during the term, email support
                    (initial response target: 2 business days; support hours
                    9:00-17:00 CET, business days).
Perpetual fallback: Versions delivered during the paid term may continue to
                    be used after expiry under the Commercial License, without
                    new updates or support.

License terms:      ${d.siteUrl}/commercial-license.html
Pricing/licenses:   ${d.siteUrl}/pricing.html
Terms of Service:   ${d.siteUrl}/terms.html
Support:            ${d.supportEmail}

Issued by:          CODE BLINDERS DAWID ALEJSKI, ul. Łódzka 103, 62-060 Witobel, Poland
NIP:                7773396742
VAT ID:             PL7773396742
Issue date:         ${d.issuedDate}
`;
}

export function renderCertificateHtml(d) {
  const row = (label, value) =>
    `<tr><td style="padding:6px 12px 6px 0;color:#555;vertical-align:top;white-space:nowrap;">${escapeHtml(label)}</td><td style="padding:6px 0;color:#111;">${escapeHtml(value)}</td></tr>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>WebBotAuth Commercial License Certificate</title></head>
<body style="margin:0;padding:24px;background:#f5f7fb;font-family:Arial,Helvetica,sans-serif;color:#111;">
  <div style="max-width:680px;margin:0 auto;background:#ffffff;border:1px solid #dfe4ee;border-radius:12px;padding:28px;">
    <div style="font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:#3c5ccf;font-weight:bold;">WebBotAuth</div>
    <h1 style="margin:8px 0 4px;font-size:24px;">Commercial License Certificate</h1>
    <p style="margin:0 0 18px;color:#555;">License ID: <strong>${escapeHtml(d.licenseId)}</strong></p>
    <table style="border-collapse:collapse;width:100%;font-size:14px;">
      ${row("Issued to", d.licenseeName)}
      ${row("Email", d.licenseeEmail)}
      ${row("Licensed Entity", d.licensedEntity)}
      ${row("Tier", d.tier)}
      ${row("Products", "WebBotAuth, WebBotAuth.HttpClient, WebBotAuth.AspNetCore (1.x)")}
      ${row("Term", `${d.termStart} to ${d.termEnd}${termNote(d)}`)}
      ${row("Amount paid", `${d.amount} ${d.currency}`)}
      ${row("Purchase reference", d.transactionId)}
      ${d.invoiceNumber ? row("Invoice number", d.invoiceNumber) : ""}
      ${d.checkoutReference ? row("Checkout reference", d.checkoutReference) : ""}
      ${d.subscriptionId ? row("Subscription ID", d.subscriptionId) : ""}${d.latestRenewal ? `\n      ${row("Latest renewal", `${d.latestRenewal.transactionId} (${d.latestRenewal.date}, ${d.latestRenewal.amount} ${d.latestRenewal.currency})`)}` : ""}
      ${row("Terms version", d.termsVersion)}
      ${row("License version", d.licenseVersion)}
      ${row("License scope", "Commercial License; required for organizations (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue; smaller organizations may choose it")}
    </table>
    <div style="margin-top:18px;font-size:13px;line-height:1.55;color:#333;">
      <p style="margin:0 0 8px;"><strong>License scope:</strong> this certificate covers the Commercial License for the Licensed Entity named above. A Commercial License is required for organizations (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue; smaller organizations may choose it. The free Small Business License is self-certified.</p>
      <p style="margin:0 0 8px;"><strong>Included:</strong> production use by the Licensed Entity, unlimited developers, all updates released during the term, and email support (initial response target: 2 business days; support hours 9:00-17:00 CET, business days).</p>
      <p style="margin:0 0 8px;"><strong>Perpetual fallback:</strong> versions delivered during the paid term may continue to be used after expiry under the Commercial License, without new updates or support.</p>
    </div>
    <p style="margin:18px 0 0;font-size:13px;line-height:1.6;">
      <a href="${escapeHtml(d.siteUrl)}/commercial-license.html" style="color:#2d4fbb;">License terms</a> ·
      <a href="${escapeHtml(d.siteUrl)}/pricing.html" style="color:#2d4fbb;">Pricing &amp; licenses</a> ·
      <a href="${escapeHtml(d.siteUrl)}/terms.html" style="color:#2d4fbb;">Terms of Service</a> ·
      <a href="mailto:${escapeHtml(d.supportEmail)}" style="color:#2d4fbb;">${escapeHtml(d.supportEmail)}</a>
    </p>
    <hr style="border:0;border-top:1px solid #e5e9f2;margin:18px 0;">
    <p style="margin:0;font-size:12px;line-height:1.5;color:#555;">
      Issued by CODE BLINDERS DAWID ALEJSKI, ul. Łódzka 103, 62-060 Witobel, Poland · NIP 7773396742 · VAT ID PL7773396742 · Issue date: ${escapeHtml(d.issuedDate)}<br>
      WebBotAuth is an independent project, not affiliated with OpenAI, Google, Cloudflare or any other bot operator.
    </p>
  </div>
</body></html>`;
}

function normalizePastedSecret(value) {
  return String(value ?? "")
    .trim()
    .replace(/^["']|["']$/g, "")
    .replace(/^Bearer\s+/i, "")
    .trim();
}

export function renderLicenseEmailHtml(license, managementHtml, env = {}) {
  const siteUrl = (env.PUBLIC_SITE_URL || "https://webbotauth.codeblinders.dev").replace(/\/+$/, "");
  const support = env.SUPPORT_EMAIL || "support@codeblinders.dev";
  const admin = env.ADMIN_EMAIL || "sales@codeblinders.dev";
  const licensee = license.licensed_entity || license.customer_name || license.customer_email;
  const greeting = license.customer_name ? `Hi ${license.customer_name},` : "Hello,";
  const amount = `${moneyFromCents(license.amount_cents)} ${license.currency_code || "USD"}`;
  const row = (label, value) =>
    `<tr><td style="padding:7px 14px 7px 0;color:#5b6475;font-size:13px;white-space:nowrap;vertical-align:top;">${escapeHtml(label)}</td><td style="padding:7px 0;color:#111;font-size:13px;vertical-align:top;">${escapeHtml(value)}</td></tr>`;
  const licenseIdEsc = escapeHtml(license.license_id);
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Your WebBotAuth license ${licenseIdEsc}</title></head>
<body style="margin:0;padding:24px 12px;background:#f2f5fb;font-family:Arial,Helvetica,sans-serif;color:#111;">
  <div style="max-width:680px;margin:0 auto;">
    <div style="background:#2d4fbb;color:#ffffff;padding:24px 28px;border-radius:14px 14px 0 0;">
      <div style="font-size:12px;letter-spacing:.14em;text-transform:uppercase;opacity:.85;">WebBotAuth</div>
      <h1 style="margin:6px 0 0;font-size:25px;line-height:1.25;">Your Commercial License is ready</h1>
    </div>
    <div style="background:#ffffff;border:1px solid #dfe4ee;border-top:0;border-radius:0 0 14px 14px;padding:24px 28px;">
      <p style="margin:0 0 16px;font-size:15px;line-height:1.6;">${escapeHtml(greeting)}<br>Thank you for purchasing <strong>WebBotAuth Commercial Standard</strong>. Your license certificate is ready.</p>

      <div style="background:#f3f6ff;border:2px solid #2d4fbb;border-radius:10px;padding:18px 20px;margin:18px 0;text-align:center;">
        <div style="font-size:12px;letter-spacing:.08em;color:#5b6475;text-transform:uppercase;">Your license ID</div>
        <div style="font-family:Consolas,Menlo,monospace;font-size:30px;font-weight:bold;letter-spacing:.04em;color:#1b2f7a;margin:6px 0;">${licenseIdEsc}</div>
        <div style="font-size:13px;line-height:1.5;color:#44506a;">Enter this License ID in your WebBotAuth configuration (see below). This is a required configuration step for licensed deployments; it is not a license key and WebBotAuth does not validate or enforce it at runtime.</div>
      </div>

      <h2 style="font-size:18px;margin:22px 0 8px;">How to use your license ID</h2>
      <ol style="margin:0 0 18px;padding-left:22px;font-size:14px;line-height:1.65;">
        <li><strong>Keep it with your order.</strong> Quote it in emails to support or sales and when renewing — it identifies your license in our register.</li>
        <li><strong>Configure it in code.</strong> Add your License ID to your WebBotAuth configuration as a required configuration step for licensed deployments:
          <pre style="margin:8px 0;padding:12px 14px;background:#f4f6fa;border:1px solid #dfe4ee;border-radius:8px;font-family:Consolas,Menlo,monospace;font-size:13px;overflow:auto;">options.LicenseId = "${licenseIdEsc}";</pre>
          <span style="color:#44506a;">Set it wherever WebBotAuth is configured: <code>UseWebBotAuth</code>, <code>AddWebBotAuthDirectoryResolver</code>, <code>WebBotAuthSigningHandlerOptions</code> and the other options classes. It is not a license key and WebBotAuth does not validate or enforce it at runtime.</span>
        </li>
        <li><strong>Install and start building.</strong> Add <code>WebBotAuth.AspNetCore</code> for an origin or <code>WebBotAuth.HttpClient</code> for a bot/agent. See the <a href="${escapeHtml(siteUrl)}/docs.html" style="color:#2d4fbb;">quickstart guide</a>; your full certificate is attached to this email.</li>
      </ol>

      <h2 style="font-size:18px;margin:22px 0 8px;">License summary</h2>
      <table style="border-collapse:collapse;width:100%;font-size:13px;">
        ${row("License ID", license.license_id)}
        ${row("Tier", license.tier || "Commercial Standard")}
        ${row("Licensed Entity", licensee)}
        ${row("Email", license.customer_email)}
        ${row("Amount paid", amount)}
        ${row("Term", `${license.term_start} to ${license.term_end} (12 months)`)}
        ${license.invoice_number ? row("Invoice number", license.invoice_number) : ""}
        ${row("Purchase reference", license.paddle_transaction_id)}
        ${row("Terms / License version", `${license.terms_version || ""} / ${license.license_version || ""}`)}
        ${row("License scope", "Commercial License; required for organizations (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue; smaller organizations may choose it")}
      </table>

      ${managementHtml || ""}

      <p style="margin:18px 0 0;font-size:13px;line-height:1.6;color:#44506a;">Questions about using or installing WebBotAuth? Contact <a href="mailto:${escapeHtml(support)}" style="color:#2d4fbb;">${escapeHtml(support)}</a> or <a href="mailto:${escapeHtml(admin)}" style="color:#2d4fbb;">${escapeHtml(admin)}</a>. See also the <a href="${escapeHtml(siteUrl)}/commercial-license.html" style="color:#2d4fbb;">Commercial License</a>, <a href="${escapeHtml(siteUrl)}/pricing.html" style="color:#2d4fbb;">Pricing &amp; licenses</a>, <a href="${escapeHtml(siteUrl)}/terms.html" style="color:#2d4fbb;">Terms of Service</a> and <a href="${escapeHtml(siteUrl)}/refunds.html" style="color:#2d4fbb;">Refund Policy</a>.</p>
    </div>
    <div style="padding:16px 28px 0;font-size:11px;line-height:1.5;color:#6b7280;">
      CODE BLINDERS DAWID ALEJSKI, ul. Łódzka 103, 62-060 Witobel, Poland · NIP 7773396742 · VAT ID PL7773396742<br>
      WebBotAuth is an independent project, not affiliated with OpenAI, Google, Cloudflare or any other bot operator.
    </div>
  </div>
</body></html>`;
}

export function renderLicenseEmailText(license, managementText, env = {}) {
  const siteUrl = (env.PUBLIC_SITE_URL || "https://webbotauth.codeblinders.dev").replace(/\/+$/, "");
  const support = env.SUPPORT_EMAIL || "support@codeblinders.dev";
  const admin = env.ADMIN_EMAIL || "sales@codeblinders.dev";
  const licensee = license.licensed_entity || license.customer_name || license.customer_email;
  const amount = `${moneyFromCents(license.amount_cents)} ${license.currency_code || "USD"}`;
  return `YOUR LICENSE ID: ${license.license_id}
Enter this License ID in your WebBotAuth configuration (see below). This is a required configuration step for licensed deployments; it is not a license key and WebBotAuth does not validate or enforce it at runtime.

HOW TO USE YOUR LICENSE ID
1. Keep it with your order and quote it in emails to support/sales or when renewing.
2. Configure it in code as options.LicenseId = "${license.license_id}"; (UseWebBotAuth, AddWebBotAuthDirectoryResolver, WebBotAuthSigningHandlerOptions, etc.). This is a required configuration step for licensed deployments; it is not a license key and WebBotAuth does not validate or enforce it at runtime.
3. Install WebBotAuth.AspNetCore (origin) or WebBotAuth.HttpClient (bot). Quickstart: ${siteUrl}/docs.html

LICENSE SUMMARY
License ID:         ${license.license_id}
Tier:               ${license.tier || "Commercial Standard"}
Licensed Entity:    ${license.customer_email ? licensee : licensee}
Email:              ${license.customer_email}
Amount paid:        ${amount}
Term:               ${license.term_start} to ${license.term_end} (12 months)
${license.invoice_number ? `Invoice number:     ${license.invoice_number}\n` : ""}Purchase reference: ${license.paddle_transaction_id}
Terms / License:    ${license.terms_version || ""} / ${license.license_version || ""}
License scope:      Commercial License; required for organizations (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue; smaller organizations may choose it
${managementText || ""}
Questions? ${support} or ${admin}
Commercial License: ${siteUrl}/commercial-license.html
Pricing/licenses:   ${siteUrl}/pricing.html
Terms of Service:   ${siteUrl}/terms.html
Refund Policy:      ${siteUrl}/refunds.html

CODE BLINDERS DAWID ALEJSKI, ul. Łódzka 103, 62-060 Witobel, Poland · NIP 7773396742 · VAT ID PL7773396742
Your full certificate is attached (WebBotAuth-License-${license.license_id}.txt and .html).
`;
}

async function paddleFetch(env, path, init = {}, fetchImpl = fetch) {
  const apiKey = normalizePastedSecret(env.PADDLE_API_KEY);
  if (!apiKey) throw new Error("PADDLE_API_KEY is not configured");
  if (!/^pdl_(sdbx|live)_apikey_[A-Za-z0-9_]+$/.test(apiKey)) {
    throw new Error("PADDLE_API_KEY format is invalid: expected pdl_sdbx_apikey_... (sandbox) or pdl_live_apikey_... (live); remove quotes, spaces, newlines or the Bearer prefix");
  }
  const base = (env.PADDLE_API_BASE || "https://api.paddle.com").replace(/\/+$/, "");
  const headers = {
    Authorization: `Bearer ${apiKey}`,
    Accept: "application/json",
    ...(init.body ? { "Content-Type": "application/json" } : {}),
    ...(init.headers || {}),
  };
  const response = await fetchImpl(`${base}${path}`, { ...init, headers });
  const text = await response.text();
  let body;
  try {
    body = text ? JSON.parse(text) : {};
  } catch {
    body = text;
  }
  if (!response.ok) {
    throw new Error(`Paddle API ${response.status} ${path}: ${typeof body === "string" ? body.slice(0, 500) : JSON.stringify(body).slice(0, 500)}`);
  }
  return body?.data ?? body;
}

async function sendEmail(env, { to, subject, html, text, attachments = [], bcc }, fetchImpl = fetch) {
  if (!env.RESEND_API_KEY) throw new Error("RESEND_API_KEY is not configured");
  const payload = {
    from: env.MAIL_FROM || "WebBotAuth <sales@codeblinders.dev>",
    to: Array.isArray(to) ? to : [to],
    subject,
    html,
    text,
  };
  if (bcc && (Array.isArray(bcc) ? bcc.length : bcc)) payload.bcc = Array.isArray(bcc) ? bcc : [bcc];
  if (attachments.length) payload.attachments = attachments;
  const response = await fetchImpl("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
  const bodyText = await response.text();
  if (!response.ok) throw new Error(`Resend API ${response.status}: ${bodyText.slice(0, 500)}`);
  return JSON.parse(bodyText);
}

export function createPaddleClient(env, fetchImpl = fetch) {
  const request = (path, init = {}) => paddleFetch(env, path, init, fetchImpl);
  return {
    getTransaction(id) {
      return request(`/transactions/${encodeURIComponent(id)}`);
    },
    getCustomer(id) {
      return request(`/customers/${encodeURIComponent(id)}`);
    },
    getSubscription(id) {
      return request(`/subscriptions/${encodeURIComponent(id)}`);
    },
    cancelSubscription(id) {
      return request(`/subscriptions/${encodeURIComponent(id)}/cancel`, {
        method: "POST",
        body: JSON.stringify({ effective_from: "immediately" }),
      });
    },
  };
}

function resolveDeps(env, deps = {}) {
  return {
    env,
    db: deps.db || env.DB,
    paddle: deps.paddle || createPaddleClient(env),
    mail: deps.mail || { send: (msg) => sendEmail(env, msg) },
    clock: deps.clock || { now: () => new Date() },
  };
}

function adminAddress(env) {
  return env.ADMIN_EMAIL || "sales@codeblinders.dev";
}

function adminBcc(env, customerEmail) {
  const admin = env.ADMIN_EMAIL;
  return admin && admin.toLowerCase() !== String(customerEmail || "").toLowerCase() ? [admin] : [];
}

function maxIso(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  return a >= b ? a : b;
}

function eventOccurredAt(event, ctx) {
  return event?.occurred_at || ctx.clock.now().toISOString();
}

function utcDateFrom(iso, ctx) {
  const value = String(iso || "");
  if (/^\d{4}-\d{2}-\d{2}/.test(value)) return value.slice(0, 10);
  return ctx.clock.now().toISOString().slice(0, 10);
}

async function buildManagementSection(env, license, paddle) {
  const siteUrl = (env.PUBLIC_SITE_URL || "https://webbotauth.codeblinders.dev").replace(/\/+$/, "");
  const adminEmail = adminAddress(env);
  let manageUrl = "";
  if (license.paddle_subscription_id && paddle?.getSubscription) {
    try {
      const subscription = await paddle.getSubscription(license.paddle_subscription_id);
      const urls = subscription?.management_urls || {};
      manageUrl = urls.view_subscription || urls.cancel || "";
    } catch (error) {
      console.error("Subscription management link fetch failed", redactSecrets(error?.message || error));
    }
  }
  const link = manageUrl || "https://paddle.net/";
  const linkText = manageUrl
    ? "View or cancel your subscription in the Paddle customer portal"
    : "Open the Paddle customer portal (sign in with the email used at checkout)";
  const text = `\nManage your subscription\n${linkText}: ${link}\nCancelling stops future renewals. Your current paid term remains active until ${license.term_end}.\nFor refunds, see ${siteUrl}/refunds.html or email ${adminEmail}.\n`;
  const html = `<div style="max-width:680px;margin:12px auto 0;padding:14px 16px;background:#f0f4ff;border:1px solid #cfd9f5;border-radius:12px;font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:1.6;color:#111;"><strong>Manage your subscription</strong><br><a href="${escapeHtml(link)}" style="color:#2d4fbb;">${escapeHtml(linkText)}</a><br>Cancelling stops future renewals. Your current paid term remains active until ${escapeHtml(license.term_end)}.<br>For refunds, see <a href="${escapeHtml(siteUrl)}/refunds.html" style="color:#2d4fbb;">the Refund Policy</a> or email <a href="mailto:${escapeHtml(adminEmail)}" style="color:#2d4fbb;">${escapeHtml(adminEmail)}</a>.</div>`;
  return { text, html };
}

async function getLicenseById(ctx, licenseId) {
  return ctx.db.prepare("SELECT * FROM licenses WHERE license_id = ?").bind(licenseId).first();
}

async function sendLicenseEmail(env, license, ctx) {
  // Never send an initial certificate for a licence that is already revoked (for example
  // an initial email failure followed by a refund before Paddle retries the event).
  const initial = (await getLicenseById(ctx, license.license_id)) || license;
  if (initial.status === "revoked") return { sent: false, revoked: true };
  const management = await buildManagementSection(env, initial, ctx.paddle);
  // Re-read after the potentially awaited management-link lookup right before sending.
  const fresh = await getLicenseById(ctx, license.license_id);
  if (!fresh) return { sent: false, missing: true };
  if (fresh.status === "revoked") return { sent: false, revoked: true };
  const bccAdmin = adminBcc(env, fresh.customer_email);
  const response = await ctx.mail.send({
    to: fresh.customer_email,
    bcc: bccAdmin,
    subject: `Your WebBotAuth license ${fresh.license_id} — certificate and next steps`,
    html: renderLicenseEmailHtml(fresh, management.html, env),
    text: renderLicenseEmailText(fresh, management.text, env),
    attachments: [
      {
        filename: `WebBotAuth-License-${fresh.license_id}.txt`,
        content: toBase64Utf8(fresh.certificate_text),
      },
      {
        filename: `WebBotAuth-Certificate-${fresh.license_id}.html`,
        content: toBase64Utf8(fresh.certificate_html),
      },
    ],
  });
  const now = ctx.clock.now().toISOString();
  const updated = await ctx.db.prepare(
    "UPDATE licenses SET email_sent_at = ?, resend_email_id = ?, status = CASE WHEN status = 'pending' THEN 'active' ELSE status END, status_updated_at = CASE WHEN status = 'pending' THEN ? ELSE status_updated_at END WHERE license_id = ? AND status <> 'revoked'",
  )
    .bind(now, response?.id || null, now, fresh.license_id)
    .run();
  if (!updated.meta?.changes) {
    return { sent: true, revoked: true };
  }
  await ctx.db.prepare(
    "UPDATE license_transactions SET email_sent_at = ?, email_kind = 'initial' WHERE transaction_id = ? AND kind = 'initial'",
  )
    .bind(now, fresh.paddle_transaction_id)
    .run();
  return { sent: true, revoked: false };
}

export function renderRenewalEmailHtml(license, renewal, managementHtml, env = {}) {
  const siteUrl = (env.PUBLIC_SITE_URL || "https://webbotauth.codeblinders.dev").replace(/\/+$/, "");
  const support = env.SUPPORT_EMAIL || "support@codeblinders.dev";
  const admin = env.ADMIN_EMAIL || "sales@codeblinders.dev";
  const licensee = license.licensed_entity || license.customer_name || license.customer_email;
  const greeting = license.customer_name ? `Hi ${license.customer_name},` : "Hello,";
  const renewalAmount = `${renewal.amount} ${renewal.currency || license.currency_code || "USD"}`;
  const term = `${license.term_start} to ${license.term_end}${termNote({ termStart: license.term_start, termEnd: license.term_end })}`;
  const row = (label, value) =>
    `<tr><td style="padding:7px 14px 7px 0;color:#5b6475;font-size:13px;white-space:nowrap;vertical-align:top;">${escapeHtml(label)}</td><td style="padding:7px 0;color:#111;font-size:13px;vertical-align:top;">${escapeHtml(value)}</td></tr>`;
  const licenseIdEsc = escapeHtml(license.license_id);
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Your WebBotAuth license ${licenseIdEsc} was renewed</title></head>
<body style="margin:0;padding:24px 12px;background:#f2f5fb;font-family:Arial,Helvetica,sans-serif;color:#111;">
  <div style="max-width:680px;margin:0 auto;">
    <div style="background:#2d4fbb;color:#ffffff;padding:24px 28px;border-radius:14px 14px 0 0;">
      <div style="font-size:12px;letter-spacing:.14em;text-transform:uppercase;opacity:.85;">WebBotAuth</div>
      <h1 style="margin:6px 0 0;font-size:25px;line-height:1.25;">Your Commercial License has been renewed</h1>
    </div>
    <div style="background:#ffffff;border:1px solid #dfe4ee;border-top:0;border-radius:0 0 14px 14px;padding:24px 28px;">
      <p style="margin:0 0 16px;font-size:15px;line-height:1.6;">${escapeHtml(greeting)}<br>Thank you for renewing <strong>WebBotAuth Commercial Standard</strong>. Your updated license certificate is attached.</p>

      <div style="background:#f3f6ff;border:2px solid #2d4fbb;border-radius:10px;padding:18px 20px;margin:18px 0;text-align:center;">
        <div style="font-size:12px;letter-spacing:.08em;color:#5b6475;text-transform:uppercase;">Your license ID</div>
        <div style="font-family:Consolas,Menlo,monospace;font-size:30px;font-weight:bold;letter-spacing:.04em;color:#1b2f7a;margin:6px 0;">${licenseIdEsc}</div>
        <div style="font-size:13px;line-height:1.5;color:#44506a;">Enter this License ID in your WebBotAuth configuration (see below). This is a required configuration step for licensed deployments; it is not a license key and WebBotAuth does not validate or enforce it at runtime.</div>
      </div>

      <h2 style="font-size:18px;margin:22px 0 8px;">Renewal summary</h2>
      <table style="border-collapse:collapse;width:100%;font-size:13px;">
        ${row("License ID", license.license_id)}
        ${row("Tier", license.tier || "Commercial Standard")}
        ${row("Licensed Entity", licensee)}
        ${row("Email", license.customer_email)}
        ${row("Renewal reference", renewal.transactionId)}
        ${row("Renewal date", renewal.date)}
        ${row("Renewal amount", renewalAmount)}
        ${row("Current term", term)}
        ${row("Purchase reference", license.paddle_transaction_id)}
        ${row("Terms / License version", `${license.terms_version || ""} / ${license.license_version || ""}`)}
        ${row("License scope", "Commercial License; required for organizations (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue; smaller organizations may choose it")}
      </table>

      <p style="margin:16px 0 0;font-size:14px;line-height:1.6;">Keep using the same License ID in your WebBotAuth configuration; no code change is needed for the renewal. The updated certificate attached to this email replaces the previous copy for your records.</p>

      ${managementHtml || ""}

      <p style="margin:18px 0 0;font-size:13px;line-height:1.6;color:#44506a;">Questions about using or installing WebBotAuth? Contact <a href="mailto:${escapeHtml(support)}" style="color:#2d4fbb;">${escapeHtml(support)}</a> or <a href="mailto:${escapeHtml(admin)}" style="color:#2d4fbb;">${escapeHtml(admin)}</a>. See also the <a href="${escapeHtml(siteUrl)}/commercial-license.html" style="color:#2d4fbb;">Commercial License</a>, <a href="${escapeHtml(siteUrl)}/pricing.html" style="color:#2d4fbb;">Pricing &amp; licenses</a>, <a href="${escapeHtml(siteUrl)}/terms.html" style="color:#2d4fbb;">Terms of Service</a> and <a href="${escapeHtml(siteUrl)}/refunds.html" style="color:#2d4fbb;">Refund Policy</a>.</p>
    </div>
    <div style="padding:16px 28px 0;font-size:11px;line-height:1.5;color:#6b7280;">
      CODE BLINDERS DAWID ALEJSKI, ul. Łódzka 103, 62-060 Witobel, Poland · NIP 7773396742 · VAT ID PL7773396742<br>
      WebBotAuth is an independent project, not affiliated with OpenAI, Google, Cloudflare or any other bot operator.
    </div>
  </div>
</body></html>`;
}

export function renderRenewalEmailText(license, renewal, managementText, env = {}) {
  const siteUrl = (env.PUBLIC_SITE_URL || "https://webbotauth.codeblinders.dev").replace(/\/+$/, "");
  const support = env.SUPPORT_EMAIL || "support@codeblinders.dev";
  const admin = env.ADMIN_EMAIL || "sales@codeblinders.dev";
  const licensee = license.licensed_entity || license.customer_name || license.customer_email;
  const renewalAmount = `${renewal.amount} ${renewal.currency || license.currency_code || "USD"}`;
  const term = `${license.term_start} to ${license.term_end}${termNote({ termStart: license.term_start, termEnd: license.term_end })}`;
  return `YOUR LICENSE ID: ${license.license_id}
Enter this License ID in your WebBotAuth configuration (see below). This is a required configuration step for licensed deployments; it is not a license key and WebBotAuth does not validate or enforce it at runtime.

YOUR SUBSCRIPTION HAS BEEN RENEWED
Thank you for renewing WebBotAuth Commercial Standard. Your updated certificate is attached.
Keep using the same License ID in your configuration; no code change is needed for the renewal.

RENEWAL SUMMARY
License ID:         ${license.license_id}
Tier:               ${license.tier || "Commercial Standard"}
Licensed Entity:    ${licensee}
Email:              ${license.customer_email}
Renewal reference:  ${renewal.transactionId}
Renewal date:       ${renewal.date}
Renewal amount:     ${renewalAmount}
Current term:       ${term}
Purchase reference: ${license.paddle_transaction_id}
Terms / License:    ${license.terms_version || ""} / ${license.license_version || ""}
License scope:      Commercial License; required for organizations (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue; smaller organizations may choose it
${managementText || ""}
Questions? ${support} or ${admin}
Commercial License: ${siteUrl}/commercial-license.html
Pricing/licenses:   ${siteUrl}/pricing.html
Terms of Service:   ${siteUrl}/terms.html
Refund Policy:      ${siteUrl}/refunds.html

CODE BLINDERS DAWID ALEJSKI, ul. Łódzka 103, 62-060 Witobel, Poland · NIP 7773396742 · VAT ID PL7773396742
Your full certificate is attached (WebBotAuth-License-${license.license_id}.txt and .html).
`;
}

async function sendRenewalEmail(env, license, renewal, ctx) {
  const initial = (await getLicenseById(ctx, license.license_id)) || license;
  if (initial.status === "revoked") return { sent: false, revoked: true };
  const management = await buildManagementSection(env, initial, ctx.paddle);
  // Re-read after the potentially awaited management-link lookup right before sending.
  const fresh = await getLicenseById(ctx, license.license_id);
  if (!fresh) return { sent: false, missing: true };
  if (fresh.status === "revoked") return { sent: false, revoked: true };
  const bccAdmin = adminBcc(env, fresh.customer_email);
  const response = await ctx.mail.send({
    to: fresh.customer_email,
    bcc: bccAdmin,
    subject: `Your WebBotAuth license ${fresh.license_id} renewed — updated certificate`,
    html: renderRenewalEmailHtml(fresh, renewal, management.html, env),
    text: renderRenewalEmailText(fresh, renewal, management.text, env),
    attachments: [
      {
        filename: `WebBotAuth-License-${fresh.license_id}.txt`,
        content: toBase64Utf8(fresh.certificate_text),
      },
      {
        filename: `WebBotAuth-Certificate-${fresh.license_id}.html`,
        content: toBase64Utf8(fresh.certificate_html),
      },
    ],
  });
  const now = ctx.clock.now().toISOString();
  await ctx.db.prepare(
    "UPDATE license_transactions SET email_sent_at = ?, email_kind = 'renewal' WHERE transaction_id = ? AND kind = 'renewal'",
  )
    .bind(now, renewal.transactionId)
    .run();
  return { sent: true, revoked: false, response };
}

function renewalFromLedger(ledger) {
  return {
    transactionId: ledger.transaction_id,
    date: dateOnly(ledger.created_at),
    amount: moneyFromCents(ledger.amount_cents),
    currency: ledger.currency_code || "USD",
  };
}

async function sendRenewalEmailForLedger(ctx, license, ledger) {
  return sendRenewalEmail(ctx.env, license, renewalFromLedger(ledger), ctx);
}

async function insertInitialLedger(ctx, license) {
  const now = ctx.clock.now().toISOString();
  await ctx.db.prepare(
    `INSERT INTO license_transactions (
      transaction_id, license_id, paddle_subscription_id, paddle_customer_id, kind, price_id,
      amount_cents, currency_code, period_start, period_end, event_id, email_sent_at, email_kind, created_at
    ) VALUES (?, ?, ?, ?, 'initial', ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(transaction_id) DO NOTHING`,
  )
    .bind(
      license.paddle_transaction_id,
      license.license_id,
      license.paddle_subscription_id || null,
      license.paddle_customer_id || null,
      license.price_id || null,
      license.amount_cents ?? null,
      license.currency_code || null,
      license.term_start || null,
      license.term_end || null,
      null,
      license.email_sent_at || null,
      license.email_sent_at ? "initial" : null,
      license.issued_at || now,
    )
    .run();
}

async function ensureInitialLedger(ctx, license) {
  const existing = await ctx.db.prepare("SELECT transaction_id FROM license_transactions WHERE transaction_id = ?")
    .bind(license.paddle_transaction_id)
    .first();
  if (existing) return;
  await insertInitialLedger(ctx, license);
}

// ---------------------------------------------------------------------------
// Durable admin alerts (outbox)
// ---------------------------------------------------------------------------

async function insertAlert(ctx, alert) {
  const now = ctx.clock.now().toISOString();
  // Alert subjects/bodies can embed free-form provider fields (for example adjustment.reason);
  // redact once here so nothing unredacted is ever persisted or sent from the outbox.
  const subject = redactSecrets(alert.subject, 500);
  const body = redactSecrets(alert.body, 4000);
  await ctx.db.prepare(
    `INSERT INTO alerts (dedupe_key, kind, severity, event_id, license_id, subject, body, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?) ON CONFLICT(dedupe_key) DO NOTHING`,
  )
    .bind(
      alert.dedupeKey,
      alert.kind,
      alert.severity || "warning",
      alert.eventId || null,
      alert.licenseId || null,
      subject,
      body,
      now,
    )
    .run();
  return ctx.db.prepare("SELECT * FROM alerts WHERE dedupe_key = ?").bind(alert.dedupeKey).first();
}

async function attemptAlertDelivery(ctx, alert) {
  if (!alert || alert.status === "sent") return alert;
  const now = ctx.clock.now().toISOString();
  try {
    await ctx.mail.send({
      to: adminAddress(ctx.env),
      subject: `[WebBotAuth ${alert.severity === "critical" ? "CRITICAL" : "admin"}] ${alert.subject}`,
      text: alert.body,
      html: `<pre style="white-space:pre-wrap;font-family:Consolas,monospace;font-size:13px;">${escapeHtml(alert.body)}</pre>`,
    });
    await ctx.db.prepare(
      "UPDATE alerts SET status = 'sent', attempts = attempts + 1, last_attempt_at = ?, sent_at = ?, last_error = NULL WHERE id = ?",
    )
      .bind(now, now, alert.id)
      .run();
    return { ...alert, status: "sent", sent_at: now, last_error: null };
  } catch (error) {
    const message = redactSecrets(error?.message || error);
    console.error("Admin alert failed", alert.kind, message);
    try {
      await ctx.db.prepare(
        "UPDATE alerts SET status = 'failed', attempts = attempts + 1, last_attempt_at = ?, last_error = ? WHERE id = ?",
      )
        .bind(now, message, alert.id)
        .run();
    } catch (dbError) {
      console.error("Alert status update failed", redactSecrets(dbError?.message || dbError));
    }
    return { ...alert, status: "failed", last_error: message };
  }
}

async function raiseAlert(ctx, alert) {
  const row = await insertAlert(ctx, alert);
  if (!row) return null;
  if (row.status === "sent") return row;
  return attemptAlertDelivery(ctx, row);
}

async function raiseNeedsReviewAlert(ctx, event, { transactionId, licenseId, reason, severity = "warning", subject }) {
  const lines = [
    `Event: ${event.event_id} (${event.event_type})`,
    transactionId ? `Transaction: ${transactionId}` : null,
    licenseId ? `License: ${licenseId}` : null,
    `Reason: ${reason}`,
  ].filter(Boolean).join("\n");
  return raiseAlert(ctx, {
    dedupeKey: `needs_review:${event.event_id}`,
    kind: "needs_review",
    severity,
    eventId: event.event_id,
    licenseId: licenseId || null,
    subject: subject || `Manual review required${transactionId ? ` for ${transactionId}` : ""}`,
    body: redactSecrets(lines, 2000),
  });
}

// ---------------------------------------------------------------------------
// Event handlers
// ---------------------------------------------------------------------------

function isTrue(value) {
  return value === true || value === "true";
}

function transactionPriceIds(tx) {
  return (tx?.items || []).map((item) => item?.price?.id).filter(Boolean);
}

function transactionAmountCents(tx) {
  return Number(tx?.details?.totals?.grand_total ?? tx?.details?.totals?.total ?? 0);
}

function transactionCurrency(tx, fallback = "USD") {
  return tx?.currency_code || tx?.details?.totals?.currency_code || fallback || "USD";
}

function customDataFromLicense(license) {
  let raw = {};
  if (license.raw_custom_data) {
    try {
      raw = JSON.parse(license.raw_custom_data) || {};
    } catch {
      raw = {};
    }
  }
  return {
    ...raw,
    checkout_reference: raw.checkout_reference || license.checkout_reference || "",
    terms_version: raw.terms_version || license.terms_version || "",
    license_version: raw.license_version || license.license_version || "",
    accepted_at: raw.accepted_at || license.accepted_at || "",
  };
}

function certificateDataFromLicense({ license, env, termEnd, latestRenewal }) {
  const customData = customDataFromLicense(license);
  const tx = {
    id: license.paddle_transaction_id,
    subscription_id: license.paddle_subscription_id || "",
    invoice_number: license.invoice_number || "",
    currency_code: license.currency_code || "USD",
    details: { totals: { grand_total: license.amount_cents ?? 0, currency_code: license.currency_code || "USD" } },
  };
  const customer = { email: license.customer_email, name: license.customer_name || "" };
  return buildCertificateData({
    tx,
    customer,
    licenseId: license.license_id,
    issuedAt: license.issued_at,
    customData,
    env,
    termStart: license.term_start,
    termEnd,
    latestRenewal,
  });
}

async function issueInitialLicense(event, ctx, { tx, transactionId, priceIds, occurredAt }) {
  const allowlist = allowedPriceIds(ctx.env);
  if (allowlist.size > 0 && !priceIds.some((id) => allowlist.has(id))) {
    const reason = `Non-standard price (${priceIds.join(", ") || "none"}) — issue the certificate manually.`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }

  const customData = tx.custom_data || {};
  const required = ["terms_version", "license_version", "terms_hash", "license_hash", "accepted_at", "checkout_reference"];
  const missing = required.filter((key) => typeof customData[key] !== "string" || !customData[key]);
  if (!isTrue(customData.purchaser_confirmed)) missing.push("purchaser_confirmed");
  if (!isTrue(customData.immediate_performance_consent)) missing.push("immediate_performance_consent");
  if (missing.length > 0) {
    const reason = `Missing acceptance data: ${missing.join(", ")}`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }

  if (!tx.customer_id) {
    const reason = "Missing Paddle customer id on transaction";
    await raiseNeedsReviewAlert(ctx, event, { transactionId, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }

  let customer = {};
  try {
    customer = (await ctx.paddle.getCustomer(tx.customer_id)) || {};
  } catch (error) {
    console.error("Customer fetch failed", redactSecrets(error?.message || error));
  }
  const customerEmail = customer?.email || tx.customer_email;
  if (!customerEmail) {
    const reason = "Customer email missing from Paddle transaction/customer";
    await raiseNeedsReviewAlert(ctx, event, { transactionId, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }

  const issuedAt = ctx.clock.now().toISOString();
  const year = new Date(issuedAt).getUTCFullYear();
  const counter = await ctx.db.prepare(
    "INSERT INTO license_counters (year, last_number) VALUES (?, 1) ON CONFLICT(year) DO UPDATE SET last_number = last_number + 1 RETURNING last_number",
  )
    .bind(year)
    .first();
  const licenseId = formatLicenseId(year, counter.last_number);
  const data = buildCertificateData({ tx, customer, licenseId, issuedAt, customData, env: ctx.env });
  const certificateText = renderCertificateText(data);
  const certificateHtml = renderCertificateHtml(data);
  const billingPeriod = tx.billing_period || {};
  const periodStart = dateOnly(billingPeriod.starts_at) || data.termStart;
  const periodEnd = periodEndFromIso(billingPeriod.ends_at) || data.termEnd;

  const record = {
    license_id: licenseId,
    paddle_transaction_id: transactionId,
    paddle_subscription_id: tx.subscription_id || null,
    paddle_customer_id: tx.customer_id || null,
    price_id: priceIds[0] || null,
    customer_email: customerEmail,
    customer_name: customer?.name || null,
    tier: data.tier,
    licensed_entity: data.licensedEntity,
    amount_cents: transactionAmountCents(tx),
    currency_code: data.currency,
    invoice_number: tx.invoice_number || null,
    checkout_reference: customData.checkout_reference || null,
    terms_version: customData.terms_version || null,
    license_version: customData.license_version || null,
    terms_hash: customData.terms_hash || null,
    license_hash: customData.license_hash || null,
    accepted_at: customData.accepted_at || null,
    purchaser_confirmed: isTrue(customData.purchaser_confirmed) ? 1 : 0,
    immediate_performance_consent: isTrue(customData.immediate_performance_consent) ? 1 : 0,
    issued_at: issuedAt,
    term_start: data.termStart,
    term_end: data.termEnd,
    current_period_start: periodStart,
    current_period_end: periodEnd,
    next_billed_at: dateOnly(tx.next_billed_at) || null,
    scheduled_cancel_at: null,
    status: "pending",
    status_updated_at: issuedAt,
    status_reason: null,
    last_event_at: occurredAt,
    certificate_text: certificateText,
    certificate_html: certificateHtml,
    raw_custom_data: JSON.stringify(customData),
  };
  const columns = Object.keys(record);
  const placeholders = columns.map(() => "?").join(", ");
  await ctx.db.prepare(`INSERT INTO licenses (${columns.join(", ")}) VALUES (${placeholders})`)
    .bind(...Object.values(record))
    .run();
  await ctx.db.prepare(
    `INSERT INTO license_transactions (
      transaction_id, license_id, paddle_subscription_id, paddle_customer_id, kind, price_id,
      amount_cents, currency_code, period_start, period_end, event_id, email_sent_at, email_kind, created_at
    ) VALUES (?, ?, ?, ?, 'initial', ?, ?, ?, ?, ?, ?, NULL, NULL, ?) ON CONFLICT(transaction_id) DO NOTHING`,
  )
    .bind(
      transactionId,
      licenseId,
      tx.subscription_id || null,
      tx.customer_id || null,
      priceIds[0] || null,
      record.amount_cents,
      data.currency,
      data.termStart,
      data.termEnd,
      event.event_id,
      issuedAt,
    )
    .run();

  const created = await ctx.db.prepare("SELECT * FROM licenses WHERE paddle_transaction_id = ?")
    .bind(transactionId)
    .first();
  const sendResult = await sendLicenseEmail(ctx.env, created, ctx);
  if (!sendResult.sent) {
    if (sendResult.revoked) {
      return { outcome: "completed", result: "skipped_revoked", licenseId };
    }
    throw new Error("License missing before initial email");
  }
  return { outcome: "completed", result: "license_issued", licenseId };
}

async function noteRenewalOnRevoked(event, ctx, { tx, transactionId, priceIds, license }) {
  const now = ctx.clock.now().toISOString();
  const allowlist = allowedPriceIds(ctx.env);
  const priceId = (license.price_id && priceIds.includes(license.price_id) ? license.price_id : priceIds.find((id) => allowlist.has(id))) || priceIds[0] || null;
  await ctx.db.prepare(
    `INSERT INTO license_transactions (
      transaction_id, license_id, paddle_subscription_id, paddle_customer_id, kind, price_id,
      amount_cents, currency_code, period_start, period_end, event_id, email_sent_at, email_kind, created_at
    ) VALUES (?, ?, ?, ?, 'renewal', ?, ?, ?, ?, ?, ?, NULL, NULL, ?) ON CONFLICT(transaction_id) DO NOTHING`,
  )
    .bind(
      transactionId,
      license.license_id,
      license.paddle_subscription_id || null,
      tx.customer_id || null,
      priceId,
      transactionAmountCents(tx),
      transactionCurrency(tx, license.currency_code),
      dateOnly(tx.billing_period?.starts_at) || null,
      periodEndFromIso(tx.billing_period?.ends_at) || null,
      event.event_id,
      now,
    )
    .run();
  const reason = `Renewal ${transactionId} received for revoked license ${license.license_id}`;
  await raiseNeedsReviewAlert(ctx, event, {
    transactionId,
    licenseId: license.license_id,
    reason,
    severity: "critical",
    subject: `Renewal on revoked license ${license.license_id}`,
  });
  return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
}

async function refreshRenewalCertificate(ctx, licenseId, renewal) {
  let fresh = await getLicenseById(ctx, licenseId);
  for (let attempt = 0; attempt < 8; attempt += 1) {
    if (!fresh || fresh.status === "revoked") return { license: fresh, updated: false };
    const termUsed = fresh.term_end;
    const certData = certificateDataFromLicense({
      license: fresh,
      env: ctx.env,
      termEnd: termUsed,
      latestRenewal: renewal,
    });
    const certificateText = renderCertificateText(certData);
    const certificateHtml = renderCertificateHtml(certData);
    const updated = await ctx.db.prepare(
      "UPDATE licenses SET certificate_text = ?, certificate_html = ? WHERE license_id = ? AND status <> 'revoked' AND term_end = ?",
    )
      .bind(certificateText, certificateHtml, licenseId, termUsed)
      .run();
    if (!updated.meta?.changes) {
      fresh = await getLicenseById(ctx, licenseId);
      continue;
    }
    const verified = await getLicenseById(ctx, licenseId);
    if (!verified || verified.status === "revoked") return { license: verified, updated: false };
    if (verified.term_end === termUsed) return { license: verified, updated: true };
    fresh = verified;
  }
  return { license: fresh, updated: false };
}

async function renewalRevokedResult(event, ctx, { transactionId, license }) {
  const licenseId = license?.license_id || null;
  const reason = `Renewal ${transactionId} cannot be applied: license ${licenseId || "unknown"} is revoked`;
  await raiseNeedsReviewAlert(ctx, event, {
    transactionId,
    licenseId,
    reason,
    severity: "critical",
    subject: `Renewal on revoked license ${licenseId || "unknown"}`,
  });
  return { outcome: "needs_review", result: "needs_review", reason, licenseId };
}

async function renewLicenseForTransaction(event, ctx, { tx, transactionId, priceIds, license, occurredAt }) {
  if (license.status === "revoked") {
    return noteRenewalOnRevoked(event, ctx, { tx, transactionId, priceIds, license });
  }

  const allowlist = allowedPriceIds(ctx.env);
  const priceAllowed = (license.price_id && priceIds.includes(license.price_id)) || priceIds.some((id) => allowlist.has(id));
  if (!priceAllowed) {
    const reason = `Renewal price mismatch for ${transactionId} (${priceIds.join(", ") || "none"})`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId,
      licenseId: license.license_id,
      reason,
      severity: "warning",
      subject: `Renewal price mismatch for ${transactionId}`,
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }

  if (!tx.customer_id) {
    const reason = `Missing customer reference on renewal ${transactionId}`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId,
      licenseId: license.license_id,
      reason,
      severity: "warning",
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }
  if (license.paddle_customer_id && tx.customer_id !== license.paddle_customer_id) {
    const reason = `Customer mismatch on renewal ${transactionId} for license ${license.license_id}`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId,
      licenseId: license.license_id,
      reason,
      severity: "critical",
      subject: `Customer mismatch on renewal ${transactionId}`,
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }

  let periodEnd = periodEndFromIso(tx.billing_period?.ends_at);
  let periodStart = dateOnly(tx.billing_period?.starts_at) || null;
  let subscription = null;
  if (!periodEnd) {
    subscription = await ctx.paddle.getSubscription(license.paddle_subscription_id);
    const current = subscription?.current_billing_period || {};
    periodEnd = periodEndFromIso(current.ends_at);
    periodStart = periodStart || dateOnly(current.starts_at) || null;
  }
  if (!periodEnd) {
    const reason = `Renewal ${transactionId} is missing billing period`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId,
      licenseId: license.license_id,
      reason,
      severity: "warning",
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }

  const now = ctx.clock.now().toISOString();
  const amountCents = transactionAmountCents(tx);
  const currency = transactionCurrency(tx, license.currency_code);
  const priceId = (license.price_id && priceIds.includes(license.price_id) ? license.price_id : priceIds.find((id) => allowlist.has(id))) || priceIds[0] || null;
  const nextBilledAt = dateOnly(subscription?.next_billed_at) || null;

  // Guarded atomic write: revoked is terminal, term_end only ever grows, and status/ordering
  // fields are only touched when this event is not older than the latest applied status event.
  const update = await ctx.db.prepare(
    `UPDATE licenses SET
      term_end = CASE WHEN term_end >= ? THEN term_end ELSE ? END,
      price_id = ?,
      paddle_customer_id = COALESCE(?, paddle_customer_id),
      current_period_start = COALESCE(?, current_period_start),
      current_period_end = COALESCE(?, current_period_end),
      next_billed_at = COALESCE(?, next_billed_at),
      last_event_at = CASE WHEN last_event_at IS NULL OR last_event_at < ? THEN ? ELSE last_event_at END,
      status = CASE WHEN status <> 'revoked' AND (status_updated_at IS NULL OR status_updated_at <= ?) THEN 'active' ELSE status END,
      status_updated_at = CASE WHEN status <> 'revoked' AND (status_updated_at IS NULL OR status_updated_at <= ?) THEN ? ELSE status_updated_at END,
      status_reason = CASE WHEN status <> 'revoked' AND (status_updated_at IS NULL OR status_updated_at <= ?) THEN NULL ELSE status_reason END
     WHERE license_id = ? AND status <> 'revoked'`,
  )
    .bind(
      periodEnd,
      periodEnd,
      priceId,
      tx.customer_id || null,
      periodStart,
      periodEnd,
      nextBilledAt,
      occurredAt,
      occurredAt,
      occurredAt,
      occurredAt,
      occurredAt,
      occurredAt,
      license.license_id,
    )
    .run();
  if (!update.meta?.changes) {
    const fresh = await getLicenseById(ctx, license.license_id);
    if (fresh && fresh.status === "revoked") {
      return noteRenewalOnRevoked(event, ctx, { tx, transactionId, priceIds, license: fresh });
    }
    const reason = `Renewal ${transactionId} could not be applied to license ${license.license_id}`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, licenseId: license.license_id, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }

  const insert = await ctx.db.prepare(
    `INSERT INTO license_transactions (
      transaction_id, license_id, paddle_subscription_id, paddle_customer_id, kind, price_id,
      amount_cents, currency_code, period_start, period_end, event_id, email_sent_at, email_kind, created_at
    ) VALUES (?, ?, ?, ?, 'renewal', ?, ?, ?, ?, ?, ?, NULL, NULL, ?) ON CONFLICT(transaction_id) DO NOTHING`,
  )
    .bind(
      transactionId,
      license.license_id,
      license.paddle_subscription_id || null,
      tx.customer_id || null,
      priceId,
      amountCents,
      currency,
      periodStart,
      periodEnd,
      event.event_id,
      now,
    )
    .run();
  if (!insert.meta?.changes) {
    return { outcome: "completed", result: "duplicate_renewal", licenseId: license.license_id };
  }

  const renewal = {
    transactionId,
    date: dateOnly(now),
    amount: moneyFromCents(amountCents),
    currency,
  };
  const certResult = await refreshRenewalCertificate(ctx, license.license_id, renewal);
  const fresh = certResult.license;
  if (!fresh || fresh.status === "revoked") {
    return renewalRevokedResult(event, ctx, { transactionId, license: fresh });
  }
  if (!certResult.updated) {
    const reason = `Renewal ${transactionId} certificate could not be regenerated for license ${license.license_id}`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, licenseId: license.license_id, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }
  const ledger = await ctx.db.prepare("SELECT * FROM license_transactions WHERE transaction_id = ?").bind(transactionId).first();
  const sendResult = await sendRenewalEmailForLedger(ctx, fresh, ledger);
  if (!sendResult.sent) {
    if (sendResult.revoked) {
      return renewalRevokedResult(event, ctx, { transactionId, license: await getLicenseById(ctx, license.license_id) });
    }
    const reason = `Renewal ${transactionId} ledger or license missing before email`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, licenseId: license.license_id, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }
  return { outcome: "completed", result: "renewal_processed", licenseId: license.license_id };
}

async function processTransactionCompleted(event, ctx) {
  const transactionId = event?.data?.id;
  if (!transactionId) throw new Error("Missing transaction id in webhook");
  const occurredAt = eventOccurredAt(event, ctx);

  const existingLicense = await ctx.db.prepare("SELECT * FROM licenses WHERE paddle_transaction_id = ?")
    .bind(transactionId)
    .first();
  if (existingLicense) {
    await ensureInitialLedger(ctx, existingLicense);
    if (!existingLicense.email_sent_at) {
      const fresh = await getLicenseById(ctx, existingLicense.license_id);
      if (!fresh || fresh.status === "revoked") {
        return { outcome: "completed", result: "skipped_revoked", licenseId: existingLicense.license_id };
      }
      const sendResult = await sendLicenseEmail(ctx.env, fresh, ctx);
      if (!sendResult.sent) {
        return {
          outcome: "completed",
          result: sendResult.revoked ? "skipped_revoked" : "skipped_missing",
          licenseId: existingLicense.license_id,
        };
      }
      return { outcome: "completed", result: "initial_email_sent", licenseId: fresh.license_id };
    }
    return { outcome: "completed", result: "duplicate_initial", licenseId: existingLicense.license_id };
  }

  const existingLedger = await ctx.db.prepare("SELECT * FROM license_transactions WHERE transaction_id = ?")
    .bind(transactionId)
    .first();
  if (existingLedger) {
    if (existingLedger.kind === "initial") {
      const license = await getLicenseById(ctx, existingLedger.license_id);
      if (license && !license.email_sent_at) {
        if (license.status === "revoked") {
          return { outcome: "completed", result: "skipped_revoked", licenseId: license.license_id };
        }
        const sendResult = await sendLicenseEmail(ctx.env, license, ctx);
        if (!sendResult.sent) {
          return {
            outcome: "completed",
            result: sendResult.revoked ? "skipped_revoked" : "skipped_missing",
            licenseId: license.license_id,
          };
        }
        return { outcome: "completed", result: "initial_email_sent", licenseId: license.license_id };
      }
      return { outcome: "completed", result: "duplicate_initial", licenseId: existingLedger.license_id };
    }
    const license = await getLicenseById(ctx, existingLedger.license_id);
    if (!license) {
      const reason = `Renewal ledger row ${transactionId} references missing license ${existingLedger.license_id}`;
      await raiseNeedsReviewAlert(ctx, event, { transactionId, licenseId: existingLedger.license_id, reason, severity: "critical" });
      return { outcome: "needs_review", result: "needs_review", reason, licenseId: existingLedger.license_id };
    }
    if (license.status === "revoked") {
      if (!existingLedger.email_kind) {
        const reason = `Renewal ${transactionId} received for revoked license ${license.license_id}`;
        await raiseNeedsReviewAlert(ctx, event, {
          transactionId,
          licenseId: license.license_id,
          reason,
          severity: "critical",
          subject: `Renewal on revoked license ${license.license_id}`,
        });
        return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
      }
      return {
        outcome: "completed",
        result: existingLedger.email_sent_at ? "duplicate_renewal" : "skipped_revoked",
        licenseId: license.license_id,
      };
    }
    if (existingLedger.email_sent_at) {
      return { outcome: "completed", result: "duplicate_renewal", licenseId: license.license_id };
    }
    const sendResult = await sendRenewalEmailForLedger(ctx, license, existingLedger);
    if (!sendResult.sent) {
      if (sendResult.revoked) {
        return renewalRevokedResult(event, ctx, {
          transactionId,
          license: await getLicenseById(ctx, license.license_id),
        });
      }
      const reason = `Renewal ${transactionId} license missing before email`;
      await raiseNeedsReviewAlert(ctx, event, { transactionId, licenseId: license.license_id, reason, severity: "warning" });
      return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
    }
    return { outcome: "completed", result: "renewal_email_sent", licenseId: license.license_id };
  }

  const tx = await ctx.paddle.getTransaction(transactionId);
  if (!tx || tx.status !== "completed") {
    const reason = `Transaction status is ${tx?.status || "unknown"}`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }
  const priceIds = transactionPriceIds(tx);
  const subscriptionId = tx.subscription_id || null;
  let matchedLicenses = [];
  if (subscriptionId) {
    const result = await ctx.db.prepare("SELECT * FROM licenses WHERE paddle_subscription_id = ? ORDER BY id")
      .bind(subscriptionId)
      .all();
    matchedLicenses = result.results || [];
  }
  if (matchedLicenses.length > 1) {
    const reason = `Multiple licenses match subscription ${subscriptionId}`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId,
      licenseId: matchedLicenses[0]?.license_id || null,
      reason,
      severity: "critical",
      subject: `Duplicate licenses for subscription ${subscriptionId}`,
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: matchedLicenses[0]?.license_id || null };
  }
  if (matchedLicenses.length === 1) {
    return renewLicenseForTransaction(event, ctx, {
      tx,
      transactionId,
      priceIds,
      license: matchedLicenses[0],
      occurredAt,
    });
  }
  if (!subscriptionId && /subscription/i.test(String(tx.origin || ""))) {
    const reason = `Subscription renewal ${transactionId} is missing subscription_id`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, reason, severity: "critical" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }
  return issueInitialLicense(event, ctx, { tx, transactionId, priceIds, occurredAt });
}

async function findLicenseForTransaction(ctx, transactionId) {
  const ledger = await ctx.db.prepare("SELECT * FROM license_transactions WHERE transaction_id = ?")
    .bind(transactionId)
    .first();
  if (ledger) {
    const license = await ctx.db.prepare("SELECT * FROM licenses WHERE license_id = ?").bind(ledger.license_id).first();
    if (license) return license;
  }
  return ctx.db.prepare("SELECT * FROM licenses WHERE paddle_transaction_id = ?").bind(transactionId).first();
}

async function sendRevocationEmail(ctx, license, { action, transactionId }) {
  const admin = adminAddress(ctx.env);
  const isChargeback = action === "chargeback";
  const subject = isChargeback
    ? `WebBotAuth license ${license.license_id} revoked after chargeback`
    : `WebBotAuth license ${license.license_id} revoked after refund`;
  const text = isChargeback
    ? `Your WebBotAuth license ${license.license_id} has been revoked because a chargeback was filed for your purchase (transaction ${transactionId}) and the adjustment was approved. The Commercial License and certificate for this order are terminated. If you believe this is a mistake, contact ${admin}.`
    : `Your WebBotAuth license ${license.license_id} has been revoked because your purchase (transaction ${transactionId}) was refunded. The Commercial License and certificate for this order are terminated. If you believe this is a mistake, contact ${admin}.`;
  const html = isChargeback
    ? `<p>Your WebBotAuth license <strong>${escapeHtml(license.license_id)}</strong> has been revoked because a chargeback was filed for your purchase (transaction <code>${escapeHtml(transactionId)}</code>) and the adjustment was approved. The Commercial License and certificate for this order are terminated.</p><p>If you believe this is a mistake, contact <a href="mailto:${escapeHtml(admin)}">${escapeHtml(admin)}</a>.</p>`
    : `<p>Your WebBotAuth license <strong>${escapeHtml(license.license_id)}</strong> has been revoked because your purchase (transaction <code>${escapeHtml(transactionId)}</code>) was refunded. The Commercial License and certificate for this order are terminated.</p><p>If you believe this is a mistake, contact <a href="mailto:${escapeHtml(admin)}">${escapeHtml(admin)}</a>.</p>`;
  await ctx.mail.send({
    to: license.customer_email,
    bcc: ctx.env.ADMIN_EMAIL ? [ctx.env.ADMIN_EMAIL] : [],
    subject,
    text,
    html,
  });
}

async function revokeForAdjustment(event, ctx, { adjustment, action, adjustmentId, transactionId, occurredAt }) {
  if (!transactionId) {
    const reason = `Approved ${action} adjustment ${adjustmentId || "unknown"} is missing transaction_id`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId: null, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }
  let license = await findLicenseForTransaction(ctx, transactionId);
  if (!license) {
    const reason = `Approved ${action} for transaction ${transactionId} has no automatically issued license (manual/Enterprise?).`;
    await raiseNeedsReviewAlert(ctx, event, { transactionId, reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }

  let transitioned = false;
  const now = ctx.clock.now().toISOString();
  if (license.status !== "revoked") {
    const revokeReason = redactSecrets(`${action}:${adjustment.reason || "approved"}`, 200);
    const update = await ctx.db.prepare(
      `UPDATE licenses SET
        status = 'revoked', revoked_at = ?, revoked_reason = ?, revoked_adjustment_id = ?,
        status_updated_at = ?, status_reason = ?, last_event_at = ?
       WHERE license_id = ? AND status != 'revoked'`,
    )
      .bind(
        now,
        revokeReason,
        adjustmentId || null,
        occurredAt,
        revokeReason,
        maxIso(license.last_event_at, occurredAt),
        license.license_id,
      )
      .run();
    if (update.meta?.changes) {
      transitioned = true;
    } else {
      // A concurrent webhook revoked the licence first; re-read and never overwrite it.
      const fresh = await getLicenseById(ctx, license.license_id);
      if (!fresh || fresh.status !== "revoked") {
        throw new Error(`Failed to revoke license ${license.license_id}`);
      }
      license = fresh;
    }

    if (transitioned && license.paddle_subscription_id) {
      try {
        await ctx.paddle.cancelSubscription(license.paddle_subscription_id);
      } catch (error) {
        const message = redactSecrets(error?.message || error);
        console.error("Subscription cancellation after refund failed", message);
        await raiseAlert(ctx, {
          dedupeKey: `cancel_failed:${license.license_id}:${event.event_id}`,
          kind: "cancel_failed",
          severity: "warning",
          eventId: event.event_id,
          licenseId: license.license_id,
          subject: `Subscription cancel failed after ${action} (${license.license_id})`,
          body: [
            `Event: ${event.event_id} (${event.event_type})`,
            `License: ${license.license_id}`,
            `Subscription: ${license.paddle_subscription_id}`,
            `Transaction: ${transactionId}`,
            `Adjustment: ${adjustmentId || "unknown"}`,
            `Error: ${message}`,
          ].join("\n"),
        });
      }
    }
  }

  const severity = action === "chargeback" ? "critical" : "warning";
  await raiseAlert(ctx, {
    dedupeKey: `adjustment:${adjustmentId || event.event_id}:approved`,
    kind: "adjustment_approved",
    severity,
    eventId: event.event_id,
    licenseId: license.license_id,
    subject: `${action === "chargeback" ? "Chargeback" : "Refund"} approved for ${transactionId} (${license.license_id})`,
    body: [
      `Event: ${event.event_id} (${event.event_type})`,
      `Adjustment: ${adjustmentId || "unknown"}`,
      `Action: ${action}`,
      `Status: ${adjustment.status || "approved"}`,
      `Transaction: ${transactionId}`,
      `License: ${license.license_id}`,
      `Reason: ${adjustment.reason || "approved"}`,
    ].join("\n"),
  });

  const shouldSendBuyerEmail = transitioned || (ctx.attempts > 1 && license.revoked_adjustment_id === adjustmentId);
  if (shouldSendBuyerEmail) {
    await sendRevocationEmail(ctx, license, { action, transactionId });
  }
  return {
    outcome: "completed",
    result: transitioned ? `revoked_${action}` : "already_revoked",
    licenseId: license.license_id,
  };
}

async function processAdjustment(event, ctx) {
  const adjustment = event?.data || {};
  const action = adjustment.action;
  const status = adjustment.status;
  const adjustmentId = adjustment.id || null;
  const transactionId = adjustment.transaction_id || null;
  const occurredAt = eventOccurredAt(event, ctx);

  if (status === "reversed" || action === "chargeback_reverse" || action === "credit_reverse") {
    const license = transactionId ? await findLicenseForTransaction(ctx, transactionId) : null;
    const reason = `Adjustment ${adjustmentId || "unknown"} (${action || "unknown"}) was reversed — manual decision required; revoked licenses are not reinstated automatically`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId,
      licenseId: license?.license_id || null,
      reason,
      severity: "critical",
      subject: `Reversed adjustment requires review (${adjustmentId || transactionId || "unknown"})`,
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license?.license_id || null };
  }

  if (action === "chargeback_warning") {
    if (["pending_approval", "pending", "approved"].includes(status)) {
      const license = transactionId ? await findLicenseForTransaction(ctx, transactionId) : null;
      await raiseAlert(ctx, {
        dedupeKey: `chargeback_warning:${adjustmentId || event.event_id}`,
        kind: "chargeback_warning",
        severity: "critical",
        eventId: event.event_id,
        licenseId: license?.license_id || null,
        subject: `Chargeback warning ${adjustmentId || ""} for ${transactionId || "unknown transaction"}`.replace(/\s+/g, " ").trim(),
        body: [
          `Event: ${event.event_id} (${event.event_type})`,
          `Adjustment: ${adjustmentId || "unknown"}`,
          `Status: ${status}`,
          transactionId ? `Transaction: ${transactionId}` : null,
          license?.license_id ? `License: ${license.license_id}` : null,
          `Reason: ${adjustment.reason || "chargeback_warning"}`,
        ].filter(Boolean).join("\n"),
      });
      return { outcome: "completed", result: "chargeback_warning_noted", licenseId: license?.license_id || null };
    }
    return { outcome: "completed", result: "ignored_adjustment", licenseId: null };
  }

  if ((action === "refund" || action === "chargeback") && status === "approved") {
    return revokeForAdjustment(event, ctx, { adjustment, action, adjustmentId, transactionId, occurredAt });
  }

  return { outcome: "completed", result: "ignored_adjustment", licenseId: null };
}

async function processSubscriptionEvent(event, ctx, kind) {
  const data = event?.data || {};
  const subscriptionId = data.id;
  const occurredAt = eventOccurredAt(event, ctx);
  if (!subscriptionId) {
    const reason = `Subscription event ${event.event_id} is missing subscription id`;
    await raiseNeedsReviewAlert(ctx, event, { reason, severity: "warning" });
    return { outcome: "needs_review", result: "needs_review", reason };
  }
  const result = await ctx.db.prepare("SELECT * FROM licenses WHERE paddle_subscription_id = ? ORDER BY id")
    .bind(subscriptionId)
    .all();
  const matches = result.results || [];
  if (matches.length === 0) {
    const reason = `No license found for subscription ${subscriptionId}`;
    await raiseNeedsReviewAlert(ctx, event, { licenseId: null, reason, severity: "warning", subject: `No license for subscription ${subscriptionId}` });
    return { outcome: "needs_review", result: "needs_review", reason };
  }
  if (matches.length > 1) {
    const reason = `Multiple licenses match subscription ${subscriptionId}`;
    await raiseNeedsReviewAlert(ctx, event, { licenseId: matches[0].license_id, reason, severity: "critical", subject: `Duplicate licenses for subscription ${subscriptionId}` });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: matches[0].license_id };
  }
  const license = matches[0];
  if (license.status === "revoked") {
    return { outcome: "completed", result: "ignored_revoked", licenseId: license.license_id };
  }
  if (license.status_updated_at && occurredAt < license.status_updated_at) {
    return { outcome: "completed", result: "ignored_out_of_order", licenseId: license.license_id };
  }

  let targetStatus = null;
  let statusReason = null;
  let alertKind = null;
  if (kind === "updated") {
    const status = data.status;
    if (status === "active" || status === "trialing") {
      targetStatus = "active";
      statusReason = null;
    } else if (status === "past_due") {
      targetStatus = "past_due";
      statusReason = "past_due";
      alertKind = "dunning";
    } else if (status === "canceled") {
      targetStatus = "canceled";
      statusReason = "canceled";
      alertKind = "subscription_canceled";
    } else if (status === "paused") {
      targetStatus = "canceled";
      statusReason = "paused";
      alertKind = "subscription_canceled";
    }
  } else if (kind === "canceled") {
    targetStatus = "canceled";
    statusReason = "canceled";
    alertKind = "subscription_canceled";
  } else if (kind === "past_due") {
    targetStatus = "past_due";
    statusReason = "past_due";
    alertKind = "dunning";
  } else if (kind === "paused") {
    targetStatus = "canceled";
    statusReason = "paused";
    alertKind = "subscription_canceled";
  } else if (kind === "resumed") {
    targetStatus = "active";
    statusReason = null;
  }

  if (!targetStatus) {
    const reason = `Unsupported subscription state kind=${kind} status=${data.status || "missing"} for ${subscriptionId}`;
    await raiseNeedsReviewAlert(ctx, event, {
      licenseId: license.license_id,
      reason,
      severity: "warning",
      subject: `Unsupported subscription update for ${subscriptionId}`,
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: license.license_id };
  }

  const period = data.current_billing_period || {};
  const periodStart = dateOnly(period.starts_at) || null;
  const periodEnd = periodEndFromIso(period.ends_at);
  const nextBilledAt = dateOnly(data.next_billed_at) || null;
  let priceId = null;
  if (Array.isArray(data.items)) {
    const first = data.items.find((item) => item?.price?.id);
    priceId = first?.price?.id || null;
  }

  let scheduledCancelAt = license.scheduled_cancel_at || null;
  const scheduledChange = data.scheduled_change;
  if (kind === "updated" && (data.status === "active" || data.status === "trialing")) {
    if (scheduledChange?.action === "cancel") {
      scheduledCancelAt = dateOnly(scheduledChange.effective_at || scheduledChange.effective_from || scheduledChange.at) || scheduledCancelAt;
    } else if (!scheduledChange) {
      scheduledCancelAt = null;
    }
  }

  const update = await ctx.db.prepare(
    `UPDATE licenses SET
      status = ?, status_reason = ?, status_updated_at = ?,
      last_event_at = CASE WHEN last_event_at IS NULL OR last_event_at < ? THEN ? ELSE last_event_at END,
      current_period_start = COALESCE(?, current_period_start),
      current_period_end = COALESCE(?, current_period_end),
      next_billed_at = COALESCE(?, next_billed_at),
      scheduled_cancel_at = ?, price_id = COALESCE(?, price_id)
     WHERE license_id = ? AND status <> 'revoked' AND (status_updated_at IS NULL OR status_updated_at <= ?)`,
  )
    .bind(
      targetStatus,
      statusReason,
      occurredAt,
      occurredAt,
      occurredAt,
      periodStart,
      periodEnd,
      nextBilledAt,
      scheduledCancelAt,
      priceId,
      license.license_id,
      occurredAt,
    )
    .run();
  if (!update.meta?.changes) {
    // Revoked concurrently (terminal) or a newer status event already won.
    const fresh = await getLicenseById(ctx, license.license_id);
    const result = !fresh ? "ignored_missing" : fresh.status === "revoked" ? "ignored_revoked" : "ignored_out_of_order";
    return { outcome: "completed", result, licenseId: license.license_id };
  }

  if (alertKind === "dunning") {
    await raiseAlert(ctx, {
      dedupeKey: `dunning:${subscriptionId}:${utcDateFrom(occurredAt, ctx)}`,
      kind: "dunning",
      severity: "warning",
      eventId: event.event_id,
      licenseId: license.license_id,
      subject: `Subscription ${subscriptionId} is past_due`,
      body: [
        `Event: ${event.event_id} (${event.event_type})`,
        `License: ${license.license_id}`,
        `Subscription: ${subscriptionId}`,
        `Status: past_due (term remains valid until ${license.term_end})`,
        `Reason: ${statusReason}`,
      ].join("\n"),
    });
  } else if (alertKind === "subscription_canceled") {
    const label = statusReason === "paused" ? "paused" : "canceled";
    await raiseAlert(ctx, {
      dedupeKey: `subscription_canceled:${subscriptionId}`,
      kind: "subscription_canceled",
      severity: "warning",
      eventId: event.event_id,
      licenseId: license.license_id,
      subject: `Subscription ${subscriptionId} ${label} (${license.license_id})`,
      body: [
        `Event: ${event.event_id} (${event.event_type})`,
        `License: ${license.license_id}`,
        `Subscription: ${subscriptionId}`,
        `New status: canceled (${label})`,
        `Term remains valid until ${license.term_end}; no buyer email sent for cancellation.`,
      ].join("\n"),
    });
  }
  return { outcome: "completed", result: `subscription_${kind}`, licenseId: license.license_id };
}

async function processTransactionDunning(event, ctx, eventType) {
  const tx = event?.data || {};
  const subscriptionId = tx.subscription_id || null;
  const occurredAt = eventOccurredAt(event, ctx);
  if (!subscriptionId) {
    // Failed one-off checkout has no subscription/licence yet; nothing to change.
    return { outcome: "completed", result: "ignored_no_subscription", licenseId: null };
  }
  const result = await ctx.db.prepare("SELECT * FROM licenses WHERE paddle_subscription_id = ? ORDER BY id")
    .bind(subscriptionId)
    .all();
  const matches = result.results || [];
  if (matches.length === 0) {
    const reason = `Dunning event ${eventType} for subscription ${subscriptionId} has no license`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId: tx.id || null,
      licenseId: null,
      reason,
      severity: "warning",
      subject: `No license for ${eventType} subscription ${subscriptionId}`,
    });
    return { outcome: "needs_review", result: "needs_review", reason };
  }
  if (matches.length > 1) {
    const reason = `Multiple licenses match subscription ${subscriptionId}`;
    await raiseNeedsReviewAlert(ctx, event, {
      transactionId: tx.id || null,
      licenseId: matches[0].license_id,
      reason,
      severity: "critical",
      subject: `Duplicate licenses for subscription ${subscriptionId}`,
    });
    return { outcome: "needs_review", result: "needs_review", reason, licenseId: matches[0].license_id };
  }
  const license = matches[0];
  if (license.status === "revoked") {
    return { outcome: "completed", result: "ignored_revoked", licenseId: license.license_id };
  }
  if (license.status_updated_at && occurredAt < license.status_updated_at) {
    return { outcome: "completed", result: "ignored_out_of_order", licenseId: license.license_id };
  }
  const reason = eventType === "transaction.payment_failed" ? "payment_failed" : "past_due";
  const update = await ctx.db.prepare(
    `UPDATE licenses SET
      status = 'past_due', status_reason = ?, status_updated_at = ?,
      last_event_at = CASE WHEN last_event_at IS NULL OR last_event_at < ? THEN ? ELSE last_event_at END
     WHERE license_id = ? AND status <> 'revoked' AND (status_updated_at IS NULL OR status_updated_at <= ?)`,
  )
    .bind(reason, occurredAt, occurredAt, occurredAt, license.license_id, occurredAt)
    .run();
  if (!update.meta?.changes) {
    const fresh = await getLicenseById(ctx, license.license_id);
    const result = !fresh ? "ignored_missing" : fresh.status === "revoked" ? "ignored_revoked" : "ignored_out_of_order";
    return { outcome: "completed", result, licenseId: license.license_id };
  }
  await raiseAlert(ctx, {
    dedupeKey: `dunning:${subscriptionId}:${utcDateFrom(occurredAt, ctx)}`,
    kind: "dunning",
    severity: "warning",
    eventId: event.event_id,
    licenseId: license.license_id,
    subject: `Subscription ${subscriptionId} is past_due`,
    body: [
      `Event: ${event.event_id} (${event.event_type})`,
      `License: ${license.license_id}`,
      `Subscription: ${subscriptionId}`,
      `Status: past_due (term remains valid until ${license.term_end})`,
      tx.id ? `Transaction: ${tx.id}` : null,
      `Reason: ${reason}`,
    ].filter(Boolean).join("\n"),
  });
  return { outcome: "completed", result: "past_due_marked", licenseId: license.license_id };
}

export async function handleEvent(event, ctx) {
  switch (event?.event_type) {
    case "transaction.completed":
      return processTransactionCompleted(event, ctx);
    case "adjustment.created":
    case "adjustment.updated":
      return processAdjustment(event, ctx);
    case "subscription.updated":
      return processSubscriptionEvent(event, ctx, "updated");
    case "subscription.canceled":
      return processSubscriptionEvent(event, ctx, "canceled");
    case "subscription.past_due":
      return processSubscriptionEvent(event, ctx, "past_due");
    case "subscription.paused":
      return processSubscriptionEvent(event, ctx, "paused");
    case "subscription.resumed":
      return processSubscriptionEvent(event, ctx, "resumed");
    case "transaction.payment_failed":
    case "transaction.past_due":
      return processTransactionDunning(event, ctx, event.event_type);
    default:
      return { outcome: "ignored", result: "ignored_unknown_event", reason: null };
  }
}

async function handleCompletedDuplicate(ctx, event) {
  if (event.event_type === "transaction.completed" && event.data?.id) {
    const transactionId = event.data.id;
    const license = await ctx.db.prepare("SELECT * FROM licenses WHERE paddle_transaction_id = ?")
      .bind(transactionId)
      .first();
    if (license) {
      await ensureInitialLedger(ctx, license);
      const fresh = await getLicenseById(ctx, license.license_id);
      if (fresh && !fresh.email_sent_at && fresh.status !== "revoked") {
        await sendLicenseEmail(ctx.env, fresh, ctx);
      }
      return;
    }
    const ledger = await ctx.db.prepare("SELECT * FROM license_transactions WHERE transaction_id = ?")
      .bind(transactionId)
      .first();
    if (ledger && ledger.kind === "renewal" && !ledger.email_sent_at) {
      const licenseRow = await getLicenseById(ctx, ledger.license_id);
      if (licenseRow && licenseRow.status !== "revoked") {
        await sendRenewalEmailForLedger(ctx, licenseRow, ledger);
      }
    }
  }
}

export async function handleWebhook(request, env, deps = {}) {
  const ctx = resolveDeps(env, deps);
  ctx.attempts = 0;
  const rawBody = await request.text();
  const signature = request.headers.get("paddle-signature") || "";
  const nowSeconds = Math.floor(ctx.clock.now().getTime() / 1000);
  if (!(await verifyPaddleSignature(rawBody, signature, env.PADDLE_WEBHOOK_SECRET, { nowSeconds }))) {
    return jsonResponse({ error: "invalid signature" }, 401);
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: "invalid json" }, 400);
  }
  if (!event?.event_id || !event?.event_type) {
    return jsonResponse({ error: "invalid event" }, 400);
  }

  const nowIso = ctx.clock.now().toISOString();
  const occurredAt = event.occurred_at || nowIso;
  let claimed = false;
  try {
    const inserted = await ctx.db.prepare(
      "INSERT INTO webhook_events (event_id, event_type, received_at, status, occurred_at, attempts) VALUES (?, ?, ?, 'processing', ?, 1) ON CONFLICT(event_id) DO NOTHING",
    )
      .bind(event.event_id, event.event_type, nowIso, occurredAt)
      .run();
    if (inserted.meta?.changes === 1) {
      claimed = true;
      ctx.attempts = 1;
    } else {
      const existing = await ctx.db.prepare("SELECT * FROM webhook_events WHERE event_id = ?")
        .bind(event.event_id)
        .first();
      if (!existing) {
        return jsonResponse({ error: "processing failed" }, 500);
      }
      if (existing.status === "completed") {
        await handleCompletedDuplicate(ctx, event);
        return jsonResponse({ ok: true, duplicate: true });
      }
      if (existing.status === "processing") {
        const staleBefore = new Date(ctx.clock.now().getTime() - PROCESSING_STALE_MINUTES * 60_000).toISOString();
        if (existing.received_at && existing.received_at <= staleBefore) {
          const updated = await ctx.db.prepare(
            "UPDATE webhook_events SET status = 'processing', attempts = attempts + 1, error = NULL, processed_at = NULL, result = NULL, received_at = ?, occurred_at = COALESCE(?, occurred_at) WHERE event_id = ? AND status = 'processing' AND received_at = ?",
          )
            .bind(nowIso, occurredAt, event.event_id, existing.received_at)
            .run();
          if (updated.meta?.changes === 1) {
            claimed = true;
            ctx.attempts = Number(existing.attempts || 0) + 1;
          }
        }
        if (!claimed) return jsonResponse({ ok: true, in_progress: true });
      } else if (existing.status === "failed" || existing.status === "needs_review") {
        const updated = await ctx.db.prepare(
          "UPDATE webhook_events SET status = 'processing', attempts = attempts + 1, error = NULL, processed_at = NULL, result = NULL, received_at = ?, occurred_at = COALESCE(?, occurred_at) WHERE event_id = ? AND status = ?",
        )
          .bind(nowIso, occurredAt, event.event_id, existing.status)
          .run();
        if (updated.meta?.changes === 1) {
          claimed = true;
          ctx.attempts = Number(existing.attempts || 0) + 1;
        } else {
          return jsonResponse({ ok: true, in_progress: true });
        }
      } else {
        return jsonResponse({ ok: true, duplicate: true });
      }
    }
  } catch (error) {
    console.error("Webhook claim failed", event.event_id, redactSecrets(error?.message || error));
    return jsonResponse({ error: "processing failed" }, 500);
  }
  if (!claimed) return jsonResponse({ ok: true, in_progress: true });

  try {
    const result = await handleEvent(event, ctx);
    const processedAt = ctx.clock.now().toISOString();
    if (result?.outcome === "needs_review") {
      const reason = redactSecrets(result.reason || "manual review required", 800);
      const sentAlert = await ctx.db.prepare("SELECT id FROM alerts WHERE event_id = ? AND status = 'sent' LIMIT 1")
        .bind(event.event_id)
        .first();
      await ctx.db.prepare(
        "UPDATE webhook_events SET status = 'needs_review', processed_at = ?, error = ?, result = ?, license_id = ?, notified_at = ? WHERE event_id = ?",
      )
        .bind(
          processedAt,
          reason,
          result.result || "needs_review",
          result.licenseId || null,
          sentAlert ? processedAt : null,
          event.event_id,
        )
        .run();
      return jsonResponse({ ok: true, status: "needs_review" });
    }
    await ctx.db.prepare(
      "UPDATE webhook_events SET status = 'completed', processed_at = ?, error = NULL, result = ?, license_id = ? WHERE event_id = ?",
    )
      .bind(processedAt, result?.result || "ok", result?.licenseId || null, event.event_id)
      .run();
    return jsonResponse({ ok: true });
  } catch (error) {
    const processedAt = ctx.clock.now().toISOString();
    const message = redactSecrets(error?.message || error, 800);
    console.error("Webhook processing failed", event.event_id, message);
    try {
      await ctx.db.prepare("UPDATE webhook_events SET status = 'failed', processed_at = ?, error = ? WHERE event_id = ?")
        .bind(processedAt, message, event.event_id)
        .run();
    } catch (dbError) {
      console.error("Webhook failure status update failed", event.event_id, redactSecrets(dbError?.message || dbError));
    }
    return jsonResponse({ error: "processing failed" }, 500);
  }
}

// ---------------------------------------------------------------------------
// Deep health check + digest alerting
// ---------------------------------------------------------------------------

async function healthCounts(db, now) {
  const staleBefore = new Date(now.getTime() - PROCESSING_STALE_MINUTES * 60_000).toISOString();
  const failed = await db.prepare("SELECT COUNT(*) AS n FROM webhook_events WHERE status = 'failed'").first();
  const needsReview = await db.prepare("SELECT COUNT(*) AS n FROM webhook_events WHERE status = 'needs_review'").first();
  const processingStale = await db.prepare("SELECT COUNT(*) AS n FROM webhook_events WHERE status = 'processing' AND received_at <= ?")
    .bind(staleBefore)
    .first();
  const alertsUnsent = await db.prepare("SELECT COUNT(*) AS n FROM alerts WHERE status IN ('pending', 'failed')").first();
  return {
    failed: Number(failed?.n || 0),
    needs_review: Number(needsReview?.n || 0),
    processing_stale: Number(processingStale?.n || 0),
    alerts_unsent: Number(alertsUnsent?.n || 0),
  };
}

async function healthDigest(ctx, now) {
  const nowIso = now.toISOString();
  const repeatBefore = new Date(now.getTime() - HEALTH_ALERT_REPEAT_HOURS * 3_600_000).toISOString();
  const retryBefore = new Date(now.getTime() - HEALTH_ALERT_RETRY_MINUTES * 60_000).toISOString();
  const staleBefore = new Date(now.getTime() - PROCESSING_STALE_MINUTES * 60_000).toISOString();
  const eventsResult = await ctx.db.prepare(
    `SELECT event_id, event_type, status, error, received_at FROM webhook_events
     WHERE (status IN ('failed', 'needs_review') AND (notified_at IS NULL OR notified_at <= ?))
        OR (status = 'processing' AND received_at <= ? AND (notified_at IS NULL OR notified_at <= ?))
     ORDER BY received_at LIMIT 100`,
  )
    .bind(repeatBefore, staleBefore, repeatBefore)
    .all();
  const events = eventsResult.results || [];
  // Health digests themselves are retried by the outbox loop below and must not change
  // their own dedupe signature while failed.
  const unsentResult = await ctx.db.prepare(
    "SELECT dedupe_key, kind, status, last_error FROM alerts WHERE status IN ('pending', 'failed') AND kind != 'health_digest' ORDER BY id LIMIT 50",
  ).all();
  const unsentAlerts = unsentResult.results || [];

  if (events.length > 0 || unsentAlerts.length > 0) {
    const day = nowIso.slice(0, 10);
    const signatureParts = [
      ...events.map((row) => `event:${row.event_id}:${row.status}`).sort(),
      ...unsentAlerts.map((row) => `alert:${row.dedupe_key}:${row.status}`).sort(),
    ];
    const digest = (await sha256Hex(signatureParts.join("|"))).slice(0, 16);
    const dedupeKey = `health_digest:${day}:${digest}`;
    const lines = [`Health digest ${day}`];
    if (events.length > 0) {
      lines.push("", `Unnotified webhook events (${events.length}):`);
      for (const row of events) {
        lines.push(`- ${row.event_id} ${row.event_type} ${row.status}${row.error ? `: ${redactSecrets(row.error, 160)}` : ""}`);
      }
    }
    if (unsentAlerts.length > 0) {
      lines.push("", `Unsent admin alerts (${unsentAlerts.length}):`);
      for (const row of unsentAlerts) {
        lines.push(`- ${row.dedupe_key} [${row.kind}] ${row.status}${row.last_error ? `: ${redactSecrets(row.last_error, 120)}` : ""}`);
      }
    }
    const alert = await insertAlert(ctx, {
      dedupeKey,
      kind: "health_digest",
      severity: "warning",
      eventId: null,
      licenseId: null,
      subject: `Health digest: ${events.length} failed/needs_review/stale event(s), ${unsentAlerts.length} unsent alert(s)`,
      body: redactSecrets(lines.join("\n"), 4000),
    });
    if (alert && alert.status === "sent") {
      if (events.length > 0) {
        for (const row of events) {
          await ctx.db.prepare(
            "UPDATE webhook_events SET notified_at = ? WHERE event_id = ? AND status IN ('failed', 'needs_review', 'processing')",
          )
            .bind(nowIso, row.event_id)
            .run();
        }
      }
    } else if (alert) {
      // Throttle repeat attempts on an existing digest alert to once per 5 minutes.
      if (!alert.last_attempt_at || alert.last_attempt_at <= retryBefore) {
        const delivered = await attemptAlertDelivery(ctx, alert);
        if (delivered?.status === "sent" && events.length > 0) {
          for (const row of events) {
            await ctx.db.prepare(
              "UPDATE webhook_events SET notified_at = ? WHERE event_id = ? AND status IN ('failed', 'needs_review', 'processing')",
            )
              .bind(nowIso, row.event_id)
              .run();
          }
        }
      }
    }
  }

  // Retry pending/failed alerts at most once per 5 minutes each (outbox durability).
  const retryResult = await ctx.db.prepare(
    "SELECT * FROM alerts WHERE status IN ('pending', 'failed') AND (last_attempt_at IS NULL OR last_attempt_at <= ?) ORDER BY id LIMIT 20",
  )
    .bind(retryBefore)
    .all();
  const retryAlerts = retryResult.results || [];
  for (const alert of retryAlerts) {
    const delivered = await attemptAlertDelivery(ctx, alert);
    if (delivered?.status === "sent") {
      if (alert.event_id) {
        await ctx.db.prepare(
          "UPDATE webhook_events SET notified_at = ? WHERE event_id = ? AND status IN ('failed', 'needs_review', 'processing')",
        )
          .bind(nowIso, alert.event_id)
          .run();
      }
      if (alert.kind === "health_digest") {
        await ctx.db.prepare(
          "UPDATE webhook_events SET notified_at = ? WHERE (status IN ('failed', 'needs_review') OR (status = 'processing' AND received_at <= ?)) AND (notified_at IS NULL OR notified_at <= ?)",
        )
          .bind(nowIso, staleBefore, repeatBefore)
          .run();
      }
    }
  }
}

export async function handleHealth(env, deps = {}) {
  const ctx = resolveDeps(env, deps);
  const now = ctx.clock.now();
  const nowIso = now.toISOString();
  const t0 = typeof performance !== "undefined" && performance.now ? performance.now() : 0;
  const elapsed = () => {
    if (typeof performance !== "undefined" && performance.now) {
      return Math.max(0, Math.round(performance.now() - t0));
    }
    return 0;
  };
  const headers = { "cache-control": "no-store" };
  const service = "webbotauth-license-api";

  let initialCounts;
  try {
    const probe = await ctx.db.prepare("SELECT 1 AS ok").first();
    if (!probe) throw new Error("D1 probe returned no row");
    initialCounts = await healthCounts(ctx.db, now);
  } catch (error) {
    console.error("Health D1 check failed", redactSecrets(error?.message || error));
    return jsonResponse(
      {
        ok: false,
        status: "error",
        code: "d1_unavailable",
        service,
        time: nowIso,
        checks: { d1: { ok: false, latency_ms: elapsed() } },
        backlog: { failed: 0, needs_review: 0, processing_stale: 0, alerts_unsent: 0 },
      },
      503,
      headers,
    );
  }

  try {
    await healthDigest(ctx, now);
  } catch (error) {
    console.error("Health alerting failed", redactSecrets(error?.message || error));
  }

  let backlog = initialCounts;
  try {
    backlog = await healthCounts(ctx.db, now);
  } catch (error) {
    console.error("Health count refresh failed", redactSecrets(error?.message || error));
  }
  const healthy = Object.values(backlog).every((value) => value === 0);
  const status = healthy ? "ok" : "degraded";
  return jsonResponse(
    {
      ok: healthy,
      status,
      service,
      time: nowIso,
      checks: { d1: { ok: true, latency_ms: elapsed() } },
      backlog,
    },
    200,
    headers,
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return handleHealth(env);
    }
    if (request.method === "POST" && url.pathname === "/paddle/webhook") {
      return handleWebhook(request, env);
    }
    return jsonResponse({ error: "not found" }, 404);
  },
};
