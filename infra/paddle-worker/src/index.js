// WebBotAuth license fulfillment Worker.
// Paddle webhook -> certificate generation -> Resend email -> D1 register.
// Secrets (set with `wrangler secret put`): PADDLE_API_KEY, PADDLE_WEBHOOK_SECRET, RESEND_API_KEY.

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const DEFAULT_SIGNATURE_TOLERANCE_SECONDS = 300;

export function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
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
  // 12-month term: 2026-12-28 -> 2027-12-27 (inclusive first/last day).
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

export function buildCertificateData({ tx, customer, licenseId, issuedAt, customData, env }) {
  const totals = tx.details?.totals || {};
  const customerEmail = customer?.email || tx.customer_email || "";
  const licenseeName = customer?.name || customerEmail;
  const tier = "Commercial Standard";
  const termStart = dateOnly(issuedAt);
  return {
    licenseId,
    issuedAt,
    issuedDate: dateOnly(issuedAt),
    termStart,
    termEnd: termEndDate(issuedAt),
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

Term:               ${d.termStart} to ${d.termEnd} (12 months)
Amount paid:        ${d.amount} ${d.currency}
Purchase reference: ${d.transactionId}${d.invoiceNumber ? `\nInvoice number:     ${d.invoiceNumber}` : ""}${d.checkoutReference ? `\nCheckout reference: ${d.checkoutReference}` : ""}${d.subscriptionId ? `\nSubscription ID:    ${d.subscriptionId}` : ""}
Terms version:      ${d.termsVersion}
License version:    ${d.licenseVersion}

Included:           Production use by the Licensed Entity, unlimited developers,
                    all updates released during the term, email support
                    (initial response target: 2 business days; support hours
                    9:00-17:00 CET, business days).
Perpetual fallback: Versions delivered during the paid term may continue to
                    be used after expiry under the Commercial License, without
                    new updates or support.

License terms:      ${d.siteUrl}/commercial-license.html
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
      ${row("Term", `${d.termStart} to ${d.termEnd} (12 months)`)}
      ${row("Amount paid", `${d.amount} ${d.currency}`)}
      ${row("Purchase reference", d.transactionId)}
      ${d.invoiceNumber ? row("Invoice number", d.invoiceNumber) : ""}
      ${d.checkoutReference ? row("Checkout reference", d.checkoutReference) : ""}
      ${d.subscriptionId ? row("Subscription ID", d.subscriptionId) : ""}
      ${row("Terms version", d.termsVersion)}
      ${row("License version", d.licenseVersion)}
    </table>
    <div style="margin-top:18px;font-size:13px;line-height:1.55;color:#333;">
      <p style="margin:0 0 8px;"><strong>Included:</strong> production use by the Licensed Entity, unlimited developers, all updates released during the term, and email support (initial response target: 2 business days; support hours 9:00-17:00 CET, business days).</p>
      <p style="margin:0 0 8px;"><strong>Perpetual fallback:</strong> versions delivered during the paid term may continue to be used after expiry under the Commercial License, without new updates or support.</p>
    </div>
    <p style="margin:18px 0 0;font-size:13px;line-height:1.6;">
      <a href="${escapeHtml(d.siteUrl)}/commercial-license.html" style="color:#2d4fbb;">License terms</a> ·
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
      </table>

      ${managementHtml || ""}

      <p style="margin:18px 0 0;font-size:13px;line-height:1.6;color:#44506a;">Questions about using or installing WebBotAuth? Contact <a href="mailto:${escapeHtml(support)}" style="color:#2d4fbb;">${escapeHtml(support)}</a> or <a href="mailto:${escapeHtml(admin)}" style="color:#2d4fbb;">${escapeHtml(admin)}</a>. See also the <a href="${escapeHtml(siteUrl)}/commercial-license.html" style="color:#2d4fbb;">Commercial License</a>, <a href="${escapeHtml(siteUrl)}/terms.html" style="color:#2d4fbb;">Terms of Service</a> and <a href="${escapeHtml(siteUrl)}/refunds.html" style="color:#2d4fbb;">Refund Policy</a>.</p>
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
${managementText || ""}
Questions? ${support} or ${admin}
Commercial License: ${siteUrl}/commercial-license.html
Terms of Service:   ${siteUrl}/terms.html
Refund Policy:      ${siteUrl}/refunds.html

CODE BLINDERS DAWID ALEJSKI, ul. Łódzka 103, 62-060 Witobel, Poland · NIP 7773396742 · VAT ID PL7773396742
Your full certificate is attached (WebBotAuth-License-${license.license_id}.txt and .html).
`;
}

async function paddleFetch(env, path, init = {}) {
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
  const response = await fetch(`${base}${path}`, { ...init, headers });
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

async function sendEmail(env, { to, subject, html, text, attachments = [], bcc }) {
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
  const response = await fetch("https://api.resend.com/emails", {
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

async function sendAdminAlert(env, subject, text) {
  const admin = env.ADMIN_EMAIL || "sales@codeblinders.dev";
  if (!env.RESEND_API_KEY || !admin) return;
  try {
    await sendEmail(env, {
      to: admin,
      subject: `[WebBotAuth manual review] ${subject}`,
      text,
      html: `<pre style="white-space:pre-wrap;font-family:Consolas,monospace;font-size:13px;">${escapeHtml(text)}</pre>`,
    });
  } catch (error) {
    console.error("Admin alert failed", error);
  }
}

async function buildManagementSection(env, license) {
  const siteUrl = (env.PUBLIC_SITE_URL || "https://webbotauth.codeblinders.dev").replace(/\/+$/, "");
  const adminEmail = env.ADMIN_EMAIL || "sales@codeblinders.dev";
  let manageUrl = "";
  if (license.paddle_subscription_id) {
    try {
      const subscription = await paddleFetch(env, `/subscriptions/${encodeURIComponent(license.paddle_subscription_id)}`);
      const urls = subscription?.management_urls || {};
      manageUrl = urls.view_subscription || urls.cancel || "";
    } catch (error) {
      console.error("Subscription management link fetch failed", error);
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

async function sendLicenseEmail(env, license) {
  const admin = env.ADMIN_EMAIL;
  const bccAdmin = admin && admin.toLowerCase() !== String(license.customer_email).toLowerCase()
    ? [admin]
    : [];
  const management = await buildManagementSection(env, license);
  const response = await sendEmail(env, {
    to: license.customer_email,
    bcc: bccAdmin,
    subject: `Your WebBotAuth license ${license.license_id} — certificate and next steps`,
    html: renderLicenseEmailHtml(license, management.html, env),
    text: renderLicenseEmailText(license, management.text, env),
    attachments: [
      {
        filename: `WebBotAuth-License-${license.license_id}.txt`,
        content: toBase64Utf8(license.certificate_text),
      },
      {
        filename: `WebBotAuth-Certificate-${license.license_id}.html`,
        content: toBase64Utf8(license.certificate_html),
      },
    ],
  });
  const now = new Date().toISOString();
  await env.DB.prepare(
    "UPDATE licenses SET email_sent_at = ?, resend_email_id = ?, status = CASE WHEN status = 'revoked' THEN 'revoked' ELSE 'active' END WHERE paddle_transaction_id = ?",
  )
    .bind(now, response.id || null, license.paddle_transaction_id)
    .run();
}

async function processTransactionCompleted(env, event) {
  const transactionId = event?.data?.id;
  if (!transactionId) throw new Error("Missing transaction id in webhook");

  const existing = await env.DB.prepare("SELECT * FROM licenses WHERE paddle_transaction_id = ?")
    .bind(transactionId)
    .first();
  if (existing) {
    if (!existing.email_sent_at) {
      await sendLicenseEmail(env, existing);
    }
    return {};
  }

  const tx = await paddleFetch(env, `/transactions/${encodeURIComponent(transactionId)}`);
  if (tx.status !== "completed") {
    return { needsReview: true, reason: `Transaction status is ${tx.status}` };
  }

  const priceIds = (tx.items || []).map((item) => item.price?.id).filter(Boolean);
  if (env.STANDARD_PRICE_ID && !priceIds.includes(env.STANDARD_PRICE_ID)) {
    const reason = `Non-standard price (${priceIds.join(", ") || "none"}) — issue the certificate manually.`;
    await sendAdminAlert(env, `Manual certificate required for ${transactionId}`, `Event: ${event.event_id}\nTransaction: ${transactionId}\nReason: ${reason}`);
    return { needsReview: true, reason };
  }

  const customData = tx.custom_data || {};
  const isTrue = (value) => value === true || value === "true";
  const required = ["terms_version", "license_version", "terms_hash", "license_hash", "accepted_at", "checkout_reference"];
  const missing = required.filter((key) => typeof customData[key] !== "string" || !customData[key]);
  if (!isTrue(customData.purchaser_confirmed)) missing.push("purchaser_confirmed");
  if (!isTrue(customData.immediate_performance_consent)) missing.push("immediate_performance_consent");
  if (missing.length > 0) {
    const reason = `Missing acceptance data: ${missing.join(", ")}`;
    await sendAdminAlert(
      env,
      `Manual certificate required for ${transactionId}`,
      `Event: ${event.event_id}\nTransaction: ${transactionId}\nReason: ${reason}\nCustom data: ${JSON.stringify(customData)}`,
    );
    return { needsReview: true, reason };
  }

  let customer = {};
  if (tx.customer_id) {
    try {
      customer = await paddleFetch(env, `/customers/${encodeURIComponent(tx.customer_id)}`);
    } catch (error) {
      console.error("Customer fetch failed", error);
    }
  }
  const customerEmail = customer?.email || tx.customer_email;
  if (!customerEmail) {
    const reason = "Customer email missing from Paddle transaction/customer";
    await sendAdminAlert(env, `Manual certificate required for ${transactionId}`, `Event: ${event.event_id}\nTransaction: ${transactionId}\nReason: ${reason}`);
    return { needsReview: true, reason };
  }

  const issuedAt = new Date().toISOString();
  const year = new Date(issuedAt).getUTCFullYear();
  const counter = await env.DB.prepare(
    "INSERT INTO license_counters (year, last_number) VALUES (?, 1) ON CONFLICT(year) DO UPDATE SET last_number = last_number + 1 RETURNING last_number",
  )
    .bind(year)
    .first();
  const licenseId = formatLicenseId(year, counter.last_number);
  const data = buildCertificateData({ tx, customer, licenseId, issuedAt, customData, env });
  const certificateText = renderCertificateText(data);
  const certificateHtml = renderCertificateHtml(data);

  const record = {
    license_id: licenseId,
    paddle_transaction_id: transactionId,
    paddle_subscription_id: tx.subscription_id || null,
    customer_email: customerEmail,
    customer_name: customer?.name || null,
    tier: data.tier,
    licensed_entity: data.licensedEntity,
    amount_cents: Number(tx.details?.totals?.grand_total ?? tx.details?.totals?.total ?? 0),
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
    status: "pending",
    certificate_text: certificateText,
    certificate_html: certificateHtml,
    raw_custom_data: JSON.stringify(customData),
  };
  const columns = Object.keys(record);
  const placeholders = columns.map(() => "?").join(", ");
  await env.DB.prepare(`INSERT INTO licenses (${columns.join(", ")}) VALUES (${placeholders})`)
    .bind(...Object.values(record))
    .run();

  const created = await env.DB.prepare("SELECT * FROM licenses WHERE paddle_transaction_id = ?")
    .bind(transactionId)
    .first();
  await sendLicenseEmail(env, created);
  return {};
}

async function processAdjustment(env, event) {
  const adjustment = event?.data;
  if (!adjustment || adjustment.action !== "refund" || adjustment.status !== "approved") return {};
  const transactionId = adjustment.transaction_id;
  if (!transactionId) return {};

  const license = await env.DB.prepare("SELECT * FROM licenses WHERE paddle_transaction_id = ?")
    .bind(transactionId)
    .first();
  if (!license) {
    const reason = `Approved refund for transaction ${transactionId} has no automatically issued license (manual/Enterprise?).`;
    await sendAdminAlert(env, `Refund without auto-issued license (${transactionId})`, `Event: ${event.event_id}\nAdjustment: ${adjustment.id}\nReason: ${reason}`);
    return { needsReview: true, reason };
  }
  if (license.status === "revoked") return {};

  const revokedAt = new Date().toISOString();
  const reason = `refund:${adjustment.reason || "approved"}`.slice(0, 200);
  await env.DB.prepare(
    "UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_reason = ?, revoked_adjustment_id = ? WHERE paddle_transaction_id = ?",
  )
    .bind(revokedAt, reason, adjustment.id || null, transactionId)
    .run();

  if (license.paddle_subscription_id) {
    try {
      await paddleFetch(env, `/subscriptions/${encodeURIComponent(license.paddle_subscription_id)}/cancel`, {
        method: "POST",
        body: JSON.stringify({ effective_from: "immediately" }),
      });
    } catch (error) {
      console.error("Subscription cancellation after refund failed", error);
    }
  }

  try {
    await sendEmail(env, {
      to: license.customer_email,
      bcc: env.ADMIN_EMAIL ? [env.ADMIN_EMAIL] : [],
      subject: `WebBotAuth license ${license.license_id} revoked after refund`,
      text: `Your WebBotAuth license ${license.license_id} has been revoked because your purchase (transaction ${transactionId}) was refunded. The Commercial License and certificate for this order are terminated. If you believe this is a mistake, contact ${env.ADMIN_EMAIL}.`,
      html: `<p>Your WebBotAuth license <strong>${escapeHtml(license.license_id)}</strong> has been revoked because your purchase (transaction <code>${escapeHtml(transactionId)}</code>) was refunded. The Commercial License and certificate for this order are terminated.</p><p>If you believe this is a mistake, contact <a href="mailto:${escapeHtml(env.ADMIN_EMAIL)}">${escapeHtml(env.ADMIN_EMAIL)}</a>.</p>`,
    });
  } catch (error) {
    console.error("Revocation email failed", error);
  }
  return {};
}

export async function handleWebhook(request, env) {
  const rawBody = await request.text();
  const signature = request.headers.get("paddle-signature") || "";
  if (!(await verifyPaddleSignature(rawBody, signature, env.PADDLE_WEBHOOK_SECRET))) {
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

  const existing = await env.DB.prepare("SELECT event_id, status FROM webhook_events WHERE event_id = ?")
    .bind(event.event_id)
    .first();
  if (existing && existing.status === "completed") {
    return jsonResponse({ ok: true, duplicate: true });
  }

  await env.DB.prepare(
    "INSERT INTO webhook_events (event_id, event_type, received_at, status) VALUES (?, ?, ?, 'processing') ON CONFLICT(event_id) DO UPDATE SET status = 'processing', error = NULL",
  )
    .bind(event.event_id, event.event_type, new Date().toISOString())
    .run();

  try {
    let result = {};
    if (event.event_type === "transaction.completed") {
      result = await processTransactionCompleted(env, event);
    } else if (event.event_type === "adjustment.created" || event.event_type === "adjustment.updated") {
      result = await processAdjustment(env, event);
    }
    if (result?.needsReview) {
      await env.DB.prepare("UPDATE webhook_events SET status = 'needs_review', processed_at = ?, error = ? WHERE event_id = ?")
        .bind(new Date().toISOString(), result.reason || "manual review required", event.event_id)
        .run();
      return jsonResponse({ ok: true, status: "needs_review" });
    }
    await env.DB.prepare("UPDATE webhook_events SET status = 'completed', processed_at = ?, error = NULL WHERE event_id = ?")
      .bind(new Date().toISOString(), event.event_id)
      .run();
    return jsonResponse({ ok: true });
  } catch (error) {
    console.error("Webhook processing failed", event.event_id, error);
    await env.DB.prepare("UPDATE webhook_events SET status = 'failed', processed_at = ?, error = ? WHERE event_id = ?")
      .bind(new Date().toISOString(), String(error?.message || error).slice(0, 800), event.event_id)
      .run();
    return jsonResponse({ error: "processing failed" }, 500);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true, service: "webbotauth-license-api" });
    }
    if (request.method === "POST" && url.pathname === "/paddle/webhook") {
      return handleWebhook(request, env);
    }
    return jsonResponse({ error: "not found" }, 404);
  },
};
