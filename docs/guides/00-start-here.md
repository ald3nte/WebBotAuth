# 00 — Start here: what Web Bot Auth does and where agent keys come from

> **New to Web Bot Auth?** This page is the plain-language starting point: what it is for, how it works, where to find an agent's public keys, what to do when an agent has no key directory, and what the live ecosystem looks like today (checked **2026-12-28**). No cryptography degree required.

## The 30-second brief

Bots and AI agents usually look like ordinary web browsers. Anyone can copy a `User-Agent` string, and IP addresses change. So when a request arrives, how do you know it really came from the agent it claims to be?

**Web Bot Auth gives agents a digital ID card for HTTP.**

1. The agent operator keeps a **private key** secret and publishes the matching **public keys** in a public file called a **key directory** on its own HTTPS domain.
2. Every request the agent sends is **signed** with the private key. The signature travels in HTTP headers (`Signature`, `Signature-Input`, `Signature-Agent`).
3. Your application (or a proxy/CDN in front of it) fetches the public keys from the domain named in the request, checks the signature and applies your trust policy.
4. If everything matches, you get `Verified`: **this request was signed by a key published by that agent's domain**.

Think of it as a passport, not a security guard: the signature proves who signed the request. It does not prove the agent is polite, honest, or allowed to do everything on your site. Those are your rules.

### What it gives you

- **A stronger identity signal than headers alone.** A random script cannot forge a signature without the private key, even if it copies the exact `User-Agent` and IP ranges of a known bot.
- **A way to let legitimate agents through without punishing them.** Avoid blocking useful AI agents behind CAPTCHAs, while keeping rate limits and other controls.
- **Per-agent policy and observability.** Rate-limit or allow features by verified agent, and log which agent and key signed a request.
- **Key rotation without shared secrets.** Agents rotate keys in their published directory; you do not exchange per-site API keys with every provider.
- **A standard that is already live.** RFC 9421 is a published standard; Web Bot Auth is an IETF working-group draft with real directories published by OpenAI, Google (experimental), Meta, DuckDuckGo, Exa, Parallel and others.

### What it does not give you

- **It does not detect unsigned bots.** If an agent does not sign requests, you get `NotSigned`. A published key directory is a precondition for signing, not proof that every request from that company is signed.
- **It does not recognise a model or brand by itself.** You decide which agent hosts/identifiers you trust. WebBotAuth checks the cryptography; your allowlist decides whether `chatgpt.com` or `agent.bot.goog` is welcome.
- **It does not replace authorization.** `Verified` means "signed by a key published at this URL", not "may read customer data" or "can ignore rate limits". Keep authentication, permissions and quotas.
- **It is not a WAF, CAPTCHA, IP reputation system or analytics tool.** Keep normal bot protection for everything else.
- **It does not require you to learn provider quirks.** WebBotAuth accepts full directory URLs and origin-only `Signature-Agent` values, verifies the directory-proof shapes deployed by live operators, and supports operator key labels such as Google's short `kid` out of the box. You configure trust policy, not format workarounds. Use `StrictDraft01` if you need thumbprint `keyid` values and strict draft-01 directory-proof coverage; it does not disable origin-only `Signature-Agent` canonicalization (see [tolerances and deviations](../spec-tracking.md#tolerances-and-deviations)).

---

## How it works, step by step

```text
        Agent operator                                    Your origin
  ┌─────────────────────────┐                      ┌──────────────────────────────┐
  │ 1. Private signing key  │                      │ 4. Read Signature-Agent       │
  │ 2. Public key directory │◄───── HTTPS fetch ───│ 5. Check trust allowlist      │
  │    on its own domain    │                      │ 6. Verify signature + digest  │
  └───────────┬─────────────┘                      │ 7. Verified / Invalid / ...   │
              │ 3. Signed request                    └──────────────────────────────┘
              ▼
        Signature: sig1=:...:
        Signature-Input: sig1=("@authority" "signature-agent";key="sig1");created=...;expires=...;keyid="...";tag="web-bot-auth"
        Signature-Agent: sig1="https://agent.example/.well-known/http-message-signatures-directory"
```

1. **The operator publishes keys.** The directory is a JSON Web Key Set (JWKS): a JSON file listing public keys, usually served at:

   ```text
   https://<agent-host>/.well-known/http-message-signatures-directory
   ```

2. **The agent signs the request.** The signature covers the parts listed in `Signature-Input`, for example `@authority` (the host), `@method`, `@path`, and its own `signature-agent` header. If a request has a body, a `Content-Digest` header lets the verifier check the body was not changed.

3. **Your app reads `Signature-Agent`.** It tells the verifier where the agent's public keys live. Draft-01 uses the directory URL itself; some live operators send only the origin (for example `https://chatgpt.com`). WebBotAuth accepts both and automatically resolves an origin-only value to `/.well-known/http-message-signatures-directory` on that host.

4. **Trust is checked before any network call.** WebBotAuth checks `AllowedAgentHosts` / `AllowedAgentIdentifiers` first. An unknown host is rejected with `untrusted_signature_agent` and its directory is never fetched. This is both policy and SSRF protection.

5. **The directory is fetched safely.** WebBotAuth follows draft-01: HTTPS only, no redirects, strict media type, bounded response size, SSRF filtering for private/loopback/reserved addresses, caching and optional possession-proof validation.

6. **The signature and profile rules are verified.** Key ID, algorithm, timestamps, `tag="web-bot-auth"`, covered components, `Content-Digest` and replay protection are checked.

7. **You get a result and choose a policy.**

   | Result | Meaning | Typical handling |
   | --- | --- | --- |
   | `Verified` | Signature, key, trust policy and replay checks passed | Allow the normal flow, or grant verified-agent benefits; still apply authorization and rate limits |
   | `Invalid` | Tampered, expired, replayed, forbidden algorithm, untrusted agent, etc. | Reject (WebBotAuth middleware returns `403` with `RequireVerified`) |
   | `Unverified` | A signature was present but the key could not be resolved or the directory failed | Treat cautiously, not as verified; fall back to normal checks |
   | `NotSigned` | No Web Bot Auth signature in the request | Run your normal web/API flow |

   A valid signature is a **positive signal**. An unsigned request is not automatically malicious: browsers do not sign, many clients do not sign yet, and some operators only sign a subset of requests.

### Which requests actually get signed? (the part that surprises people)

Web Bot Auth signs **requests made by a client or agent that implements Web Bot Auth**. A model name does not sign anything: GPT, Claude or Gemini is just the model a client calls.

| Where the request comes from | What you will usually see | Typical result |
| --- | --- | --- |
| Normal browser, `curl`, your own script | no `Signature` / `Signature-Input` / `Signature-Agent` | `NotSigned` |
| Ordinary ChatGPT chat / web search, DataForSEO LLM Responses with `web_search` | `ChatGPT-User/1.0`, no signature headers | `NotSigned` |
| Third-party app using a model (OpenCode with GPT Luna, IDE agents, API clients) | the app's own `User-Agent` (for example `OpenCode-User/1.0`); no signature unless that app implements Web Bot Auth | `NotSigned` |
| OpenAI ChatGPT **cloud browser / agent** (for example ChatGPT Work cloud browser on paid plans) | may send `Signature-Agent` with `chatgpt.com` and signature headers on supported traffic | `Verified` (or `Invalid` / `Unverified`; still `NotSigned` if that visit is unsigned) |
| Google-Agent (experimental subset), Meta and other operators that sign | `Signature-Agent` and signature headers on participating requests | `Verified` / `Invalid` / `Unverified` |
| Your own agent using `WebBotAuthSigningHandler` + `UseWebBotAuthDirectory` | full Web Bot Auth | `Verified` |

- A published directory proves the operator can sign some traffic; it does **not** mean every request from that company is signed. OpenAI's `chatgpt.com` directory is for ChatGPT cloud browser traffic, not for the `ChatGPT-User` search fetcher or for `GPTBot` / `OAI-SearchBot` crawlers.
- Changing the model in a third-party app does not change the sender. If OpenCode fetches a page, the request is from OpenCode; if you call a model API, it is from your process. Only the client/operator can sign it by implementing Web Bot Auth and publishing keys.
- Use IP/User-Agent documentation, WAF, rate limits, authentication or CAPTCHAs for unsigned traffic (ordinary ChatGPT search, API clients, third-party agents). Web Bot Auth is the stronger identity layer for traffic that is actually signed.
- Seeing `NotSigned` during a test is not a library failure: it means the request carried no Web Bot Auth signature. To test the signed path, use a signed cloud browser/agent or your own signing agent.

---

## Where do I get an agent's key directory?

This is the question most people ask first. There are two related values:

- **Directory URL** — the full HTTPS address of the JWKS file, used when checking a directory or pinning an exact identifier.
- **Host** — the domain name you put in `AllowedAgentHosts`, for example `"chatgpt.com"` (no `https://`, no path).

Most live directories follow the same pattern:

```text
https://<provider-host>/.well-known/http-message-signatures-directory
```

### Live directories checked on 2026-12-28

All rows below returned `200` with `Content-Type: application/http-message-signatures-directory+json` and a JSON `keys` array. This is a snapshot; providers can change or remove directories.

| Provider / agent | Directory URL | Host for `AllowedAgentHosts` | What we saw |
| --- | --- | --- | --- |
| **OpenAI — ChatGPT cloud browser** (ChatGPT agent / ChatGPT Work cloud browser) | `https://chatgpt.com/.well-known/http-message-signatures-directory` | `chatgpt.com` | Ed25519 keys; `kid` = RFC 7638 thumbprint; directory response signed |
| **Google — Google-Agent** (experimental; only a subset of requests) | `https://agent.bot.goog/.well-known/http-message-signatures-directory` | `agent.bot.goog` | Ed25519 keys; short `kid` values (not thumbprints) — see caveat below |
| **Meta** (keys published on Meta's own domain) | `https://www.meta.com/.well-known/http-message-signatures-directory` | `www.meta.com` | 5 Ed25519 keys; `meta.com` redirects to `www.meta.com`, and verifiers do not follow redirects |
| **DuckDuckGo — DuckAssistBot** | `https://assistbot.duckduckgo.com/.well-known/http-message-signatures-directory` | `assistbot.duckduckgo.com` | Ed25519 key |
| **Exa — crawler** | `https://crawler.exa.ai/.well-known/http-message-signatures-directory` | `crawler.exa.ai` | Ed25519 key |
| **Parallel — ShapBot** | `https://shapbot.parallel.ai/.well-known/http-message-signatures-directory` | `shapbot.parallel.ai` | Ed25519 keys; draft-01 proof accepted by default resolver |
| **You.com** | `https://you.com/.well-known/http-message-signatures-directory` | `you.com` | 1 Ed25519 key; no `kid` member (use the key thumbprint) |
| **Browserbase** | `https://www.browserbase.com/.well-known/http-message-signatures-directory` | `www.browserbase.com` | Ed25519 keys |
| **Muse** | `https://muse.ai/.well-known/http-message-signatures-directory` | `muse.ai` | Ed25519 keys |
| **Fossick** | `https://fossick.bot/.well-known/http-message-signatures-directory` | `fossick.bot` | Ed25519 key |
| **Enfilade** | `https://enfilade.guide/.well-known/http-message-signatures-directory` | `enfilade.guide` | Ed25519 key; draft-01 proof accepted by default resolver |

**OpenAI note:** `openai.com` is **not** the ChatGPT cloud browser directory. OpenAI's crawlers (GPTBot, OAI-SearchBot, etc.) are separate from the signed cloud browser; the directory lives on `chatgpt.com`.

**Google note:** Google calls its Web Bot Auth usage experimental and signs only a subset of `Google-Agent` requests. WebBotAuth handles Google's origin-only `Signature-Agent`, short non-thumbprint `kid` labels and directory proof automatically.

### Live directories checked — no directory found at these hosts

These returned `404`, HTML instead of a directory, or an error on **2026-12-28**:

| Operator / agent | Hosts checked | Result |
| --- | --- | --- |
| **Anthropic — Claude / ClaudeBot** | `claude.ai`, `claude.com`, `anthropic.com` | No directory (`404`). Anthropic uses other identification methods (for example `Claude-Agent` token and published IP/agent files), not Web Bot Auth |
| **Perplexity** | `perplexity.ai`, `www.perplexity.ai` | No directory (`404`) |
| **xAI — Grok** | `x.ai`, `grok.com` | No directory (`404`) |
| **Microsoft — Copilot** | `copilot.microsoft.com`, `microsoft.com` | Redirects to Bing HTML / `404` — not a key directory |
| **Mistral** | `mistral.ai` | No directory (`404`) |
| **Cohere** | `cohere.com` | No directory (`404`) |
| **DeepSeek** | `deepseek.com` | No directory (`404`) |
| **Apple** | `apple.com` | No directory (`404`) |
| **Amazon** | `amazon.com` | `503`/HTML — not a key directory |
| **OpenAI crawlers** (GPTBot, OAI-SearchBot, etc.) | `openai.com` | No directory (`404`); crawler traffic uses documented IP lists and User-Agent checks |

> **Important:** "No directory found" means no directory was published at those hostnames on that date. It is **not** proof that the operator never signs any request, and it can change tomorrow. Always check the operator's current documentation and your own request logs.

### How to check a directory yourself

Run `curl` **without** `-L` (the verifier does not follow redirects):

```bash
curl -i https://chatgpt.com/.well-known/http-message-signatures-directory
```

A usable directory should show:

- `HTTP/1.1 200 OK` (a `301`/`302` is not usable directly),
- `Content-Type: application/http-message-signatures-directory+json`,
- a JSON body shaped like:

  ```json
  {
    "keys": [
      {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": "…",
        "kid": "…",
        "use": "sig"
      }
    ]
  }
  ```

- optionally `Signature-Input` / `Signature` headers (a signed directory response / possession proof), and `Cache-Control` headers.

Quick checklist for a directory:

- [ ] HTTPS with a valid certificate
- [ ] `200 OK`, no redirect
- [ ] Correct media type
- [ ] JSON `keys` array, asymmetric keys only (Ed25519, ECDSA or RSA)
- [ ] Directory response proof verifies if you require possession proofs (`RequireProofForUse`)
- [ ] In strict draft-01 mode (`StrictDraft01 = true`), each well-known `kid` equals the key's JWK SHA-256 thumbprint
- [ ] Keys have sensible `use`, `nbf`/`exp` values (if present)

### How to find the host for a new provider

1. **Start with the operator's official documentation.** Look for "Web Bot Auth", "HTTP Message Signatures", "signed requests" or "agent allowlisting". Official pages we used for this guide:
   - OpenAI: <https://developers.openai.com/commerce/agent-access>
   - Google: <https://developers.google.com/crawling/docs/crawlers-fetchers/web-bot-auth> and <https://developers.google.com/crawling/docs/crawlers-fetchers/allow-google-agent>
2. **Inspect real requests in your logs.** Add temporary logging of the `Signature-Agent` header (for example in `PassThrough` mode). You may see a dictionary value such as `sig1="https://chatgpt.com/.well-known/http-message-signatures-directory"` or an origin-only value such as `sig1="https://chatgpt.com"`. This is only a diagnostic clue — **anyone can send any header value**.
3. **Test the candidate directory URL** with the `curl` check above.
4. **Put only the officially documented host in `AllowedAgentHosts`.** Never trust a host just because a request claimed it.

If a provider's documentation does not mention Web Bot Auth at all, treat it as **not supported yet** and use the fallbacks below.

---

## Put it in your code

```csharp
using WebBotAuth;
using WebBotAuth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddWebBotAuthDirectoryResolver(options =>
{
    // Default ValidatePresent checks directory proofs when the provider sends one.
    // RequireProofForUse is stricter: only keys carrying a valid possession proof are usable.
    options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.ValidatePresent;
});

var app = builder.Build();

app.UseWebBotAuth(options =>
{
    options.Policy = WebBotAuthRequestPolicy.RequireVerified;

    // Hosts from the table above (or from your provider's official docs).
    options.Verification.AllowedAgentHosts = new[]
    {
        "chatgpt.com",
        "www.meta.com",
    };

    // Or pin exact directory identifiers instead of whole hosts:
    // options.Verification.AllowedAgentIdentifiers = new[]
    // {
    //     "https://chatgpt.com/.well-known/http-message-signatures-directory",
    // };
});
```

What the trust settings mean:

| Setting | Value to use | Meaning |
| --- | --- | --- |
| `AllowedAgentHosts` | `"chatgpt.com"`, `"www.meta.com"` | Exact host match. No `https://`, no path. A leading dot (`".partner.example"`) matches strict subdomains only. Empty collection denies all. |
| `AllowedAgentIdentifiers` | `"https://chatgpt.com/.well-known/http-message-signatures-directory"` | Exact normalized agent URL, including the path. Query is ignored. |
| `AgentTrustValidator` | custom predicate | Escape hatch for partner-specific rules. |
| `AllowedAgentHosts = null` (default) | — | Any HTTPS agent URL passes if the cryptography is valid. Fine for observation, **not a production trust policy**. |

All configured checks must pass (logical AND). A rejected host is stopped **before** WebBotAuth makes any outbound request to its directory.

> **Do not** use `"*"`, `"com"`, `".com"` or a guessed host as a shortcut. That lets anyone who buys a domain and publishes their own keys appear as a "verified" agent.

---

## What to do when an agent doesn't publish a directory

Some popular agents (for example Anthropic's Claude, as of 2026-12-28) do not publish a Web Bot Auth key directory. WebBotAuth cannot verify what does not exist. Do **not** invent a host, disable verification for that route, or trust a self-asserted header by itself.

Use a layered fallback:

1. **Treat its requests as `NotSigned`.** That is the honest result. Keep your normal flow for them.
2. **Use the operator's documented verification method** instead:
   - **IP ranges from official files** plus forward-confirmed reverse DNS where supported.
   - **Provider tokens / User-Agent** (spoofable alone, so combine with IP checks and rate limits).
   - **Your own API keys, OAuth or mTLS** for first-party integrations and signed-in users.
   - **CDN/WAF bot verification** if your edge provider supports it.
3. **Do not block every unsigned request by default.** Browsers, your own API clients and many legitimate bots are unsigned. Apply CAPTCHAs/rate limits based on risk, not on "unsigned" alone.
4. **Ask the provider to publish a directory.** Adoption grows when origins show demand. If a provider you need uses Web Bot Auth elsewhere, ask them for the exact `Signature-Agent` host and directory URL.
5. **Monitor and re-check.** Log the `Signature-Agent` header in `PassThrough` mode and watch for `Verified` / `Unverified` results. Providers change formats and rollout status.
6. **If you are the agent operator:** publish a directory with [`UseWebBotAuthDirectory`](04-publish-key-directory.md), sign requests with [`WebBotAuthSigningHandler`](03-sign-httpclient.md), and tell your users the exact `Signature-Agent` URL and host to trust. This is the fastest way to make your agent verifiable.

| Agent / provider | Fallback while no directory is available |
| --- | --- |
| Anthropic Claude / ClaudeBot | Use Anthropic's official crawler IP/agent documentation and tokens; use your own auth for signed-in/API traffic |
| OpenAI crawlers (GPTBot, OAI-SearchBot, etc.) | OpenAI's published IP ranges + User-Agent checks; the signed ChatGPT cloud browser is separate (`chatgpt.com`) |
| Google-Agent | Google's `user-triggered-agents.json` IP ranges + reverse DNS + `Google-Agent` User-Agent; Web Bot Auth is experimental and partial |
| Microsoft, Perplexity, xAI, Mistral, DeepSeek, etc. | Official crawler IP/UA docs and normal bot protection; check provider docs periodically |

---

## Live provider compatibility (built in)

You do not have to configure provider-specific workarounds. WebBotAuth verifies the formats live operators actually send, cryptographically and with the same security checks:

- **`Signature-Agent` styles:** full directory URL (draft-01), legacy bare String (`"https://chatgpt.com"`), Dictionary origin (`g="https://agent.bot.goog"`), and Dictionary full URL. Origin-only values resolve to the well-known directory on the same host; `AllowedAgentHosts` and `AllowedAgentIdentifiers` work consistently.
- **Directory proof shapes:** draft-01 (`@authority;req` + `content-digest`), legacy `@authority;req` without a digest (Meta, DuckDuckGo, Exa, Google, Fossick, Muse), and request-style `@authority` proofs (You.com, Browserbase). Signatures, timestamps, algorithms, key matching and any covered `content-digest` are still verified.
- **Key IDs:** RFC 7638 thumbprints or operator key labels such as Google's six-character `kid` values. Matching is thumbprint-first and only falls back to a unique exact `kid`; ambiguous labels are rejected.
- **Default policy:** `ValidatePresent` and `RequireProofForUse` both resolve all 11 live directories listed above, including the origin-only and legacy-proof providers. `SignaturePolicy = Ignore` remains available as an explicit escape hatch but is not needed for live providers.

Live check (2026-12-28) using [`samples/WebBotAuth.ProviderCheck`](../../samples/WebBotAuth.ProviderCheck/Program.cs), which reads its provider list from [`providers/providers.json`](../../providers/providers.json): all 11 providers returned `Found (proof OK)` with `ValidatePresent` (Default), with `RequireProofForUse` (RequireProof), and when called with the origin-only URL. The origin-only check uses the default `ValidatePresent`, matching the verifier; `RequireProofForUse` is a separate stricter option reported in its own column but not required for overall success. Some directories sign only specific keys with a possession proof; if a provider does not prove every key, the default `ValidatePresent` is the most compatible choice.

### If you want stricter draft-01 checks

Set `StrictDraft01 = true` on `WebBotAuthVerificationOptions` and/or `WebBotAuthDirectoryOptions` to require thumbprint `keyid` values, reject non-thumbprint `kid` values in well-known directories, and require strict draft-01 directory-proof coverage (`@authority;req` + `content-digest`) and thumbprint proof keyids. It does not disable origin-only `Signature-Agent` canonicalization, and legacy bare String values are controlled separately by `AcceptLegacySignatureAgentString`. The default is `false` (interoperable); see the [tolerance table](../spec-tracking.md#tolerances-and-deviations).

Security boundaries do not change: you still need an explicit `AllowedAgentHosts` / `AllowedAgentIdentifiers` allowlist in production, SSRF/redirect/media-type/size limits stay on, and test keys, bad signatures, bad digests and expired proofs are rejected.

---

## Quick checklist

- [ ] Install `WebBotAuth.AspNetCore` for verification, or `WebBotAuth.HttpClient` for signing.
- [ ] Read the provider's official documentation; do not guess the host.
- [ ] Verify the directory with `curl` (200, correct media type, JSON `keys`).
- [ ] Configure an explicit `AllowedAgentHosts` or `AllowedAgentIdentifiers`; never use `*.com` or `*`.
- [ ] Use the default interoperable mode; set `StrictDraft01 = true` only if your compliance policy requires the stricter checks listed above.
- [ ] Keep fallback verification (IP/UA/auth/rate limits) for unsigned and unsupported agents.
- [ ] Handle `Verified`, `Invalid`, `Unverified` and `NotSigned` separately.
- [ ] Log `Outcome`, `Code`, `AgentIdentifier` and `KeyId`; never log private keys or full request bodies.
- [ ] Re-check directory status periodically — the ecosystem is changing quickly.

## Where to go next

- [01 — Quickstart](01-quickstart.md) — run the offline demo and install the packages.
- [02 — Verify requests in ASP.NET Core](02-verify-aspnetcore.md) — middleware, outcomes, production setup.
- [04 — Publish a signed key directory](04-publish-key-directory.md) — if you operate an agent.
- [07 — Trust policy and allowlists](07-trust-policy.md) — deeper policy patterns and edge cases.
- [10 — Security model and compatibility](10-security-model-and-compatibility.md) — guarantees, limits and defaults.
- [11 — Testing WebBotAuth integrations](11-testing.md) — manual clock, fake directories and scenario table.
- [12 — ASP.NET Core: verified-agent authorization and rate limiting](12-aspnetcore-authorization-rate-limiting.md) — policies, per-agent limits and proxy/YARP recipes.
- [FAQ](../FAQ.md) — when not to use WebBotAuth, license fit, security and procurement, compatibility.

Standards and official operator pages:

- RFC 9421 — HTTP Message Signatures: <https://www.rfc-editor.org/rfc/rfc9421>
- IETF Web Bot Auth draft-01: <https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/01/>
- OpenAI — cloud browser access and message signatures: <https://developers.openai.com/commerce/agent-access>
- Google — authenticate requests with Web Bot Auth (experimental): <https://developers.google.com/crawling/docs/crawlers-fetchers/web-bot-auth>
- Google — allow Google-Agent traffic: <https://developers.google.com/crawling/docs/crawlers-fetchers/allow-google-agent>
