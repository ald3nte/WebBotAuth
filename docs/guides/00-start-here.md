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
- **It is not magic for agents that use non-standard formats.** See [Reality check](#reality-check-live-providers-vs-webbotauth-100s-strict-resolver) below for current live-provider caveats.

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

3. **Your app reads `Signature-Agent`.** It tells the verifier where the agent's public keys live. In the current draft (`draft-ietf-webbotauth-httpsig-protocol-01`), this value is the directory URL itself. Older deployments and some live operators send only the origin (for example `https://chatgpt.com`) and expect the verifier to append the well-known path — see the reality check below.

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

**Google note:** Google calls its Web Bot Auth usage experimental and signs only a subset of `Google-Agent` requests. Its directory and header format have compatibility caveats; read the reality check before relying on it.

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
- [ ] In a draft-01 well-known directory, each `kid` equals the key's JWK SHA-256 thumbprint
- [ ] Directory response proof verifies if you require possession proofs (`RequireProofForUse`)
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
    // RequireProofForUse is stricter: only keys with a valid draft-01 proof are usable.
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

## Reality check: live providers vs WebBotAuth 1.0.0's strict resolver

WebBotAuth 1.0.0 implements **draft-01 strictly**. The live ecosystem still has earlier variations, so the directory **existing** does not automatically mean the built-in resolver can fetch and validate it today.

Three differences matter:

1. **Bare-origin `Signature-Agent`.** Draft-01 expects `Signature-Agent` to be the directory URL itself. Some live services (OpenAI's cloud browser in its published examples, Google-Agent) send only an origin such as `https://chatgpt.com` or `https://agent.bot.goog` and expect the verifier to append `/.well-known/http-message-signatures-directory`. WebBotAuth 1.0.0 fetches the URL as sent, so an origin-only value returns HTML and key resolution fails.
2. **Non-draft directory proofs.** Meta, DuckDuckGo, Exa, You.com and others sign their directory responses, but their proof may omit `content-digest` or `@authority;req` required by draft-01. The default `ValidatePresent` rejects those; `SignaturePolicy = Ignore` accepts the key set over HTTPS without validating the directory response proof.
3. **Non-thumbprint `kid`.** Google's directory uses short `kid` values (for example `mhxuPw`) instead of RFC 7638 thumbprints. The built-in resolver rejects a well-known directory whose `kid` is not the key thumbprint.

### Matrix: directory resolution with WebBotAuth 1.0.0 (checked 2026-12-28)

Tested by calling `WebBotAuthDirectoryKeyResolver.ResolveAsync` against each live directory URL with a key ID from that directory.

| Directory URL used | Default (`ValidatePresent` / `RequireProofForUse`) | `SignaturePolicy = Ignore` | Note |
| --- | --- | --- | --- |
| `https://chatgpt.com/.well-known/…` | ✅ Found (proof valid) | ✅ Found | Works when the request carries the full well-known URL |
| `https://chatgpt.com` (bare origin) | ❌ `Content-Type 'text/html'` | ❌ same | Built-in resolver does not append the well-known path |
| `https://www.meta.com/.well-known/…` | ❌ proof must cover `content-digest` | ✅ Found | Use `www.meta.com`, not redirecting `meta.com` |
| `https://agent.bot.goog/.well-known/…` | ❌ `kid` is not a thumbprint | ❌ same | Not supported by the built-in resolver in 1.0.0 |
| `https://you.com/.well-known/…` | ❌ proof must cover `@authority;req` | ✅ Found | |
| `https://assistbot.duckduckgo.com/.well-known/…` | ❌ proof must cover `content-digest` | ✅ Found | |
| `https://crawler.exa.ai/.well-known/…` | ❌ proof must cover `content-digest` | ✅ Found | |
| `https://shapbot.parallel.ai/.well-known/…` | ✅ Found | ✅ Found | |
| `https://www.browserbase.com/.well-known/…` | ❌ proof must cover `@authority;req` | ✅ Found | |
| `https://muse.ai/.well-known/…` | ❌ proof must cover `content-digest` | ✅ Found | |
| `https://fossick.bot/.well-known/…` | ❌ proof must cover `content-digest` | ✅ Found | |
| `https://enfilade.guide/.well-known/…` | ✅ Found | ✅ Found | |

`SignaturePolicy = Ignore` still uses HTTPS, host allowlisting, SSRF protection, bounded responses and the request signature itself — but it no longer checks the directory response's possession proof. Use it only when you accept that trade-off for a provider you trust, and prefer strict validation when the provider supports it.

### Workaround for providers that send a bare origin

If a trusted provider sends only `https://<host>` in `Signature-Agent` and publishes keys at `/.well-known/http-message-signatures-directory`, you can map the origin to the well-known URL with a small `IWebBotAuthKeyResolver` wrapper. The trust allowlist still checks the original host first.

```csharp
using WebBotAuth;

public sealed class OriginAwareDirectoryResolver(WebBotAuthDirectoryKeyResolver inner)
    : IWebBotAuthKeyResolver, IDisposable
{
    public ValueTask<WebBotAuthKeyResolution> ResolveAsync(
        Uri agentUrl,
        string keyId,
        CancellationToken cancellationToken = default)
    {
        if (agentUrl.AbsolutePath == "/" && string.IsNullOrEmpty(agentUrl.Query))
        {
            var directoryUri = new UriBuilder(agentUrl)
            {
                Path = WebBotAuthAgentUrls.WellKnownPath,
                Query = string.Empty,
            }.Uri;
            return inner.ResolveAsync(directoryUri, keyId, cancellationToken);
        }

        return inner.ResolveAsync(agentUrl, keyId, cancellationToken);
    }

    public void Dispose() => inner.Dispose();
}
```

Register it instead of `AddWebBotAuthDirectoryResolver()`:

```csharp
builder.Services.AddSingleton<IWebBotAuthKeyResolver>(_ =>
    new OriginAwareDirectoryResolver(new WebBotAuthDirectoryKeyResolver(
        new WebBotAuthDirectoryOptions
        {
            // Keep ValidatePresent for OpenAI's compliant directory.
            // Use Ignore for providers whose directory proof is non-draft-01 (Meta, You.com, ...).
            SignaturePolicy = WebBotAuthDirectorySignaturePolicy.ValidatePresent,
        })));
```

Caveats for this workaround:

- `AllowedAgentIdentifiers` sees the original `Signature-Agent` value (`https://chatgpt.com/` for an origin-only request), so prefer `AllowedAgentHosts` when using origin-only providers.
- This is a bridge for the current transition period. Remove it when the provider sends the full directory URL, or when a newer WebBotAuth version adds native compatibility.
- Google-Agent is not fixed by this wrapper alone: it also needs the short-`kid` and proof differences handled. Keep Google's documented IP/User-Agent fallback until support is added.

---

## Quick checklist

- [ ] Install `WebBotAuth.AspNetCore` for verification, or `WebBotAuth.HttpClient` for signing.
- [ ] Read the provider's official documentation; do not guess the host.
- [ ] Verify the directory with `curl` (200, correct media type, JSON `keys`).
- [ ] Configure an explicit `AllowedAgentHosts` or `AllowedAgentIdentifiers`; never use `*.com` or `*`.
- [ ] Check the compatibility matrix before relying on an origin-only or non-thumbprint provider.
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

Standards and official operator pages:

- RFC 9421 — HTTP Message Signatures: <https://www.rfc-editor.org/rfc/rfc9421>
- IETF Web Bot Auth draft-01: <https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/01/>
- OpenAI — cloud browser access and message signatures: <https://developers.openai.com/commerce/agent-access>
- Google — authenticate requests with Web Bot Auth (experimental): <https://developers.google.com/crawling/docs/crawlers-fetchers/web-bot-auth>
- Google — allow Google-Agent traffic: <https://developers.google.com/crawling/docs/crawlers-fetchers/allow-google-agent>
