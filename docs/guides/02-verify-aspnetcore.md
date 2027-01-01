# 02 — Verify requests in ASP.NET Core

This guide adds Web Bot Auth verification to an existing ASP.NET Core 8/9/10 application.

## 1. Install

```bash
dotnet add package WebBotAuth.AspNetCore --version 1.2.0
```

## 2. Register the directory resolver

```csharp
using WebBotAuth;
using WebBotAuth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddWebBotAuthDirectoryResolver(options =>
{
    // ValidatePresent (default): validate directory signatures when present; works with live providers.
    // RequireProofForUse: only keys carrying a valid possession proof may be used.
    options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.ValidatePresent;

    // Keep these defaults in production:
    // options.AllowPrivateNetwork = false;
    // options.RequestTimeout = TimeSpan.FromSeconds(5);
    // options.MaxResponseBytes = 256 * 1024;
    // options.MaxKeys = 100;
    // options.DefaultCacheDuration = TimeSpan.FromMinutes(5);
    // options.NegativeCacheDuration = TimeSpan.FromSeconds(60);
});

var app = builder.Build();
```

`AddWebBotAuthDirectoryResolver` registers a singleton `WebBotAuthDirectoryKeyResolver` as `IWebBotAuthKeyResolver`. Only enable `AllowPrivateNetwork` in tests or trusted private deployments — never when directory URLs come from untrusted requests.

## 3. Add the middleware

```csharp
app.UseForwardedHeaders(); // if behind a reverse proxy; see guide 09
app.UseWebBotAuth(options =>
{
    options.Policy = WebBotAuthRequestPolicy.RequireVerified;

    // Trust policy runs BEFORE any outbound directory fetch.
    // Use hosts from provider documentation; see guide 00 for the live list checked 2026-12-28.
    options.Verification.AllowedAgentHosts = new[] { "chatgpt.com", ".trusted-partner.example" };
    // Or pin exact agent identifiers:
    // options.Verification.AllowedAgentIdentifiers = new[]
    // {
    //     "https://chatgpt.com/.well-known/http-message-signatures-directory",
    // };

    // Optional strictness:
    // options.Verification.RequireNonce = true;
    // options.Verification.AllowedAlgorithms = new[] { HttpSignatureAlgorithm.Ed25519, HttpSignatureAlgorithm.EcdsaP256Sha256 };
});

app.MapGet("/protected", (HttpContext context) =>
{
    var result = context.GetWebBotAuthResult();
    var signature = context.GetPrimaryWebBotAuthSignature();
    return Results.Ok(new
    {
        outcome = result?.Outcome.ToString(),
        agent = signature?.AgentIdentifier,
        keyId = signature?.KeyId,
        directorySigned = signature?.DirectoryResponseSigned,
    });
});

app.Run();
```

`UseWebBotAuth` applies to every request that reaches it in the pipeline. With `RequireVerified`, scope it to protected routes (for example with `app.UseWhen(...)`) so public pages, health checks and your own signed directory endpoint are not rejected; if you use `UseWebBotAuthDirectory`, register it before `UseWebBotAuth` as the samples do.

## 4. Results and HTTP responses

`context.GetWebBotAuthResult()` returns `WebBotAuthVerificationResult`:

| Property | Meaning |
| --- | --- |
| `Outcome` | `NotSigned`, `Invalid`, `Unverified`, or `Verified` |
| `Signatures` | One result per signature label, plus malformed/missing value entries |
| `PrimarySignature` | First `Verified` signature, if any |

`WebBotAuthSignatureResult` exposes `Label`, `Outcome`, `Code` (see guide 08), `Detail`, `KeyId`, `Algorithm`, `AgentIdentifier`, `AgentFetchUrl`, `Nonce`, `Created`, `Expires`, `Key` (public material) and `DirectoryResponseSigned`.

Recommended origin policy:

| Outcome | Typical handling |
| --- | --- |
| `Verified` | Apply your allowlist/authorization; treat as the identified agent |
| `NotSigned` | Normal web flow (page, API key auth, CAPTCHA or rate limit if other signals are suspicious) |
| `Invalid` | Reject with `403` (tampering, spoofing, expired/replayed signature, forbidden agent) |
| `Unverified` | Treat cautiously — key could not be resolved; `401`/`403`/challenge, not as verified |

With `Policy = RequireVerified`, the middleware rejects non-verified requests automatically:

- status `403` (configurable via `RejectionStatusCode`),
- `WebBotAuth-Outcome: NotSigned | Invalid | Unverified`,
- `Accept-Signature` header describing what the client should cover,
- unless `OnRejected` is set, in which case your callback owns the response.

`PassThrough` mode never rejects; it only attaches the result so downstream code decides.

## 5. Reading result fields and logging

The middleware already emits a built-in per-request `Debug` log (EventId `1000`) with `outcome`, `code`, `policy`, `signatureCount` and, only for verified requests, the normalized `agent` identifier. With default `Information` filtering nothing is written. Opt in with:

```csharp
builder.Logging.AddFilter("WebBotAuth.AspNetCore.WebBotAuthMiddleware", LogLevel.Debug);
```

Built-in traces (`WebBotAuth.Verify`, `WebBotAuth.DirectoryFetch`) and six `WebBotAuth` meter instruments are exposed through standard `ActivitySource`/`Meter`; see [Observability](../observability.md) for the instrumentation contract, redaction rules and OpenTelemetry wiring.

Read result fields directly when you need custom logic or logs:

```csharp
app.Use(async (context, next) =>
{
    await next();
    var result = context.GetWebBotAuthResult();
    // result?.Outcome, result?.PrimarySignature?.Code, result?.PrimarySignature?.DirectoryResponseSigned
});
```

Never log private keys, raw authorization headers, nonces, key ids, full request bodies, `Detail` or `AgentFetchUrl` (they can echo attacker-controlled input).

## 6. Trust policy (required in production)

A valid signature only proves possession of a key. Without a trust policy, **any** HTTPS agent URL can pass.

```csharp
options.Verification.AllowedAgentHosts = new[] { "chatgpt.com" };
```

Need the actual host strings? See [00 — Start here: where do I get an agent's key directory?](00-start-here.md#where-do-i-get-an-agents-key-directory) for the live list checked 2026-12-28 (`chatgpt.com`, `agent.bot.goog`, `www.meta.com`, …) and how to verify a directory with `curl`. Origin-only `Signature-Agent` values, legacy directory proofs and short `kid` labels are handled automatically; see [live provider compatibility](00-start-here.md#live-provider-compatibility-built-in).

- Entry without a leading dot: exact host match.
- Entry starting with `.` (e.g. `.partner.example`): any strict subdomain (`eu.partner.example` matches; `evilpartner.example` and `partner.example` do not).
- `AllowedAgentIdentifiers`: exact normalized agent URLs (query removed); checked against the Signature-Agent identifier.
- `AgentTrustValidator`: `Func<WebBotAuthAgentUrl, bool>` for custom rules (for example require the well-known path, or a specific query).
- All configured checks must pass (AND). An empty collection denies every agent. `null` disables that check.

See [07 — Trust policy and allowlists](07-trust-policy.md) for patterns and edge cases.

## 7. Body size and Content-Digest

The middleware buffers the request body up to `MaxBufferedBodyBytes` (default **1 MiB**) so it can validate a covered `Content-Digest` and still let downstream read the body. If the body is larger than the limit, the middleware passes no body to the verifier; a signature that covers `content-digest` then fails with `content_digest_body_missing`.

```csharp
options.MaxBufferedBodyBytes = 4 * 1024 * 1024; // raise consciously; memory cost per request
```

For large uploads, consider a separate endpoint or accept that body coverage has a configured bound. For GET/HEAD requests there is no body to buffer.

## 8. Behind a reverse proxy

`@authority` and `@target-uri` are derived from the scheme, host, path and query that the middleware sees. Behind a proxy, forwarded headers must be configured correctly and trusted only from your proxy:

```csharp
using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor
        | ForwardedHeaders.XForwardedProto
        | ForwardedHeaders.XForwardedHost;
    // Trust only your proxy/CDN. Never clear KnownProxies or the known-networks list
    // without re-adding every proxy that is allowed to set forwarded headers.
    options.KnownProxies.Add(IPAddress.Parse("203.0.113.10"));
    // For proxy CIDR ranges, add the network too: KnownNetworks on .NET 8/9,
    // KnownIPNetworks on .NET 10.
});
```

Call `app.UseForwardedHeaders()` before `app.UseWebBotAuth()`. See [09 — Reverse proxy and hosting](09-reverse-proxy-and-hosting.md); for YARP and gateway topologies see [12 — ASP.NET Core: verified-agent authorization and rate limiting](12-aspnetcore-authorization-rate-limiting.md#7-forwarded-headers-reverse-proxy-and-yarp).

## 9. Testing locally

Without a real signed request:

```bash
curl -i https://localhost:5001/protected
# HTTP/1.1 403 Forbidden
# WebBotAuth-Outcome: NotSigned
# Accept-Signature: sig1=("@authority" "@method" "@path" "signature-agent";key="sig1");created;expires;keyid;tag="web-bot-auth"
```

For tests, inject an `HttpMessageHandler` into `WebBotAuthDirectoryKeyResolver` or register an `InMemoryWebBotAuthKeyResolver` as `IWebBotAuthKeyResolver` instead of calling a real directory; `AllowPrivateNetwork` stays `false`. See [11 — Testing WebBotAuth integrations](11-testing.md) for the handler-injected directory, `WebApplicationFactory` recipe, manual clock and scenario table.

For a valid manual request, use the offline demo (`samples/WebBotAuth.LocalDemo`) or a bot using [03 — Sign requests with HttpClient](03-sign-httpclient.md) and a directory published with [04 — Publish a signed key directory](04-publish-key-directory.md).

`AllowPrivateNetwork = true` is only for a real localhost socket test (dev only) and is not needed for handler-injected tests. When testing against a live `http://localhost` endpoint, use an HTTPS tunnel or a test scheme/host that matches the signed URI.

## Production checklist

- [ ] `Policy = RequireVerified` for protected endpoints (or custom logic for `Unverified`/`NotSigned`).
- [ ] Explicit trust policy (`AllowedAgentHosts`, `AllowedAgentIdentifiers` and/or `AgentTrustValidator`).
- [ ] `AllowPrivateNetwork` left `false`.
- [ ] `SignaturePolicy = RequireProofForUse` if you rely on Appendix B domain binding.
- [ ] `UseForwardedHeaders` configured before `UseWebBotAuth` when behind a proxy.
- [ ] Shared atomic `IWebBotAuthReplayCache` registered for multi-instance deployments (guide 06).
- [ ] Logging of outcome/code without secrets; monitoring of `KeyResolutionFailed`/`Unverified` rates.
- [ ] `MaxBufferedBodyBytes` sized for your request bodies.
