# 12 - ASP.NET Core: verified-agent authorization and rate limiting

WebBotAuth 1.1.0 has **no repository API** for authorization policies, claims mapping, named authentication schemes or rate-limiter partition keys. Everything in this guide is a recipe built on ASP.NET Core built-ins from the `Microsoft.AspNetCore.App` shared framework plus the existing `HttpContext.GetWebBotAuthResult()` result — no new NuGet dependency and no changes to the library. The helper types below are user code you copy into your application.

Companion guides: [02 — Verify requests in ASP.NET Core](02-verify-aspnetcore.md) for middleware setup and the result model, [11 — Testing WebBotAuth integrations](11-testing.md) for manual clocks, fake directories and `WebApplicationFactory`.

## 1. Model: identity is not authorization

Verification proves one thing: **this request was signed by the key published at this agent URL** (subject to your trust policy and directory proof policy). It does not decide whether that agent may use a given endpoint. Authorization policies constrain *which verified agent* may call an endpoint; rate limiting constrains *how much* each verified agent (or anonymous caller) may consume.

- **Signed agents only.** `NotSigned` is ordinary web traffic (browsers, scripts, API clients), not a bot verdict. Do not turn `NotSigned` into "block" by default, and do not treat `Verified` as "trusted" without a host/identifier policy.
- **This is not bot detection.** It identifies clients that implement Web Bot Auth; it does not classify unsigned clients.
- **No default `ClaimsPrincipal` changes.** Do not set WebBotAuth as the default authentication scheme and do not copy agent identity into `HttpContext.User` globally. The recipes below read the per-request result directly, so an existing cookie/JWT user is unaffected and a valid cookie/JWT identity never satisfies a WebBotAuth policy.
- **Configure `LicenseId` (commercial holders).** Set `LicenseId` on `WebBotAuthMiddlewareOptions` and `WebBotAuthDirectoryOptions` as a required configuration step. It is stored configuration, not validated at runtime. The library sends no telemetry.

## 2. Pipeline order

Recommended order for a mixed public/protected application:

```text
UseForwardedHeaders()
  → UseRouting()
  → UseWebBotAuth(options => options.Policy = PassThrough, ...)
  → UseRateLimiter()
  → UseAuthentication()
  → UseAuthorization()
  → endpoints
```

Why this order:

- **`UseForwardedHeaders` first.** `WebBotAuthMiddleware` derives `@authority`, `@method`, `@path` and query from `Request.Scheme`, `Request.Host`, `Request.Path` and `Request.QueryString`. Behind a proxy, trusted forwarded headers must be applied before verification (see section 7).
- **`UseWebBotAuth` before every reader of the result.** `UseWebBotAuth` attaches the `WebBotAuthVerificationResult` to the request; the authorization handler and partition-key helper read it via `HttpContext.GetWebBotAuthResult()`. If a reader runs before `UseWebBotAuth` (wrong order) or `UseWebBotAuth` is missing, there is no result and the policy fails closed with no identity.
- **`PassThrough` vs `RequireVerified`.** `PassThrough` (the default) never rejects; it attaches the result so per-endpoint policies decide. Use `RequireVerified` only when the **whole** app (or whole branch) is protected; otherwise public pages, health checks and your own directory endpoint get rejected. Do not run `UseWebBotAuth` twice for the same request: when the signature carries a nonce, the first verification consumes it (`WebBotAuthVerifier.cs:404-430`), so a second verification returns `Invalid` / `replay_detected` (the default signer emits a nonce and replay protection is on by default).
- **`UseRateLimiter` after `UseWebBotAuth`.** Per-agent limiting needs the attached result, and endpoint policies need endpoint metadata from `UseRouting`. Note that `UseWebBotAuth` buffers up to `MaxBufferedBodyBytes` (default 1 MiB) before `UseRateLimiter` runs. If you need coarse abuse protection before buffering, add a second, coarse limiter **before** `UseWebBotAuth` (for example keyed by remote IP with a small limit); it cannot use the verified result.
- **`UseAuthentication` and `UseAuthorization` after the limiter.** Existing cookie/JWT authentication stays untouched; authorization evaluates your endpoint policies against the result.

### Whole app protected (`RequireVerified`)

When every endpoint in the app (or a sub-branch) requires a verified agent, let the middleware reject early:

```csharp
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using WebBotAuth;
using WebBotAuth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddWebBotAuthDirectoryResolver(options =>
{
    options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.ValidatePresent;
    options.LicenseId = "WBA-2026-0001"; // commercial license holders: required configuration step, not validated at runtime
});

var app = builder.Build();

app.UseForwardedHeaders(); // configure trusted proxies first; see section 7
app.UseRouting();
app.UseWebBotAuth(options =>
{
    options.Policy = WebBotAuthRequestPolicy.RequireVerified;
    options.LicenseId = "WBA-2026-0001"; // commercial license holders: required configuration step, not validated at runtime
    // Pre-fetch trust boundary: configure AllowedAgentHosts / AllowedAgentIdentifiers / AgentTrustValidator.
    // options.Verification.AllowedAgentHosts = new[] { "chatgpt.com", ".trusted-partner.example" };
});

app.MapGet("/agent-data", (HttpContext context) =>
{
    var signature = context.GetPrimaryWebBotAuthSignature();
    return Results.Ok(new { agent = signature?.AgentIdentifier, outcome = context.GetWebBotAuthResult()?.Outcome.ToString() });
});

app.Run();
```

For a mixed application, either keep `PassThrough` globally and use the policies in section 3, or scope `RequireVerified` with `UseWhen` so the middleware still runs once per request:

```csharp
app.UseWhen(
    context => context.Request.Path.StartsWithSegments("/agent-only"),
    branch => branch.UseWebBotAuth(options =>
    {
        options.Policy = WebBotAuthRequestPolicy.RequireVerified;
        options.LicenseId = "WBA-2026-0001";
    }));
```

### Mixed app with policies (`PassThrough`)

The snippet below is an excerpt that assumes the helper types from sections 3–4 and `WebBotAuthPartitionKey` from section 6. The minimal `per-agent` registration included here compiles and runs; the fuller section 6 registration adds `OnRejected` and `Retry-After`.

```csharp
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using WebBotAuth;
using WebBotAuth.AspNetCore;

string[] allowedAgentHosts = { "chatgpt.com", ".trusted-partner.example" };

builder.Services.AddWebBotAuthDirectoryResolver(options =>
{
    options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.ValidatePresent;
    options.LicenseId = "WBA-2026-0001"; // commercial license holders: required configuration step, not validated at runtime
});
builder.Services.AddAuthentication(); // keep your existing cookie/JWT schemes; WebBotAuth does not replace them

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("WebBotAuth", policy =>
        policy.AddRequirements(new WebBotAuthRequirement()));
    options.AddPolicy("WebBotAuthAgent:chatgpt.com,.trusted-partner.example", policy =>
        policy.AddRequirements(new WebBotAuthAgentRequirement("chatgpt.com", ".trusted-partner.example")));
});

// Register the handler from section 3 and the result handler from section 4.
builder.Services.AddSingleton<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, WebBotAuthAuthorizationHandler>();
builder.Services.AddSingleton<Microsoft.AspNetCore.Authorization.Policy.IAuthorizationMiddlewareResultHandler, WebBotAuthAuthorizationResultHandler>();

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("per-agent", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            WebBotAuthPartitionKey.For(context, allowedAgentHosts),
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 120,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true,
            }));
});

var app = builder.Build();

app.UseForwardedHeaders();
app.UseRouting();
app.UseWebBotAuth(options =>
{
    options.Policy = WebBotAuthRequestPolicy.PassThrough;
    options.LicenseId = "WBA-2026-0001"; // commercial license holders: required configuration step, not validated at runtime
    options.Verification.AllowedAgentHosts = allowedAgentHosts;
});
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/public", () => Results.Ok("public"));
app.MapGet("/protected", (HttpContext context) =>
        Results.Ok(new { outcome = context.GetWebBotAuthResult()?.Outcome.ToString() }))
    .RequireAuthorization("WebBotAuthAgent:chatgpt.com,.trusted-partner.example")
    .RequireRateLimiting("per-agent");

app.Run();
```

The `per-agent` rate limiter policy used on `/protected` is described in section 6; use that registration there instead if you want `Retry-After` on `429` responses.

**Verify once.** Never call `WebBotAuthVerifier.VerifyAsync` again in an endpoint, filter or authorization handler. If the signature carries a nonce (the default signer emits one), the nonce is consumed atomically on the first verification (`WebBotAuthVerifier.cs:404-430`); verifying again returns `Invalid` / `replay_detected`. Read `HttpContext.GetWebBotAuthResult()` (or `GetPrimaryWebBotAuthSignature()`) instead.

## 3. Resource-based policies over the attached result

Authorization reads the result stored on `HttpContext` — not claims, not headers. The policy is evaluated per endpoint; the handler below trusts only `WebBotAuthOutcome.Verified` signature entries.

### Requirements (registration-time validation)

```csharp
using System.Linq;
using Microsoft.AspNetCore.Authorization;

public sealed class WebBotAuthRequirement : IAuthorizationRequirement
{
}

public sealed class WebBotAuthAgentRequirement : IAuthorizationRequirement
{
    public WebBotAuthAgentRequirement(params string[] allowedHosts)
    {
        if (allowedHosts is null || allowedHosts.Length == 0)
        {
            throw new ArgumentException("At least one allowed host is required.", nameof(allowedHosts));
        }

        AllowedHosts = allowedHosts.Select(ValidateHost).ToArray();
    }

    public IReadOnlyList<string> AllowedHosts { get; }

    private static string ValidateHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host)
            || host == "."
            || host.Contains("://", StringComparison.Ordinal)
            || host.Contains('/', StringComparison.Ordinal)
            || host.Contains('*', StringComparison.Ordinal)
            || host.Contains('?', StringComparison.Ordinal)
            || host.Contains('#', StringComparison.Ordinal)
            || host.Contains(':', StringComparison.Ordinal)
            || host.Any(char.IsWhiteSpace))
        {
            throw new ArgumentException(
                $"Host pattern '{host}' must be a host name or a leading-dot suffix (for example \".partner.example\").",
                nameof(host));
        }

        return host.Trim().TrimEnd('.').ToLowerInvariant();
    }
}
```

Patterns are validated at registration: entries must be host names or leading-dot suffixes. URLs (`https://...`), paths (`/foo`), wildcards (`*.example`), ports, query/fragment and empty strings throw `ArgumentException` when the policy is built.

### Handler

```csharp
using System.Linq;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using WebBotAuth;
using WebBotAuth.AspNetCore;

public sealed class WebBotAuthAuthorizationHandler : IAuthorizationHandler
{
    public Task HandleAsync(AuthorizationHandlerContext context)
    {
        // Resource-based authorization in endpoint routing passes HttpContext as the resource.
        // If UseWebBotAuth did not run (or ran later), fail closed: no result, no identity.
        if (context.Resource is not HttpContext httpContext)
        {
            return Task.CompletedTask;
        }

        var result = httpContext.GetWebBotAuthResult();
        if (result is null)
        {
            return Task.CompletedTask;
        }

        // Only Verified entries count. Verified + Invalid maps only the verified signature(s).
        var verified = result.Signatures
            .Where(signature => signature.Outcome == WebBotAuthOutcome.Verified)
            .ToArray();

        foreach (var requirement in context.PendingRequirements.ToArray())
        {
            switch (requirement)
            {
                case WebBotAuthRequirement when verified.Length > 0:
                    context.Succeed(requirement);
                    break;

                case WebBotAuthAgentRequirement agentRequirement
                    when verified.Any(signature => HostMatches(signature, agentRequirement.AllowedHosts)):
                    context.Succeed(requirement);
                    break;
            }
        }

        return Task.CompletedTask;
    }

    private static bool HostMatches(WebBotAuthSignatureResult signature, IReadOnlyList<string> allowedHosts)
    {
        if (string.IsNullOrEmpty(signature.AgentIdentifier)
            || !WebBotAuthAgentUrls.TryCreate(signature.AgentIdentifier, out var agent, out _))
        {
            return false;
        }

        // Same normalization and matching rules as WebBotAuthVerifier.AllowedAgentHosts.
        var host = agent!.FetchUri.Host.TrimEnd('.').ToLowerInvariant();
        foreach (var pattern in allowedHosts)
        {
            if (pattern.StartsWith('.'))
            {
                // Leading-dot suffix: strict subdomain only.
                if (host.Length > pattern.Length && host.EndsWith(pattern, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (string.Equals(host, pattern, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
```

Rules the handler enforces:

- **Verified entries only:** iterate `result.Signatures.Where(s => s.Outcome == WebBotAuthOutcome.Verified)`. Never read `Unverified` or `Invalid` entries, never build identity from `PrimarySignature` alone, and note `Signatures` can contain both a `Verified` and an `Invalid` entry — only the verified entries grant anything.
- **Any verified signature passes:** the host policy passes if **any** verified signature matches, so reordering two valid signatures does not change the policy result. `Outcome` is `Verified` when any signature verifies; `PrimarySignature` is only the first verified entry in message order.
- **Normalized host:** derive the host through `WebBotAuthAgentUrls.TryCreate(signature.AgentIdentifier, out var agent, out _)` and use `agent.FetchUri.Host` (trim trailing dot, lowercase) — the same path and normalization as the verifier.
- **Same matching semantics as `AllowedAgentHosts`:** exact host match, or a leading-dot pattern matching strict subdomains (`host.Length > pattern.Length && host.EndsWith(pattern)`). `partner.example` is not matched by `.partner.example`; `evilpartner.example` is not matched either.
- **Per-endpoint narrowing only:** this policy does **not** replace the verifier's pre-fetch trust boundary. Keep `WebBotAuthMiddlewareOptions.Verification.AllowedAgentHosts`, `AllowedAgentIdentifiers` and/or `AgentTrustValidator` configured. A policy runs after verification; without the verifier allowlist, directories for untrusted hosts have already been contacted (and SSRF/egress work has been done).

A `NotSigned`, `Invalid` or `Unverified` request has no verified signatures, so both requirements fail. A signed-in cookie/JWT user is not a verified agent, and a verified agent does not satisfy your cookie/JWT `[Authorize]` policies — the two systems remain independent.

## 4. Status codes and the challenge trap

There are two rejection paths with different behaviour:

1. **Middleware `RequireVerified`:** returns `403` with `WebBotAuth-Outcome` and `Accept-Signature` (configurable via `RejectionStatusCode` and `OnRejected`).
2. **Authorization failure:** ASP.NET Core normally returns `401` (challenge) or `403` (forbidden) and **no** `Accept-Signature`. Worse, a resource-based policy with an unauthenticated caller goes down the *challenge* path: if a default cookie/JWT scheme is configured, `ChallengeAsync` can redirect (`302`) to a login page; if no default challenge scheme exists, ASP.NET Core throws `InvalidOperationException` ("No authenticationScheme was specified, and there was no DefaultChallengeScheme found").

Because these policies only express WebBotAuth requirements, return the WebBotAuth-style `403` for them and leave every other policy to the default handler. Register one scoped/singleton `IAuthorizationMiddlewareResultHandler`:

```csharp
using System.Linq;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using WebBotAuth;
using WebBotAuth.AspNetCore;

public sealed class WebBotAuthAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public async Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        // Intercept only policies made exclusively of WebBotAuth requirements.
        // Combined cookie/JWT policies and all other failures keep default behaviour.
        var isWebBotAuthPolicy = policy.Requirements.Count > 0
            && policy.Requirements.All(requirement =>
                requirement is WebBotAuthRequirement or WebBotAuthAgentRequirement);

        if (isWebBotAuthPolicy && (authorizeResult.Challenged || authorizeResult.Forbidden))
        {
            if (!context.Response.HasStarted)
            {
                var result = context.GetWebBotAuthResult();
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.Headers["WebBotAuth-Outcome"] =
                    (result?.Outcome ?? WebBotAuthOutcome.NotSigned).ToString();
                // Optional but useful: mirror the middleware's default Accept-Signature value.
                context.Response.Headers["Accept-Signature"] =
                    "sig1=(\"@authority\" \"@method\" \"@path\" \"signature-agent\";key=\"sig1\");created;expires;keyid;tag=\"web-bot-auth\"";
            }

            return;
        }

        await _default.HandleAsync(next, context, policy, authorizeResult);
    }
}
```

Register it after authorization services:

```csharp
builder.Services.AddSingleton<
    Microsoft.AspNetCore.Authorization.Policy.IAuthorizationMiddlewareResultHandler,
    WebBotAuthAuthorizationResultHandler>();
```

Status-code assertions for your integration tests (see [11 — Testing WebBotAuth integrations](11-testing.md) for the `WebApplicationFactory` setup):

```csharp
using System.Net;
using System.Net.Http;

// Middleware RequireVerified rejecting an unsigned request.
Assert.Equal(HttpStatusCode.Forbidden, middlewareUnsigned.StatusCode);
Assert.Equal("NotSigned", middlewareUnsigned.Headers.GetValues("WebBotAuth-Outcome").Single());
Assert.True(middlewareUnsigned.Headers.Contains("Accept-Signature"));

// Resource-based policy rejecting an unsigned request: 403, no 302 redirect and no challenge exception.
Assert.Equal(HttpStatusCode.Forbidden, policyDenied.StatusCode);
Assert.Equal("NotSigned", policyDenied.Headers.GetValues("WebBotAuth-Outcome").Single());

// A cookie/JWT-only endpoint keeps its normal 401/302 behaviour (not intercepted).
Assert.Equal(HttpStatusCode.Unauthorized, cookieOnlyUnauthenticated.StatusCode);
```

If you need different status codes or a JSON body, customize the handler above (or use `WebBotAuthMiddlewareOptions.OnRejected` for the middleware path). Do not install a global result handler that rewrites cookie/JWT authentication failures.

## 5. Multiple signatures, `KeyId` and labels

- **`Outcome` is existential.** `WebBotAuthVerificationResult.Outcome` is `Verified` when *any* signature verifies, even if another signature in the same message is `Invalid`. `PrimarySignature` is the first verified entry in message order; `Signatures` also contains invalid entries. Policies and partition keys must enumerate verified entries, not rely on `PrimarySignature` alone. `Verified` + `Invalid` grants only what the verified entries grant.
- **Order independence.** Reordering two valid signatures must not change the policy result or the rate-limit partition key; sort and deduplicate hosts as section 6 shows.
- **`KeyId` is not always a thumbprint.** In non-strict mode the verifier first matches the RFC 7638 thumbprint and then falls back to an exact operator `kid` (for example short Google labels). If you need a thumbprint, compute it from the verified key: `signature.Key!.ComputeThumbprint()`. Never authorize or partition on `KeyId` or `Label` — both are client-chosen and change on rotation.
- **`DirectoryResponseSigned == false` is still `Verified` under the default `ValidatePresent` policy.** It only means the directory response did not carry a valid proof for that key; do not treat `false` as unverified. If you require proofs, set `SignaturePolicy = RequireProofForUse` in the resolver instead of checking this flag ad hoc.

## 6. Rate limiting by verified agent

Rate limiting is consumption control, not authentication: a rate-limited `Unverified` request is still not verified, and a verified agent can still be denied by authorization. Use the built-in `AddRateLimiter` / `UseRateLimiter` (shared framework, no new package).

### Partition key helper

Derive the key only from verified signatures. Distinct normalized hosts of verified signatures are ordinal-sorted and joined (`agent:{host}` or `agent:{host1+host2}`); non-verified results share one `anon` bucket, or optionally a caller-supplied `ip:{RemoteIpAddress}` bucket.

```csharp
using System.Linq;
using Microsoft.AspNetCore.Http;
using WebBotAuth;
using WebBotAuth.AspNetCore;

public static class WebBotAuthPartitionKey
{
    public static string For(
        HttpContext context,
        IReadOnlyCollection<string>? allowedAgentHosts = null,
        bool includeAnonymousIp = false)
    {
        var result = context.GetWebBotAuthResult();
        var verified = result?.Signatures
            .Where(signature => signature.Outcome == WebBotAuthOutcome.Verified)
            .ToArray() ?? Array.Empty<WebBotAuthSignatureResult>();

        if (verified.Length == 0)
        {
            // NotSigned, Invalid and Unverified all share one bucket unless you opt into IP buckets.
            if (includeAnonymousIp && context.Connection.RemoteIpAddress is { } address)
            {
                return "ip:" + address.ToString();
            }

            return "anon";
        }

        if (allowedAgentHosts is null || allowedAgentHosts.Count == 0)
        {
            // PartitionedRateLimiter keeps a limiter per distinct key. Without an allowlist,
            // verified hosts are attacker-chosen and practically unbounded, so use one bounded bucket.
            return "agent:other";
        }

        var patterns = allowedAgentHosts
            .Where(pattern => !string.IsNullOrWhiteSpace(pattern))
            .Select(pattern => pattern.Trim().TrimEnd('.').ToLowerInvariant())
            .ToArray();

        var hosts = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var signature in verified)
        {
            if (string.IsNullOrEmpty(signature.AgentIdentifier)
                || !WebBotAuthAgentUrls.TryCreate(signature.AgentIdentifier, out var agent, out _))
            {
                continue;
            }

            var host = agent!.FetchUri.Host.TrimEnd('.').ToLowerInvariant();

            // Filter through the allowlist so a drifted or wider verifier allowlist cannot
            // widen the partition key space: unlisted verified hosts fall into "agent:other".
            if (patterns.Any(pattern => HostMatches(pattern, host)))
            {
                hosts.Add(host);
            }
        }

        // Multi-agent requests share an order-independent bucket: agent:host1+host2.
        return hosts.Count == 0 ? "agent:other" : "agent:" + string.Join("+", hosts);
    }

    private static bool HostMatches(string pattern, string host)
    {
        if (pattern.StartsWith('.'))
        {
            // Leading-dot suffix: strict subdomain only.
            return host.Length > pattern.Length && host.EndsWith(pattern, StringComparison.Ordinal);
        }

        return string.Equals(host, pattern, StringComparison.Ordinal);
    }
}
```

Rules:

- **Never key on** raw `Signature-Agent`, full agent URLs, `KeyId`, labels or `Nonce` — all are attacker-influenced or rotate, and `PartitionedRateLimiter` retains state per distinct key.
- **Cardinality:** with `AllowedAgentHosts = null` (or empty) verified hosts are unbounded. Per-agent partitioning therefore requires a configured allowlist (pass the same host list you configured on `options.Verification.AllowedAgentHosts`) or the bounded `agent:other` bucket shown above. Do not create one bucket per arbitrary host without an allowlist.
- **Drift-safe filtering:** the helper also matches each verified host against `allowedAgentHosts` (exact, or leading-dot strict subdomain, identical to the verifier's rules). Even if the verifier allowlist is configured broader than the limiter list, hosts outside the limiter's list collapse into `agent:other` instead of creating new partitions.
- **Order independence:** `SortedSet<string>(StringComparer.Ordinal)` makes `host1+host2` identical regardless of signature order, and duplicates on the same host collapse.
- **IP fallback:** `RemoteIpAddress` is only meaningful behind correctly configured forwarded headers (section 7). Spoofed `X-Forwarded-For` from an untrusted peer must not create partitions; keep proxy trust lists tight.

### Limiter registration and endpoint policy

```csharp
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;

string[] allowedAgentHosts = { "chatgpt.com", ".trusted-partner.example" };

builder.Services.AddRateLimiter(options =>
{
    // Default rejection status is 503; use 429 for rate limiting.
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.OnRejected = async (context, cancellationToken) =>
    {
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
        {
            context.HttpContext.Response.Headers["Retry-After"] =
                ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();
        }
        else
        {
            context.HttpContext.Response.Headers["Retry-After"] = "60";
        }

        context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        await context.HttpContext.Response.WriteAsync("Too many requests.", cancellationToken);
    };

    options.AddPolicy("per-agent", context =>
    {
        var partitionKey = WebBotAuthPartitionKey.For(context, allowedAgentHosts);
        return RateLimitPartition.GetFixedWindowLimiter(partitionKey, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 120,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true,
        });
    });

    // Token bucket is an alternative for burst-tolerant quotas.
    // RateLimitPartition.GetTokenBucketLimiter(partitionKey, _ => new TokenBucketRateLimiterOptions { ... });
});
```

The `per-agent` policy is applied with `.RequireRateLimiting("per-agent")` on endpoints (section 2). The `allowedAgentHosts` array is the same allowlist used for `options.Verification.AllowedAgentHosts`; that is what makes the `agent:{host}` key space bounded. If you cannot use an allowlist, call `WebBotAuthPartitionKey.For(context)` (no allowlist argument) so every verified agent shares `agent:other`.

There are no Redis or distributed limiter presets here; use ASP.NET Core's rate limiter primitives with your own distributed store if you need cross-instance quotas.

## 7. Forwarded headers, reverse proxy and YARP

### Trusted forwarded headers

Forwarded headers are only trustworthy when they come from your proxy. Configure explicit proxies; never copy `KnownNetworks.Clear(); KnownProxies.Clear();` without re-adding every proxy that is allowed to set forwarded headers:

```csharp
using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor
        | ForwardedHeaders.XForwardedProto
        | ForwardedHeaders.XForwardedHost;
    options.KnownProxies.Add(IPAddress.Parse("203.0.113.10"));
    // For a proxy CIDR range, add the network too. The property is KnownNetworks on
    // .NET 8/9 and KnownIPNetworks on .NET 10 (with System.Net.IPNetwork).
    // Do not clear the existing proxy/network lists unless you re-add every trusted proxy.
});
```

Call `app.UseForwardedHeaders()` before `app.UseWebBotAuth()` and before `UseRateLimiter()` if you use IP fallback buckets. The middleware maps `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For` for trusted peers only; `WebBotAuthMiddleware` builds the target URI from the resulting `Request.Scheme`, `Request.Host`, path and query.

### Topology A — origin verifies (proxy preserves the public request)

The proxy must preserve the public scheme, host, path and query, the covered headers (`Signature`, `Signature-Input`, `Signature-Agent`, `Content-Digest`, and any custom covered headers) and the body bytes. The signer signs the public URL; the origin verifies the same URL.

- Forward `Host` unchanged or set `X-Forwarded-Host` to the public host and trust the proxy that sets it.
- Do not add transforms that rewrite the authority, path or query, or that touch covered headers or the body (no re-serialization, buffering that changes bytes, or header normalization).
- Trust forwarded headers only from the proxy; test a spoofed `X-Forwarded-Host` from an untrusted peer — it must be ignored, and a request signed for the public host must fail with `signature_mismatch` when the spoofed host changes `@authority`.

YARP template (validate on your YARP version; this is a starting point, not a guarantee of defaults):

```json
{
  "ReverseProxy": {
    "Routes": {
      "origin": {
        "ClusterId": "origin",
        "Match": {
          "Path": "/{**catch-all}"
        }
      }
    },
    "Clusters": {
      "origin": {
        "Destinations": {
          "primary": {
            "Address": "http://127.0.0.1:5000/"
          }
        }
      }
    }
  }
}
```

Validate against the YARP version you deploy that the original public `Host`, forwarded headers, path/query, signature headers and body bytes reach the origin unchanged, and that no default or added transform rewrites them. Do not rely on assumed YARP defaults for `Host`/forwarded headers.

### Topology B — gateway verifies once

If a gateway runs `UseWebBotAuth` (with `RequireVerified` or policies) and forwards to a backend:

- The backend must **not** run `UseWebBotAuth` on the same request and must not re-verify the signature: when a nonce is present, verification consumes it (`WebBotAuthVerifier.cs:404-430`), so a second verification returns `Invalid` / `replay_detected`.
- The backend must be reachable only through the gateway (network isolation); do not expose it directly, or clients can bypass verification.
- The library emits **no** forwarded identity header. Any gateway-to-backend identity header (for example a signed internal header) is a new custom contract: strip any inbound client-supplied value at the gateway, overwrite it only after verification, and trust it only on the isolated gateway-to-backend path. Preferred: the backend does not run `UseWebBotAuth` and relies on network isolation plus the gateway's allow/deny decision.

### What not to look for

There are no inbound `WebBotAuth-*` trust headers to strip or trust. The only `WebBotAuth-*` header the library emits is the response header `WebBotAuth-Outcome` on middleware rejection. `Signature`, `Signature-Input`, `Signature-Agent` and `Content-Digest` are the signature headers and must reach the verifier unmodified.

## 8. Testing

Use [11 — Testing WebBotAuth integrations](11-testing.md) for the manual clock, handler-injected fake directory, `WebApplicationFactory` service overrides and the scenario table. Minimum tests for the recipes in this guide:

- **Wrong or missing middleware order fails closed:** a request reaching an authorization policy without `UseWebBotAuth` gets `403` with `WebBotAuth-Outcome: NotSigned` and no identity; a request signed by a non-allowlisted host is rejected before key resolution.
- **Cookie/JWT coexistence:** a cookie-authenticated user without a WebBotAuth signature fails a WebBotAuth endpoint; a WebBotAuth-verified agent fails a cookie/JWT `[Authorize]` endpoint; existing `HttpContext.User` is not overwritten.
- **Multiple signatures:** reordering two valid signatures leaves the policy result and partition key unchanged; `Verified` + `Invalid` passes only on the verified signature.
- **Forwarded headers:** a spoofed `X-Forwarded-Host` from an untrusted peer is ignored; a trusted-proxy request signed for the original public authority/path/query/body still verifies.
- **Rate limiting:** exceeding the per-agent limit returns `429` with `Retry-After`; distinct allowed hosts get isolated buckets; non-verified traffic shares `anon`; without an allowlist, verified traffic shares `agent:other`; verified hosts outside the supplied allowlist also fall into `agent:other`.

## 9. Limits and deferred features

- In 1.1.0 there is no built-in `RequireWebBotAuth`, `RequireWebBotAuthAgent`, named WebBotAuth authentication scheme, claims principal or partition-key helper. The types and snippets in this guide are application code built over `HttpContext.GetWebBotAuthResult()`.
- The library never mutates `HttpContext.User`, never persists agent identity into cookies or sessions, and sets no default authorization policy.
- Do not register WebBotAuth as the default authentication scheme; keep it as an explicit, per-endpoint resource-based policy until a future release ships a supported API.
