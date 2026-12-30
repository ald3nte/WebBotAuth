# 11 - Testing WebBotAuth integrations

This guide shows how to test signing, verification, directory resolution and ASP.NET Core integration deterministically, without network access. Everything here uses the existing public API of `WebBotAuth`, `WebBotAuth.HttpClient` and `WebBotAuth.AspNetCore`; no `WebBotAuth.Testing` package exists in 1.1.0 and the library needs no test package. The `WebApplicationFactory` recipe in section 5 requires `Microsoft.AspNetCore.Mvc.Testing` in the **test** project only, and the sample assertions use xUnit, as the repository's own test project does (any test framework works). Packages target `net8.0`, `net9.0` and `net10.0` (`net10.0` is supported; .NET 8/9 are best-effort; see [Compatibility](../../README.md#compatibility)).

Tests built this way prove library, directory and ASP.NET Core integration. They do not prove provider behaviour (live directory hosting, TLS, real KMS keys) — keep the production checklists for those.

## 1. Scope

- **Existing API only:** key generation, `WebBotAuthSigner`, `WebBotAuthVerifier`, `InMemoryWebBotAuthKeyResolver`, `WebBotAuthDirectoryKeyResolver(options, handler, timeProvider)`, `WebBotAuthDirectoryEndpoint`, `WebBotAuthSigningHandler` and `WebBotAuthMiddleware` are public. There is no signed-request builder, fake-directory package, manual-clock type or scenario catalog type in the box; the small helpers below are user code you copy into your test project.
- **No network:** handler-injected directory tests and `InMemoryWebBotAuthKeyResolver` never open sockets. Reserve real sockets for a single localhost smoke test if you need one.
- **Production defaults stay on:** do not weaken `RejectKnownTestKeys`, replay protection, nonce requirements or `AllowPrivateNetwork` to make a test pass.

## 2. Manual clock

Share one manual `TimeProvider` between the signer, resolver, verifier, middleware and replay cache. Copy this class into your tests (it mirrors `tests/WebBotAuth.Tests/TestSupport.cs`):

```csharp
using WebBotAuth;

public sealed class ManualTimeProvider : TimeProvider
{
    public ManualTimeProvider(DateTimeOffset utcNow) => UtcNow = utcNow;

    public DateTimeOffset UtcNow { get; set; }

    public override DateTimeOffset GetUtcNow() => UtcNow;

    public void Advance(TimeSpan delta) => UtcNow += delta;
}
```

Ways to pass the clock:

- **Dependency injection:** `builder.Services.AddSingleton<TimeProvider>(time);`. `AddWebBotAuthDirectoryResolver` and `UseWebBotAuth` resolve `TimeProvider` from DI (`WebBotAuthMiddleware.cs`); pass the same `time` to `AddSingleton<TimeProvider>` only once, and register any explicit verifier/handler with the same instance.
- **Explicit parameters:**
  - `WebBotAuthSigner.SignRequest(message, key, options, time)`
  - `await WebBotAuthSigner.SignRequestAsync(message, signer, options, time, cancellationToken)`
  - `new WebBotAuthSigningHandler(options, time, innerHandler)`
  - `new WebBotAuthVerifier(options, resolver, replayCache, time)`
  - `new WebBotAuthMiddleware(next, resolver, options, replayCache, time)`
  - `new WebBotAuthDirectoryKeyResolver(options, handler, time)`
  - `WebBotAuthDirectoryEndpoint.HandleAsync(context, options, time)`

If your test needs timers or `Task.Delay` scheduling, `Microsoft.Extensions.TimeProvider.Testing.FakeTimeProvider` is an optional external testing tool; this repository does not depend on it.

## 3. Cheapest happy path

Generate an Ed25519 key (fast), add its public half to an in-memory resolver, sign a request, and verify it. RSA generation (`WebBotAuthKeyGenerator.GenerateRsa`) is slow — use it only where you specifically test RSA; use `WebBotAuthKeyGenerator.GenerateEc("P-256")` or `GenerateEc("P-384")` for EC.

```csharp
using System.Text;
using WebBotAuth;

var time = new ManualTimeProvider(new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero));
var key = WebBotAuthKeyGenerator.GenerateEd25519();
var agentUri = new Uri("https://agent.example/.well-known/http-message-signatures-directory");

var headers = new HttpHeaderCollection();
headers.Set(
    WebBotAuthConstants.SignatureAgentHeader,
    WebBotAuthSigner.FormatSignatureAgentMember("sig1", agentUri));

var message = HttpSignatureMessage.CreateRequest(
    "POST",
    new Uri("https://origin.example/ingest?batch=1"),
    headers,
    Encoding.UTF8.GetBytes("{\"ok\":true}"));

var signingOptions = new WebBotAuthSigningOptions
{
    Label = "sig1",
    Created = time.GetUtcNow(),
    Lifetime = TimeSpan.FromMinutes(2),
    Nonce = "fixed-test-nonce",
    GenerateNonce = false,
};

WebBotAuthSigner.SignRequest(message, key, signingOptions, time);

var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, key.ToPublic());
var verifier = new WebBotAuthVerifier(
    new WebBotAuthVerificationOptions(),
    resolver,
    timeProvider: time);
var result = await verifier.VerifyAsync(message);

Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail);
Assert.Equal(WebBotAuthOutcome.Verified, result.Outcome);
Assert.Equal(WebBotAuthReasonCodes.Verified, result.PrimarySignature!.Code);
```

- **Deterministic headers:** set `Created`, `Lifetime`, `Nonce` and `GenerateNonce = false` (and `Label` if you assert on it). With `Created` set, the signer does not read the clock.
- **`KeyId` is the thumbprint:** leave `KeyId` unset (the default is `key.ComputeThumbprint()`) or set it to that exact value; `WebBotAuthSigner` rejects any other `KeyId` with `ArgumentException`.
- **Never use the RFC 9421 `KnownTestKeys`:** `RejectKnownTestKeys` defaults to `true`. Verifying a signature made with a published test key through the verifier returns `Invalid` / `test_key_rejected`; in the directory flow those keys are filtered or the directory proof fails. Generate ephemeral keys per test.

## 4. Through the signing handler

To test what `HttpClient` actually sends, wrap a stub terminal handler that captures the outgoing request and its body, then verify the captured `HttpSignatureMessage`:

```csharp
using System.Net;
using System.Net.Http;
using System.Text;
using WebBotAuth;
using WebBotAuth.HttpClient;

HttpSignatureMessage? captured = null;
var terminal = new DelegateHandler(async (request, cancellationToken) =>
{
    var body = request.Content is not null
        ? await request.Content.ReadAsByteArrayAsync(cancellationToken)
        : null;
    captured = HttpSignatureMessage.FromHttpRequestMessage(request);
    captured.Body = body;
    return new HttpResponseMessage(HttpStatusCode.OK);
});

using var signingHandler = new WebBotAuthSigningHandler(
    new WebBotAuthSigningHandlerOptions
    {
        Key = key,
        SignatureAgent = agentUri,
        Signing = new WebBotAuthSigningOptions
        {
            Created = time.GetUtcNow(),
            Nonce = "handler-nonce",
            GenerateNonce = false,
        },
    },
    time,
    terminal);
using var http = new HttpClient(signingHandler);

using var response = await http.PostAsync(
    "https://origin.example/ingest?batch=1",
    new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json"));

Assert.Equal(HttpStatusCode.OK, response.StatusCode);
Assert.NotNull(captured);
var verified = await verifier.VerifyAsync(captured!);
Assert.True(verified.IsVerified, verified.Signatures.FirstOrDefault()?.Detail);
```

Use the verifier configured with the same resolver as section 3 (or build a fresh one sharing `time`; each verification consumes the nonce, so do not verify the same message twice on one verifier unless you are testing replay).

`WebBotAuthSigningHandler` buffers the request body, replaces `request.Content` with `ByteArrayContent`, and computes `Content-Digest`; verify the captured message the same way the origin will see it. Sign and verify must see the same method, URI, covered headers and body bytes. The helper handler:

```csharp
public sealed class DelegateHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

    public DelegateHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) =>
        _handler = handler;

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken) =>
        _handler(request, cancellationToken);
}
```

## 5. ASP.NET Core end-to-end with `WebApplicationFactory`

Add `Microsoft.AspNetCore.Mvc.Testing` to the **test** project only (no production package changes). Top-level `Program` needs a public partial declaration at the bottom of `Program.cs` so the test assembly can reference it:

```csharp
public partial class Program { }
```

A typical test factory replaces the key resolver registration and pins the clock. `AddWebBotAuthDirectoryResolver` has no handler overload, so overriding the `IWebBotAuthKeyResolver` registration is the supported way to test with fake keys:

```csharp
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using WebBotAuth;

public sealed class OriginAppFactory : WebApplicationFactory<Program>
{
    public ManualTimeProvider Time { get; } =
        new(new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero));

    public JsonWebKey AgentKey { get; } = WebBotAuthKeyGenerator.GenerateEd25519();

    public Uri AgentUri { get; } =
        new("https://agent.example/.well-known/http-message-signatures-directory");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureServices(services =>
        {
            services.RemoveAll<IWebBotAuthKeyResolver>();
            services.AddSingleton<IWebBotAuthKeyResolver>(
                new InMemoryWebBotAuthKeyResolver().Add(AgentUri, AgentKey.ToPublic()));
            services.AddSingleton<TimeProvider>(Time);
        });
    }
}
```

Sign for the factory's exact base address. The default is `http://localhost`; `Signature-Agent` itself must still be an `https` URL (it points at the agent's directory, not at the origin):

```csharp
using System.Net;
using System.Net.Http;
using WebBotAuth;

var factory = new OriginAppFactory();
using var client = factory.CreateClient();

// Unsigned request: RequireVerified middleware rejects with 403 + outcome + Accept-Signature.
using var unsigned = await client.GetAsync("/protected");
Assert.Equal(HttpStatusCode.Forbidden, unsigned.StatusCode);
Assert.Equal("NotSigned", unsigned.Headers.GetValues("WebBotAuth-Outcome").Single());
Assert.True(unsigned.Headers.Contains("Accept-Signature"));

// Signed request: sign the exact URL the handler will see (method, scheme, host, path, query, body).
var uri = new Uri(client.BaseAddress!, "/protected?item=1");
var headers = new HttpHeaderCollection();
headers.Set(
    WebBotAuthConstants.SignatureAgentHeader,
    WebBotAuthSigner.FormatSignatureAgentMember("sig1", factory.AgentUri));
var message = HttpSignatureMessage.CreateRequest("GET", uri, headers);
WebBotAuthSigner.SignRequest(
    message,
    factory.AgentKey,
    new WebBotAuthSigningOptions
    {
        Created = factory.Time.GetUtcNow(),
        Nonce = "factory-nonce",
        GenerateNonce = false,
    },
    factory.Time);

using var signed = new HttpRequestMessage(HttpMethod.Get, uri);
foreach (var (name, values) in message.Headers)
{
    signed.Headers.TryAddWithoutValidation(name, values);
}

using var response = await client.SendAsync(signed);
Assert.Equal(HttpStatusCode.OK, response.StatusCode);
// Adjust the expected body to your protected endpoint's response:
Assert.Equal("ok", await response.Content.ReadAsStringAsync());
```

Notes:

- The app under test must configure `UseWebBotAuth` with `Policy = RequireVerified` (and an allowlist if needed). Replace the resolver before the app is built; `RemoveAll<IWebBotAuthKeyResolver>()` is required when `Program` registers the directory resolver.
- If you build the pipeline manually instead of using `AddWebBotAuthDirectoryResolver`, you can pass the resolver directly: `app.UseWebBotAuth(resolver, options, replayCache, time)`.
- When both `UseWebBotAuthDirectory` and `UseWebBotAuth` are in the pipeline, register `UseWebBotAuthDirectory` **before** `UseWebBotAuth` (the repository samples do this) so the directory endpoint is not itself rejected by `RequireVerified`.
- `WebApplicationFactory` default base address is `http://localhost`. If your test host uses HTTPS or another host/port, sign that exact URI — `@authority` changes with scheme and port.

## 6. Fake directory without network

`WebBotAuthDirectoryKeyResolver` accepts an injected `HttpMessageHandler`: `new WebBotAuthDirectoryKeyResolver(options, handler, timeProvider)`. With an injected handler the resolver builds an `HttpClient` over your handler, so **no sockets, DNS or socket-level network guard run**, and `AllowPrivateNetwork` stays `false`. Hostnames such as `https://agent.example/.well-known/http-message-signatures-directory` work without DNS.

One literal-IP check still runs **before** the handler: if the `Signature-Agent` host is a literal private, loopback or reserved IP (for example `https://127.0.0.1/...`), the resolver rejects it unless `AllowPrivateNetwork = true`, even though your handler would answer the request. Use reserved hostnames such as `agent.example` in handler-injected tests. Handler-injected tests do not exercise DNS resolution, socket-level private-address blocking, TLS validation or redirect handling.

Two response builders (the `DelegateHandler` class is from section 4; `using WebBotAuth.AspNetCore;` and a reference to `WebBotAuth.AspNetCore` are required in the test project for the signed variant):

```csharp
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Http;
using WebBotAuth;
using WebBotAuth.AspNetCore;

public static class FakeDirectory
{
    // Unsigned JWKS: works with the default ValidatePresent policy; DirectoryResponseSigned == false.
    // Rejected under RequireProofForUse (useful as a negative test).
    public static HttpResponseMessage UnsignedJwks(JsonWebKey publicKey)
    {
        var body = new JsonWebKeySet(new[] { publicKey }).ToJson();
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8),
        };
        response.Content.Headers.ContentType =
            new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType) { CharSet = "utf-8" };
        response.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        return response;
    }

    // Signed directory: reuses the real endpoint so proofs, Content-Digest and ETag match the library.
    // CacheMaxAge = zero emits Cache-Control: no-store.
    public static async Task<HttpResponseMessage> SignedJwksAsync(
        Uri agentUri, JsonWebKey privateKey, TimeProvider time)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Request.Scheme = agentUri.Scheme;
        context.Request.Host = new HostString(agentUri.Host);
        context.Request.Path = agentUri.AbsolutePath;
        context.Response.Body = new MemoryStream();

        await WebBotAuthDirectoryEndpoint.HandleAsync(
            context,
            new WebBotAuthDirectoryEndpointOptions
            {
                SigningKeys = new[] { privateKey },
                CacheMaxAge = TimeSpan.Zero,
            },
            time);

        context.Response.Body.Position = 0;
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(((MemoryStream)context.Response.Body).ToArray()),
        };
        response.Content.Headers.ContentType =
            MediaTypeHeaderValue.Parse(context.Response.ContentType!);
        foreach (var (name, values) in context.Response.Headers)
        {
            if (string.Equals(name, "Content-Type", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!response.Headers.TryAddWithoutValidation(name, values.ToArray()))
            {
                response.Content.Headers.TryAddWithoutValidation(name, values.ToArray());
            }
        }

        return response;
    }
}
```

Wire it into the resolver and verifier:

```csharp
using WebBotAuth;

var time = new ManualTimeProvider(new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero));
var key = WebBotAuthKeyGenerator.GenerateEd25519();
var agentUri = new Uri("https://agent.example/.well-known/http-message-signatures-directory");

// Unsigned fake directory under the default policy.
var unsignedHandler = new DelegateHandler((_, _) =>
    Task.FromResult(FakeDirectory.UnsignedJwks(key.ToPublic())));
using var unsignedResolver = new WebBotAuthDirectoryKeyResolver(
    new WebBotAuthDirectoryOptions(), // AllowPrivateNetwork remains false
    unsignedHandler,
    time);

var unsignedResolution = await unsignedResolver.ResolveAsync(agentUri, key.ComputeThumbprint());
Assert.Equal(WebBotAuthKeyResolutionStatus.Found, unsignedResolution.Status);
Assert.False(unsignedResolution.ResponseSignatureVerified);

// Signed fake directory: share the same clock with the endpoint and the resolver.
var signedHandler = new DelegateHandler((request, _) =>
    FakeDirectory.SignedJwksAsync(request.RequestUri!, key, time));
using var signedResolver = new WebBotAuthDirectoryKeyResolver(
    new WebBotAuthDirectoryOptions
    {
        SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
    },
    signedHandler,
    time);

var signedResolution = await signedResolver.ResolveAsync(agentUri, key.ComputeThumbprint());
Assert.Equal(WebBotAuthKeyResolutionStatus.Found, signedResolution.Status);
Assert.True(signedResolution.ResponseSignatureVerified);
```

- **Media type:** for the well-known path the resolver requires exactly `application/http-message-signatures-directory+json`; other paths accept JSON (`application/json` or `application/*+json`). Emit the directory media type or use a non-well-known path.
- **Caching:** with no `Cache-Control` the resolver caches for `DefaultCacheDuration` (5 minutes), so tests that rotate or remove a key would keep resolving stale keys and look flaky. The fake above sends `Cache-Control: no-store` (via `CacheMaxAge = TimeSpan.Zero` on the endpoint). Opt into `CacheMaxAge`/ETag only for cache and rotation tests.
- **Shared clock:** directory proof `created`/`expires` are checked against the resolver's `TimeProvider`; sign and resolve with the same `time` instance.
- **Context fields:** for the signed variant, set scheme, host and path from the requested agent URL; `@authority;req` is bound to that URL.
- **What this does not exercise:** DNS resolution, socket-level private-address blocking, TLS validation, redirects and response-size limits over a real network. The resolver still rejects literal private/loopback/reserved IP hosts before calling the handler unless `AllowPrivateNetwork = true`. Keep the production checklist in [02 — Verify requests in ASP.NET Core](02-verify-aspnetcore.md) and [09 — Reverse proxy and hosting](09-reverse-proxy-and-hosting.md).

## 7. Scenario table

Apply these mutations to a signed baseline request (or change options/clock) and assert on both `result.Outcome` and the expected reason code using `WebBotAuthReasonCodes` constants. Unless a row says otherwise, use Ed25519, the fixed clock `T0`, default `WebBotAuthVerificationOptions`, an `InMemoryWebBotAuthKeyResolver` containing the baseline key, and a **fresh verifier/replay cache** per row. Build each request from a fresh signed baseline so replay consumption from one row cannot affect another.

| Scenario | Build from the signed baseline | Expected `Outcome` / `Code` |
| --- | --- | --- |
| Unsigned request | Send a request with no `Signature` or `Signature-Input` | `NotSigned`; `Signatures` is empty (`WebBotAuthReasonCodes.NotSigned` = `not_signed` is available for your own classification) |
| Malformed `Signature-Input` | Set `Signature-Input: sig1=(unclosed` and `Signature: sig1=:AAAA:` | `Invalid` / `malformed_headers` |
| Wrong tag | Change `tag="web-bot-auth"` to `tag="other"` in `Signature-Input` without re-signing | `Invalid` / `invalid_tag` |
| `signature-agent` not covered | Remove `"signature-agent";key="sig1"` from the covered list in `Signature-Input` without re-signing | `Invalid` / `signature_agent_not_covered` |
| Unknown `kid` | Sign with a second key whose public key is not in the resolver | `Unverified` / `key_not_found` |
| Expired | Sign at `T0` with `Lifetime = TimeSpan.FromMinutes(1)`, then advance the shared clock to `expires + 60 s` skew and beyond (`time.Advance(TimeSpan.FromSeconds(121))`) | `Invalid` / `signature_expired` |
| Future `created` | At clock `T0`, sign with `Created = T0.AddSeconds(61)` and a normal lifetime | `Invalid` / `signature_created_in_future` |
| Tampered body | Sign a POST with a body, then replace `message.Body` with different bytes and keep `Content-Digest` | `Invalid` / `content_digest_invalid` |
| Wrong signature bytes | Replace the `Signature` member's byte sequence with different bytes (or, for an EC key, use a test `IWebBotAuthAsyncSigner` returning ASN.1 DER or the wrong hash) | `Invalid` / `signature_mismatch` |
| Replayed nonce | Verify the same nonce-bearing signed message twice on one verifier/replay cache (ensure a nonce is present; default replay protection is on) | First `Verified` / `verified`, second `Invalid` / `replay_detected` |
| Algorithm not allowed | Verify with `AllowedAlgorithms = new[] { HttpSignatureAlgorithm.EcdsaP256Sha256 }` against the Ed25519 baseline | `Invalid` / `algorithm_not_allowed` |
| Untrusted host | Verify with `AllowedAgentHosts = new[] { "trusted.example" }` against the `agent.example` baseline; use a counting resolver and assert it was called 0 times | `Invalid` / `untrusted_signature_agent` |

Notes:

- Order matters for replay: create one verifier and call `VerifyAsync` twice with the same message. Every other row should use a fresh message/verifier (or a fresh replay cache) so consumed nonces do not mask the scenario under test.
- `Invalid` and `Unverified` are distinct outcomes: an unknown `kid` is `Unverified` (the key could not be resolved), not `Invalid`.
- Signature bytes that are raw DER where P1363 is expected fail with `signature_mismatch`; if you test an async KMS adapter, include that negative case as well as the happy path.

## 8. Rules and roadmap

- **Never weaken production defaults to make a test pass.** Do not set `RejectKnownTestKeys = false`; do not turn off nonce/replay protection (`EnableReplayProtection = false`, or `RequireNonce = false` where your origin policy requires nonces) just to avoid building a fresh request; do not set `AllowPrivateNetwork = true` except for a test that actually opens a localhost socket.
- **Handler-injected fake directories do not test DNS/TLS/redirect or socket-level guard enforcement.** They still run the resolver's literal-IP check (private/loopback/reserved literal IP hosts are rejected unless `AllowPrivateNetwork = true`), but not DNS resolution, socket-level address filtering, TLS validation or redirects. Cover the production checklist separately; keep `AllowPrivateNetwork = false` in production.
- **No provider fixtures here:** provider-specific recorded fixtures and cross-implementation interop are separate work; do not commit real provider keys or live provider directories to unit tests.
- **Possible future tooling:** a `WebBotAuth.Testing` helper package may arrive in a later release. Until then these recipes over the public API are the supported testing approach.
