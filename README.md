# WebBotAuth

**Web Bot Auth for .NET** — sign and verify bot HTTP requests using HTTP Message
Signatures (RFC 9421) with the Web Bot Auth profile
(`draft-ietf-webbotauth-httpsig-protocol-01`), signed JWKS key directories and
SSRF-hardened key discovery.

[![NuGet WebBotAuth](https://img.shields.io/badge/NuGet-WebBotAuth-blue)](https://www.nuget.org/packages/WebBotAuth)
[![NuGet WebBotAuth.HttpClient](https://img.shields.io/badge/NuGet-WebBotAuth.HttpClient-blue)](https://www.nuget.org/packages/WebBotAuth.HttpClient)
[![NuGet WebBotAuth.AspNetCore](https://img.shields.io/badge/NuGet-WebBotAuth.AspNetCore-blue)](https://www.nuget.org/packages/WebBotAuth.AspNetCore)

> **License:** source-available dual license. **Free for individuals and
> non-commercial use** under the Community License; **commercial and company use
> requires a paid Commercial License**. See [License](#license) and `LICENSE.md`.
>
> WebBotAuth is an independent project. It is not affiliated with or endorsed by
> OpenAI, Google, Cloudflare or any other bot operator.

---

## New to Web Bot Auth? Start here

Web Bot Auth lets bots and AI agents prove who sent a request. The agent signs each request with a private key, and its operator publishes the matching public keys in a public **key directory** on its own HTTPS domain. Your app checks the signature, so a random script can no longer pose as a known agent just by copying a `User-Agent` header.

**WebBotAuth** handles the hard parts in .NET: RFC 9421 signatures, key directories, SSRF-safe fetching, replay protection, trust allowlists and ASP.NET Core / `HttpClient` integration. It verifies **identity** — it is not a CAPTCHA, WAF or "good bot" score, and it only works for agents that sign requests and publish keys. Ordinary ChatGPT web search (`ChatGPT-User`), API calls and third-party apps using GPT/Claude/Gemini models do **not** sign their requests (`NotSigned`): the model name does not make a request signed.

- **[Start here: plain-language brief, live provider key directories (checked 2026-12-28), and what to do when an agent has no directory](docs/guides/00-start-here.md)**
- [Quickstart](docs/guides/01-quickstart.md) — run the offline demo in five minutes
- [Trust policy and allowlists](docs/guides/07-trust-policy.md) — decide which verified agents you actually trust

---

## Why this library exists

Verified bot traffic became a first-class web infrastructure requirement in 2025–2026:
OpenAI (ChatGPT operator/agent), Google, Cloudflare, AWS, Akamai, Vercel and
others converged on HTTP Message Signatures plus a well-known key directory so
origins can distinguish legitimate AI and automation traffic from spoofed bots
without CAPTCHAs or IP allowlists.

.NET 8/9/10 production stacks had no complete, maintained, security-reviewed
library implementing the full Web Bot Auth flow: profile verification, JWKS
thumbprints (RFC 7638), Content-Digest (RFC 9530), Ed25519/RSA/ECDSA support,
bounded directory fetching, SSRF filtering, replay protection, and ASP.NET Core /
`HttpClient` integration. `WebBotAuth` fills that gap.

## Packages

| Package | Purpose |
| --- | --- |
| `WebBotAuth` | Core: Structured Fields, RFC 9421 signature base and crypto, Web Bot Auth signing and verification, JWKS parsing, directory resolver, replay cache, network guard, trust policy |
| `WebBotAuth.HttpClient` | `DelegatingHandler` that signs outgoing `HttpClient` requests and attaches `Content-Digest` |
| `WebBotAuth.AspNetCore` | Request verification middleware, DI helpers, and a signed well-known directory endpoint |

All packages target `net8.0`, `net9.0` and `net10.0`. .NET 10 and .NET 11
applications select the `net10.0` assets.

## Features

- **RFC 9421 HTTP Message Signatures**: strict signature base derivation,
  derived components (`@authority`, `@method`, `@path`, `@target-uri`,
  `@query-param`, `@status`, `@request-target`, …), field canonicalization, `sf`
  parameters, request/response messages and `req`/`tr` flags.
- **Algorithms**: Ed25519 (`ed25519`), ECDSA P-256 (`ecdsa-p256-sha256`),
  ECDSA P-384 (`ecdsa-p384-sha384`), RSA-PSS (`rsa-pss-sha512`), RSA PKCS#1 v1.5
  (`rsa-v1_5-sha256`). `hmac-sha256` is parsed by the core but forbidden by the
  Web Bot Auth profile and rejected by the signer/verifier.
- **Web Bot Auth draft-01 profile**: required parameters (`created`, `expires`,
  `keyid`, `tag="web-bot-auth"`), optional `alg`/`nonce`, timestamps, lifetime,
  clock skew, `@authority` or `@target-uri` coverage, labelled `signature-agent`
  coverage, legacy bare String `Signature-Agent` verification compatibility
  (`AcceptLegacySignatureAgentString`, on by default; disable for strict
  Dictionary-only verification), Content-Digest usage.
- **Live interoperability out of the box**: origin-only `Signature-Agent` values (for example `https://chatgpt.com`, `https://agent.bot.goog`) resolve to the host's well-known directory; deployed legacy directory-proof shapes (including request-style `@authority` proofs) are verified cryptographically; operator key labels such as Google's short `kid` match after thumbprint lookup fails. `StrictDraft01` requires thumbprint `keyid` values and strict draft-01 directory-proof coverage when required, but does not disable origin-only `Signature-Agent` canonicalization; see [tolerances and deviations](docs/spec-tracking.md#tolerances-and-deviations).
- **Chained signatures**: when a signature covers `"signature";key="X"`, the
  signer automatically adds `"signature-input";key="X"` and every component
  identifier listed by the inner signature, and the verifier enforces this
  draft-01 requirement. Component-identifier equivalence ignores parameter
  order when rejecting duplicates (RFC 9421 Section 2.3).
- **Verified test vectors**: RFC 9421 Appendix B.2.1–B.2.6 and
  draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.1.1, E.1.2, E.2.1–E.2.3.
- **Key directory (JWKS)**: JWK SHA-256 thumbprints (RFC 7638), RFC 7517 parsing,
  bounded response size (256 KiB default, enforced after decompression), strict
  UTF-8 / JSON validation, media-type rules, redirect refusal, conditional GET
  (ETag / Last-Modified / 304), positive and negative caching with a 5-minute
  Retry-After cap, stale-on-error, request coalescing, per-call cancellation
  isolation, and an SSRF guard blocking private/loopback/link-local/reserved
  addresses by default.
- **Signed directory responses (Appendix B)**: `http-message-signatures-directory`
  possession proofs are verified with the published key, including deployed
  legacy variants (`@authority;req` without `content-digest`, request-style
  `@authority` proofs); policy choices `Ignore`, `ValidatePresent` and
  `RequireProofForUse`; `DirectoryResponseSigned` result flag.
- **Replay protection**: atomic in-memory nonce cache by default, pluggable
  `IWebBotAuthReplayCache` for Redis or distributed stores; invalid signatures
  never consume a nonce.
- **Enterprise trust policy**: `AllowedAgentIdentifiers`, `AllowedAgentHosts`,
  and `AgentTrustValidator` operate **before** any outbound fetch; optional
  algorithm allowlist; default rejection of published RFC 9421 test keys.
- **KMS/HSM-ready signing**: `IWebBotAuthAsyncSigner` abstraction so private keys
  never need to be exported into a JWK; `JwkWebBotAuthSigner` for local keys.
- **ASP.NET Core integration**: `UseWebBotAuth` middleware (PassThrough /
  RequireVerified, fail-closed 403 with `WebBotAuth-Outcome` and
  `Accept-Signature`), `UseWebBotAuthDirectory` signed well-known endpoint with
  CORS, ETag/304 and HEAD support.

## Install

```powershell
dotnet add package WebBotAuth
dotnet add package WebBotAuth.HttpClient
dotnet add package WebBotAuth.AspNetCore
```

## Quick start

### 1. Sign outgoing requests (`WebBotAuth.HttpClient`)

```csharp
using WebBotAuth;
using WebBotAuth.HttpClient;

var key = JsonWebKey.Parse(File.ReadAllText("bot-private.jwk"));
var agent = new Uri("https://bot.example/.well-known/http-message-signatures-directory");

using var handler = new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
{
    Key = key,                 // or Signer = new MyKmsSigner() for HSM/vault keys
    SignatureAgent = agent,
    Signing = new WebBotAuthSigningOptions
    {
        Lifetime = TimeSpan.FromMinutes(2),
        CoverQueryParameters = true, // default
    },
});

using var http = new HttpClient(handler);
var response = await http.PostAsync(
    "https://origin.example/api/items",
    new StringContent("{\"hello\":\"bot\"}", System.Text.Encoding.UTF8, "application/json"));
```

The handler buffers the request body, computes `Content-Digest: sha-256=:…:`,
sets the Dictionary `Signature-Agent` value and attaches `Signature-Input` and
`Signature`. Requests without content send no `Content-Digest` unless
`IncludeEmptyContentDigest = true`.

### 2. Verify requests (`WebBotAuth.AspNetCore`)

```csharp
using WebBotAuth;
using WebBotAuth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddWebBotAuthDirectoryResolver(options =>
    {
        // Keep defaults in production: private network fetches are blocked.
        // ValidatePresent validates proofs when present and works with live providers out of the box.
        // Use RequireProofForUse when every key you rely on must carry a possession proof.
        options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.ValidatePresent;
    });

var app = builder.Build();

app.UseWebBotAuth(options =>
{
    options.Policy = WebBotAuthRequestPolicy.RequireVerified;
    options.Verification.AllowedAgentHosts = new[] { "chatgpt.com" };
    // Optional strictness: reject signatures without a nonce (leave off if agents omit nonces).
    // options.Verification.RequireNonce = true;
});

app.MapGet("/protected", (HttpContext context) =>
{
    var signature = context.GetPrimaryWebBotAuthSignature();
    return Results.Ok(new
    {
        outcome = context.GetWebBotAuthResult()!.Outcome.ToString(),
        agent = signature?.AgentIdentifier,
        keyId = signature?.KeyId,
        directorySigned = signature?.DirectoryResponseSigned,
    });
});

app.Run();
```

`AllowedAgentHosts` entries **without** a leading dot match that exact host;
entries starting with `.` match strict subdomains. The allowlist is evaluated
before any network I/O and returns `untrusted_signature_agent` without fetching
the directory. When omitted, any HTTPS agent URL is cryptographically verified —
cryptographic validity is **not** the same as trust; use an allowlist or a custom
`AgentTrustValidator` in production.

### 3. Publish the agent's key directory

```csharp
using WebBotAuth;
using WebBotAuth.AspNetCore;

var privateKey = WebBotAuthKeyGenerator.GenerateEd25519(); // publish ToPublic() via the endpoint

app.UseWebBotAuthDirectory(new WebBotAuthDirectoryEndpointOptions
{
    SigningKeys = new[] { privateKey },
    CacheMaxAge = TimeSpan.FromMinutes(30),
    ProofLifetime = TimeSpan.FromHours(24),
});
```

The endpoint serves `GET/HEAD/OPTIONS /.well-known/http-message-signatures-directory`
with `application/http-message-signatures-directory+json`, `Content-Digest`,
`ETag`, `Cache-Control`, conditional `304` support, and a possession-proof
signature per published key (`tag="http-message-signatures-directory"`, covering
`@authority;req` and `content-digest`).

### 4. Manual signing without `HttpClient`

```csharp
var headers = new HttpHeaderCollection();
headers.Set(WebBotAuthConstants.SignatureAgentHeader,
    WebBotAuthSigner.FormatSignatureAgentMember("sig1", agentUri));

var message = HttpSignatureMessage.CreateRequest(
    "POST",
    new Uri("https://origin.example/search?q=dotnet"),
    headers,
    System.Text.Encoding.UTF8.GetBytes("{\"q\":\"dotnet\"}"));

WebBotAuthSignedRequest signed = WebBotAuthSigner.SignRequest(message, privateKey);
// message.Headers now contains Content-Digest, Signature-Input and Signature.
```

### 5. Enterprise KMS / HSM signing

```csharp
public sealed class AzureKeyVaultSigner : IWebBotAuthAsyncSigner
{
    public HttpSignatureAlgorithm Algorithm => HttpSignatureAlgorithm.EcdsaP256Sha256;
    public string? KeyId => _publicKey.ComputeThumbprint();
    public JsonWebKey PublicKey => _publicKey;

    public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken ct)
    {
        // Sign SHA-256(signatureBaseUtf8) in hardware/vault and return P1363 (r||s) bytes.
        return await _vault.SignAsync(_keyName, signatureBaseUtf8, ct);
    }
}
```

```csharp
var signer = new AzureKeyVaultSigner(...);
var signed = await WebBotAuthSigner.SignRequestAsync(message, signer);
// or: new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions { Signer = signer, SignatureAgent = agent })
```

### 6. Manual server-side verification

```csharp
var resolver = new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions
{
    SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
});
var verifier = new WebBotAuthVerifier(
    new WebBotAuthVerificationOptions
    {
        AllowedAgentIdentifiers = new[] { "https://bot.example/.well-known/http-message-signatures-directory" },
    },
    resolver);

WebBotAuthVerificationResult result = await verifier.VerifyAsync(message);
if (result.IsVerified)
{
    var primary = result.PrimarySignature!;
    // primary.AgentIdentifier, primary.KeyId, primary.Nonce, primary.DirectoryResponseSigned
}
```

## Security notes

- **Trust is separate from cryptography.** Anyone can generate a valid key pair
  and sign a request. Use `AllowedAgentIdentifiers`, `AllowedAgentHosts`, or
  `AgentTrustValidator` to decide which agents you trust, and check
  `DirectoryResponseSigned` if you require proof that the directory response was
  signed by the published key.
- **SSRF protection defaults on.** `AllowPrivateNetwork` is `false`; loopback,
  RFC 1918, CGNAT, link-local (including `169.254.169.254`), multicast, reserved,
  documentation and transition-prefix addresses are blocked, both for literal IP
  URLs and for DNS results resolved through `SocketsHttpHandler.ConnectCallback`.
  Only enable it for trusted private deployments or tests.
- **Bounded work.** Directory fetches enforce timeouts, max concurrency and
  connection limits, max response bytes after decompression, max key count,
  redirect refusal, and strict media type/UTF-8/JSON checks.
- **Replay protection.** Verified nonces are consumed atomically; invalid
  signatures never reach the cache. For multi-node deployments implement
  `IWebBotAuthReplayCache` over a shared atomic store (for example Redis `SET NX`
  with TTL), register it as a singleton in DI so `UseWebBotAuth` resolves it (see
  [guide 06](docs/guides/06-distributed-replay-cache.md)), and set
  `RequireNonce = true` if your policy requires every agent to send a nonce.
- **Chained signatures.** Covering `"signature";key="X"` without also covering
  `"signature-input";key="X"` and the inner signature's components is rejected
  with `invalid_signature_chain`; the built-in signer expands these components
  automatically from the request's existing `Signature-Input` field.
- **Test keys rejected by default.** Keys matching RFC 9421 published test keys
  are rejected in both the verifier and directory resolver.
- **Clock skew.** Default tolerance is 60 seconds and default maximum signature
  lifetime is 24 hours, matching draft-01 guidance.
- **Algorithm profile.** `hmac-sha256` is always rejected. Keys must match the
  declared/resolved algorithm and curve.

## Compatibility

| Component | Targets |
| --- | --- |
| `WebBotAuth` | `net8.0`, `net9.0`, `net10.0` |
| `WebBotAuth.HttpClient` | `net8.0`, `net9.0`, `net10.0` |
| `WebBotAuth.AspNetCore` | `net8.0`, `net9.0`, `net10.0` (`Microsoft.AspNetCore.App` framework reference) |

Asset selection: .NET 8 applications use the `net8.0` assets, .NET 9
applications use the `net9.0` assets, and .NET 10 and .NET 11 applications use
the `net10.0` assets. No `global.json` is required.

### Runtime support and retirement policy

This is the canonical runtime support and retirement policy for the packages.

- **Supported:** `net10.0` is the supported target (LTS, upstream support to
  2028-11-14). .NET 11 applications consume the `net10.0` assets and are
  exercised by the forward-compat CI job (non-blocking initially; promoted to a
  required check after one green cycle). No `net11.0` package asset is planned.
- **Best effort only:** `net8.0` and `net9.0` are supplied best-effort for the
  rest of 1.x. Both are out of support upstream since 2026-11-10 and carry no
  support commitment.
- **Removal in 2.0.0:** both EOL target frameworks (`net8.0` and `net9.0`) are
  removed in 2.0.0, targeted for H2 2027. The removal is announced at least one
  minor release earlier in `CHANGELOG.md`, `README.md`, `SECURITY.md` and the
  release notes.
- **Triggers that pull 2.0.0 forward (with the same notice):**
  - `BouncyCastle.Cryptography`'s minimum target framework rises above what
    `net8.0`/`net9.0` can consume (temporary alternative: pin the dependency per
    target framework);
  - CI can no longer restore, build or test the EOL legs on current SDKs;
  - reaching the H2 2027 window once usage data (NuGet downloads, issue reports)
    confirms 1.x consumers have moved to .NET 10+.

## Documentation

- [Guides](docs/guides/README.md): plain-language brief and live agent directories, quickstart, ASP.NET Core verification, HttpClient signing, directory publishing, KMS/HSM, Redis replay cache, trust policy, error codes, reverse proxies and security model.
- [Provider directory check sample](samples/WebBotAuth.ProviderCheck/Program.cs): live verification of the known provider directories.
- [Releasing](docs/RELEASING.md): trusted publishing, release runbook and landing page deployment.
- [Security policy](SECURITY.md) · [Support](SUPPORT.md) · [Contributing](CONTRIBUTING.md) · [CLA](CLA.md) · [Code of Conduct](CODE_OF_CONDUCT.md)
- [Changelog](CHANGELOG.md) · [Third-party notices](THIRD-PARTY-NOTICES.md)

Until the CLA process and its legal review are complete, code pull requests may
be deferred; issues and reproduction reports are welcome (see
[CONTRIBUTING.md](CONTRIBUTING.md)).

## Building and testing

Building and testing require .NET SDK 10. The solution builds and the tests run
on all three target frameworks (`net8.0`, `net9.0` and `net10.0`; 214 tests per
target framework, 642 total), so the .NET 8, 9 and 10 runtimes must be
installed. A separate, initially non-blocking CI job runs an opt-in `net11.0`
test target against the `net10.0` assets to check forward compatibility with
.NET 11; it is not a package target.

```bash
dotnet build WebBotAuth.sln -c Release
dotnet test tests/WebBotAuth.Tests/WebBotAuth.Tests.csproj --nologo -v q
pwsh -NoProfile -File scripts/pack.ps1
pwsh -NoProfile -File scripts/verify-packages.ps1 -SkipPublicUrlCheck
```

Run a local, fully offline demo that shows signing, verification, tamper
detection, replay protection and the signed directory:

```bash
dotnet run --project samples/WebBotAuth.LocalDemo
```

The scripts require PowerShell 7+ (`pwsh`) and work on Windows, Linux and macOS.
On Windows PowerShell 5.1, use `powershell -ExecutionPolicy Bypass -File scripts\pack.ps1`
and the same for `verify-packages.ps1`. Until real `RepositoryUrl` and
`PackageProjectUrl` are set in `Directory.Build.props`, pass
`-SkipPublicUrlCheck` to `verify-packages.ps1` for a layout check; full
verification and `publish.ps1` refuse to proceed without the real URLs.

Publication is performed by the `Release NuGet packages` GitHub Actions workflow
using **NuGet Trusted Publishing (OIDC)** after tests, pack and package
verification. A short-lived API key (maximum 30-day lifetime) is only a fallback;
NuGet API keys created after 2026-08-17 are limited to 30 days and existing
long-lived keys expired on 2026-11-01. See [docs/RELEASING.md](docs/RELEASING.md)
for the release checklist, trusted publishing configuration and landing page
deployment steps.

## License

WebBotAuth uses a **dual-license** model:

- **Community License** — free for individuals for personal, educational, hobby
  and non-commercial open-source use, plus a 30-day evaluation period in any
  organization (including a production pilot). See `LICENSE-COMMUNITY.md`.
- **Commercial License** — required for any business or organizational use,
  including companies, JDGs/sole proprietorships, freelancing, client work,
  internal business tools, paid products, SaaS and managed services. See
  `LICENSE-COMMERCIAL.md`.

Examples: an individual building a personal bot or learning RFC 9421 uses the
Community License for free. A JDG or company using the library in any
revenue-generating or internal business deployment must purchase a Commercial
License. If unsure, commercial use requires the Commercial License.

| Plan | Price | Who it is for | Get started |
| --- | --- | --- | --- |
| **Community** | Free | Individuals: personal, educational, hobby and non-commercial open-source use; 30-day evaluation in any organization (including a production pilot) | Use under `LICENSE-COMMUNITY.md` |
| **Commercial Standard** | **$199 / year** per legal entity | Production business use, unlimited developers, updates and email support (initial response target 2 business days) | [Buy Commercial Standard](https://webbotauth.codeblinders.dev/pricing.html) or contact `sales@codeblinders.dev` |
| **Commercial Enterprise** | **From $899 / year** | Priority support (1 business day), multi-entity coverage, integration support and custom terms | [Contact sales](mailto:sales@codeblinders.dev) |

Commercial licenses are annual (12 months) with a perpetual fallback for versions
delivered during the paid term; the first purchase can be refunded within 14 days.
See the [pricing page](https://webbotauth.codeblinders.dev/pricing.html) and `LICENSE-COMMERCIAL.md` for details.

### Commercial License ID in code

Commercial license holders record their certificate number in the WebBotAuth
options they configure:

```csharp
builder.Services.AddWebBotAuthDirectoryResolver(options =>
{
    options.LicenseId = "WBA-2026-0001"; // from your license certificate
});
```

Enter the License ID from your certificate in `WebBotAuthSigningOptions`,
`WebBotAuthVerificationOptions`, `WebBotAuthDirectoryOptions`,
`WebBotAuthMiddlewareOptions`, `WebBotAuthDirectoryEndpointOptions` or
`WebBotAuthSigningHandlerOptions`.

BouncyCastle.Cryptography (MIT) is used for Ed25519 and is distributed under its
own license.

## Specifications

- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
- [draft-ietf-webbotauth-httpsig-protocol-01 — Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
- [IETF draft conformance & tracking](docs/spec-tracking.md)
- [RFC 9530 — Digest Fields](https://www.rfc-editor.org/rfc/rfc9530)
- [RFC 9651 — Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc9651)
- [RFC 7517 — JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7638 — JSON Web Key Thumbprint](https://www.rfc-editor.org/rfc/rfc7638)
