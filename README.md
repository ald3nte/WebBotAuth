# WebBotAuth

**Web Bot Auth for .NET** — sign and verify bot HTTP requests using HTTP Message
Signatures (RFC 9421) with the Web Bot Auth profile
(`draft-ietf-webbotauth-httpsig-protocol-01`), signed JWKS key directories and
SSRF-hardened key discovery.

[![NuGet WebBotAuth](https://img.shields.io/badge/NuGet-WebBotAuth-blue)](https://www.nuget.org/packages/WebBotAuth)
[![NuGet WebBotAuth.HttpClient](https://img.shields.io/badge/NuGet-WebBotAuth.HttpClient-blue)](https://www.nuget.org/packages/WebBotAuth.HttpClient)
[![NuGet WebBotAuth.AspNetCore](https://img.shields.io/badge/NuGet-WebBotAuth.AspNetCore-blue)](https://www.nuget.org/packages/WebBotAuth.AspNetCore)

> **License:** source-available dual license (Small Business / Commercial). **Free**
> under the Small Business License for natural persons (personal, education, hobby,
> non-commercial research and non-commercial open-source work) and for any
> organization, with its Affiliates, whose Annual Gross Revenue is strictly below
> USD 1,000,000 — including commercial production use. Any organization at or above
> USD 1,000,000 Annual Gross Revenue requires a paid **Commercial License**; a
> 30-day evaluation (available once for each organization and including a production
> pilot) applies in any organization. See [License](#license) and `LICENSE.md`.
>
> WebBotAuth is an independent project. It is not affiliated with or endorsed by
> OpenAI, Google, Cloudflare or any other bot operator.

**Who it is for:** .NET origins verifying signed agents and .NET agent operators publishing signed key directories. WebBotAuth works only for agents that sign requests and publish keys; unsigned traffic such as `ChatGPT-User`, API clients, DataForSEO, OpenCode and ordinary bots is `NotSigned` and is not detected.

---

## New to Web Bot Auth? Start here

Web Bot Auth lets bots and AI agents prove who sent a request. The agent signs each request with a private key, and its operator publishes the matching public keys in a public **key directory** on its own HTTPS domain. Your app checks the signature, so a random script can no longer pose as a known agent just by copying a `User-Agent` header.

**WebBotAuth** handles the hard parts in .NET: RFC 9421 signatures, key directories, SSRF-safe fetching, replay protection, trust allowlists and ASP.NET Core / `HttpClient` integration. It verifies **identity** — it is not a CAPTCHA, WAF or "good bot" score, and it only works for agents that sign requests and publish keys. Ordinary ChatGPT web search (`ChatGPT-User`), API calls and third-party apps using GPT/Claude/Gemini models do **not** sign their requests (`NotSigned`): the model name does not make a request signed.

- **[Start here: plain-language brief, live provider key directories (checked 2026-12-28), and what to do when an agent has no directory](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/00-start-here.md)**
- [Quickstart](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/01-quickstart.md) — run the offline demo in five minutes
- [Trust policy and allowlists](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/07-trust-policy.md) — decide which verified agents you actually trust

---

## Why this library exists

Verified bot traffic became a first-class web infrastructure requirement in 2025–2026:
OpenAI (ChatGPT operator/agent), Google, Cloudflare, AWS, Akamai, Vercel and
others converged on HTTP Message Signatures plus a well-known key directory so
origins can distinguish traffic from agents that sign and publish keys from
spoofed bots — while WAF, CAPTCHA, rate limits and IP allowlists remain
necessary for unsigned traffic.

.NET 8/9/10 production stacks had no complete, maintained, openly developed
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

## Who it is for

- **.NET origins and APIs** that want to verify signed agent requests and decide which agents to trust.
- **.NET agent operators** that sign outgoing requests and publish a signed key directory.
- **Teams that need an identity layer for signed agents** alongside their existing WAF, CAPTCHA, rate limits and authentication for unsigned traffic.

## When not to use WebBotAuth

- **Unsigned-bot detection, WAF or CAPTCHA replacement.** WebBotAuth works only for agents that sign requests and publish keys. Unsigned traffic — ordinary `ChatGPT-User`, API clients, DataForSEO, OpenCode and ordinary bots — is `NotSigned` and is not detected. Keep WAF, CAPTCHA, rate limits or other controls for unsigned traffic.
- **Human-versus-bot or model-name identification.** A signature identifies a key published at an agent URL; it does not classify the client or prove which model it uses.
- **Authorization or authentication by itself.** `Verified` means "signed by a key published at this URL", not "allowed to access this resource". Keep your own authentication, permissions and quotas.
- **Confidentiality.** Use TLS; headers and bodies are visible to intermediaries.
- **Replay protection without a nonce or shared cache.** Enable `RequireNonce` where policy requires nonces and use a shared replay cache across instances.
- **Protection from a compromised signer or leaked private key.** A valid signature from a stolen key is still valid cryptography.
- **Today's audit, SOC 2, ISO 27001 or penetration-test procurement.** There has been no independent security audit yet; the project is not SOC 2 or ISO 27001 certified. See the [security and procurement FAQ](https://github.com/ald3nte/WebBotAuth/blob/main/docs/FAQ.md#security-procurement) and `SECURITY.md`.
- **NativeAOT or trimmed/AOT-verified builds.** NativeAOT and trimming are not verified; see the compatibility matrix below.
- **Agents without a published directory.** Providers that do not publish a key directory cannot be verified; use documented fallbacks.
- **Default no-allowlist operation.** Configure an explicit `AllowedAgentHosts`, `AllowedAgentIdentifiers` or `AgentTrustValidator` in production.

See the full list and reasoning in [docs/FAQ.md#when-not-to-use-web-botauth](https://github.com/ald3nte/WebBotAuth/blob/main/docs/FAQ.md#when-not-to-use-web-botauth) and the [plain-language guide](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/00-start-here.md).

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
- **Live interoperability out of the box**: origin-only `Signature-Agent` values from signed ChatGPT cloud-browser traffic (for example `https://chatgpt.com`) and the experimental Google-Agent subset (`https://agent.bot.goog`) resolve to the host's well-known directory; deployed legacy directory-proof shapes (including request-style `@authority` proofs) are verified cryptographically; operator key labels such as Google's short `kid` match after thumbprint lookup fails. `StrictDraft01` requires thumbprint `keyid` values and strict draft-01 directory-proof coverage when required, but does not disable origin-only `Signature-Agent` canonicalization; see [tolerances and deviations](https://github.com/ald3nte/WebBotAuth/blob/main/docs/spec-tracking.md#tolerances-and-deviations).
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

### 5. KMS / HSM signing

Implement `IWebBotAuthAsyncSigner` and pass it through `WebBotAuthSigningOptions.Signer` (or `WebBotAuthSigningHandlerOptions.Signer`). `SignAsync` receives the UTF-8 signature base and returns the raw signature bytes the algorithm expects, so private keys never have to leave the KMS/HSM.

- **Azure Key Vault:** signs a digest (hash the signature base locally) and returns IEEE P1363 `r||s` for ECDSA; map `ES256`, `ES384`, `PS512` and `RS256` to the supported algorithms. Key Vault has no Ed25519 keys. Outline only — no Azure SDK is referenced in 1.2.0.
- **AWS KMS:** EC signatures are ASN.1 DER and must be converted strictly to P1363. Use `MessageType=DIGEST` for EC/RSA keys (the `RAW` limit is 4,096 bytes), `RSASSA_PSS_SHA_512` for `rsa-pss-sha512`, and pure `ED25519_SHA_512` with `MessageType=RAW` (reject bases over 4,096 bytes; never select `ED25519_PH_SHA_512`). Outline only — no AWS SDK is referenced in 1.2.0.
- **Directory-proof gap in 1.2.0:** request signing works with a KMS key, but `WebBotAuthDirectoryEndpoint` signs possession proofs synchronously from private JWK `SigningKeys`, so a KMS-only agent cannot produce a proof-signed directory with the built-in endpoint. Async directory-proof signing is tracked for a future release (1.2.0 changes licensing only and has no API or behavior changes); see the split-key options in the guide.

The full provider fact table, adapter outlines, boot-time self-test and directory-proof options are in [05 — KMS/HSM signing](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/05-kms-hsm-signing.md).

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
  [guide 06](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/06-distributed-replay-cache.md)), and set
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
- **Assurance and threat model.** See the [threat model](https://github.com/ald3nte/WebBotAuth/blob/main/docs/security/threat-model.md) and the
  [security & procurement FAQ](https://github.com/ald3nte/WebBotAuth/blob/main/docs/FAQ.md#security-procurement). There has been no independent
  security audit or penetration test, and the project is not SOC 2 or ISO 27001 certified.
  The library runs in-process with no telemetry or phone-home; the only outbound network call is
  the HTTPS directory GET during key resolution. Report vulnerabilities per `SECURITY.md`.
- **Release integrity.** GitHub Releases attach the CycloneDX SBOM (`webbotauth-X.Y.Z.cdx.json`),
  the packages and `SHA256SUMS.txt`; build provenance attestations for the packages can be verified
  with `gh attestation verify <file> --repo ald3nte/WebBotAuth --signer-workflow ald3nte/WebBotAuth/.github/workflows/release.yml`.
  NuGet author package signing is not configured.

## Compatibility

| Component | Targets |
| --- | --- |
| `WebBotAuth` | `net8.0`, `net9.0`, `net10.0` |
| `WebBotAuth.HttpClient` | `net8.0`, `net9.0`, `net10.0` |
| `WebBotAuth.AspNetCore` | `net8.0`, `net9.0`, `net10.0` (`Microsoft.AspNetCore.App` framework reference) |

Asset selection: .NET 8 applications use the `net8.0` assets, .NET 9
applications use the `net9.0` assets, and .NET 10 and .NET 11 applications use
the `net10.0` assets. No `global.json` is required.

### Compatibility matrix

| Area | Status |
| --- | --- |
| Package assets / target frameworks | `net8.0`, `net9.0`, `net10.0` for all three packages; no .NET Framework or .NET Standard 2.0 build |
| Consumable runtimes | .NET 8, 9, 10 and 11 applications consume the `net8.0`, `net9.0` and `net10.0` assets; .NET 10 and .NET 11 use `net10.0` |
| Default mode vs strict mode | Default interoperable mode (`StrictDraft01 = false`) accepts origin-only `Signature-Agent` values, legacy directory-proof shapes and operator `kid` labels; `StrictDraft01 = true` requires thumbprint `keyid` values and strict draft-01 directory-proof coverage (origin-only canonicalization remains enabled; legacy bare String is controlled by `AcceptLegacySignatureAgentString`) |
| Provider directory snapshot | Live key directories checked 2026-12-28 are maintained in [00 — Start here](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/00-start-here.md); that snapshot is guidance, not endorsement — providers can change |
| CI / platform coverage | GitHub Actions `ubuntu-latest`: build, tests and package verification on `net8.0`, `net9.0` and `net10.0`; separate non-blocking `net11.0` forward-compat test job; no Windows or macOS CI |
| Unverified / open items | NativeAOT and trimming are not verified; fuzzing and an independent security audit are not complete — see `SECURITY.md`, the [threat model](https://github.com/ald3nte/WebBotAuth/blob/main/docs/security/threat-model.md) and release notes |

### Runtime support and retirement policy

This is the canonical runtime support and retirement policy for the packages.

- **Supported:** `net10.0` is the supported target (LTS, upstream support to
  2028-11-14). .NET 11 applications consume the `net10.0` assets and are
  exercised by the forward-compat CI job (non-blocking initially; promoted to a
  required check after one green cycle). No `net11.0` package asset is planned; it is not a package target.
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

- [Guides](https://github.com/ald3nte/WebBotAuth/blob/main/docs/guides/README.md): plain-language brief and live agent directories, quickstart, ASP.NET Core verification, HttpClient signing, directory publishing, KMS/HSM, Redis replay cache, trust policy, error codes, reverse proxies, security model, testing and verified-agent authorization/rate limiting.
- [FAQ](https://github.com/ald3nte/WebBotAuth/blob/main/docs/FAQ.md): when not to use WebBotAuth, license fit, security and procurement, compatibility matrix.
- [Threat model](https://github.com/ald3nte/WebBotAuth/blob/main/docs/security/threat-model.md) · [Observability](https://github.com/ald3nte/WebBotAuth/blob/main/docs/observability.md)
- [GitHub repository](https://github.com/ald3nte/WebBotAuth) · [Provider directory check sample](https://github.com/ald3nte/WebBotAuth/blob/main/samples/WebBotAuth.ProviderCheck/Program.cs): live verification of the known provider directories.
- [Releasing](https://github.com/ald3nte/WebBotAuth/blob/main/docs/RELEASING.md): trusted publishing, release runbook and landing page deployment.
- [Security policy](https://github.com/ald3nte/WebBotAuth/blob/main/SECURITY.md) · [Support](https://github.com/ald3nte/WebBotAuth/blob/main/SUPPORT.md) · [Contributing](https://github.com/ald3nte/WebBotAuth/blob/main/CONTRIBUTING.md) · [CLA](https://github.com/ald3nte/WebBotAuth/blob/main/CLA.md) · [Code of Conduct](https://github.com/ald3nte/WebBotAuth/blob/main/CODE_OF_CONDUCT.md)
- [Changelog](https://github.com/ald3nte/WebBotAuth/blob/main/CHANGELOG.md) · [Third-party notices](https://github.com/ald3nte/WebBotAuth/blob/main/THIRD-PARTY-NOTICES.md)

Until the CLA process and its legal review are complete, code pull requests may
be deferred; issues and reproduction reports are welcome (see
[CONTRIBUTING.md](https://github.com/ald3nte/WebBotAuth/blob/main/CONTRIBUTING.md)).

## Building and testing

Building and testing require .NET SDK 10. The solution builds and the tests run
on all three target frameworks (`net8.0`, `net9.0` and `net10.0`; 301 tests per
target framework, 903 total), so the .NET 8, 9 and 10 runtimes must be
installed. A separate, initially non-blocking CI job runs an opt-in `net11.0` test target
against the `net10.0` assets to check forward compatibility with
.NET 11 (302/302 tests on `net11.0`: 301 shared tests plus the forward-compat
assertion); it is not a package target.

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
long-lived keys expired on 2026-11-01. See [docs/RELEASING.md](https://github.com/ald3nte/WebBotAuth/blob/main/docs/RELEASING.md)
for the release checklist, trusted publishing configuration and landing page
deployment steps.

## License

WebBotAuth is **source-available** software (not OSI-approved open source) distributed
under a **Small Business / Commercial dual-license** model. Read the license that
applies to you: [`LICENSE-SMALL-BUSINESS.md`](https://github.com/ald3nte/WebBotAuth/blob/main/LICENSE-SMALL-BUSINESS.md)
or [`LICENSE-COMMERCIAL.md`](https://github.com/ald3nte/WebBotAuth/blob/main/LICENSE-COMMERCIAL.md).
The overview in [`LICENSE.md`](https://github.com/ald3nte/WebBotAuth/blob/main/LICENSE.md)
is packed with every package; if it and a full license text differ, the full license
text governs.

- **Small Business License (free)** — free for (a) natural persons for personal,
  educational, hobby, non-commercial research and non-commercial open-source work;
  (b) any company or organization (sole proprietorship/JDG, partnership, non-profit,
  university, public entity or other legal entity), together with its Affiliates,
  whose Annual Gross Revenue is **strictly below USD 1,000,000**, **including
  commercial production use**; and (c) a **30-day evaluation** in any organization
  (including a production pilot), available once for each organization. Small
  Business users have no certificate and no License ID.
- **Commercial License (paid)** — **required** for any organization (with its
  Affiliates) whose Annual Gross Revenue is **equal to or above USD 1,000,000**;
  **available to any person or entity**, and also chosen by smaller organizations
  that want a paid certificate, support, updates or Enterprise terms. It covers only
  the Licensed Entity named in the certificate or Order Form (Affiliates only if
  listed).

### Threshold and definitions

- **Annual Gross Revenue** is the consolidated gross revenue of the Licensee and all
  of its **Affiliates**, before deduction of costs, expenses, interest and taxes
  (after returns, credits and chargebacks in the ordinary course of business), for the
  most recent 12-month period (or since formation, if shorter).
- **Affiliates** are entities that control, are controlled by, or are under common
  control with the Licensee: more than 50% of voting rights or capital, or effective
  control.
- Amounts in other currencies are converted to USD using the **European Central Bank
  (ECB) average reference rate** for the relevant period.
- The boundary is strict: **below USD 1,000,000 is free; equal to or above
  USD 1,000,000 requires a Commercial License.** There is **no non-profit,
  university, public-entity or open-source exception** above the threshold.
- **30-day evaluation:** available once for each organization for up to 30 calendar
  days, including a production pilot; afterwards, an organization at or above the
  threshold needs a Commercial License, while an organization below it may continue
  under the Small Business License. There is no automatic extension — contact
  `sales@codeblinders.dev` if you need more time (any extension is at the Licensor's
  discretion and is not guaranteed).
- **Threshold crossing:** if Annual Gross Revenue reaches or exceeds USD 1,000,000
  during a measurement period, a Commercial License must be purchased within 30 days
  from the end of that measurement period; existing deployments may continue to
  operate during that 30-day period.
- **Agencies and contractors:** where a solution is built, hosted or operated for a
  client, the **end client's** (beneficiary's) Annual Gross Revenue determines
  eligibility — not the agency's or contractor's own revenue.
- **Self-certification, not enforcement:** the model is honor-system based. There is
  no telemetry, DRM, activation, license key or phone-home in the library, and no
  revenue check. On reasonable written request (at most once per 12 months), the
  Licensor may ask an organization for a written certification, signed by an
  authorized representative, confirming its and its Affiliates' Annual Gross Revenue
  and compliance with the Small Business License; it must be provided within 30 days
  of the written request. Failure to provide it within that period, or any
  inaccuracy, is a material breach.
- **Commercial verification:** the Commercial License also contains no revenue check
  or telemetry; its records and verification clause applies (reasonable prior notice
  during normal business hours, not more than once per 12-month period). Threshold
  eligibility for free use is governed by the Small Business License.
- Conditions of the free license: preserve copyright, license and third-party
  notices (for example BouncyCastle.Cryptography, MIT); do not redistribute the
  library as a competing standalone library/SDK/API; do not use the source,
  documentation or artifacts to train machine-learning models without written
  permission; governed by the laws of Poland; provided "AS IS" without warranty.

### Plans and pricing

Prices are unchanged from 1.1.0. Commercial licenses are annual (12 months) with a
perpetual fallback for versions delivered during the paid term; the first purchase
can be refunded within 14 days. The `LAUNCH50` launch offer is unchanged: 50% off the first year for the first five Commercial Standard customers, valid for 30 days after launch. See the [pricing page](https://webbotauth.codeblinders.dev/pricing.html), the [licensing FAQ](https://webbotauth.codeblinders.dev/faq.html#license-fit) and [`LICENSE-COMMERCIAL.md`](https://github.com/ald3nte/WebBotAuth/blob/main/LICENSE-COMMERCIAL.md) for details.

| License | Price | Who it is for | Get started |
| --- | --- | --- | --- |
| **Small Business** | Free | Natural persons (personal, educational, hobby, non-commercial research and non-commercial open-source work) and any organization, with Affiliates, at strictly below USD 1,000,000 Annual Gross Revenue, including commercial production use; 30-day evaluation (once for each organization) in any organization including a production pilot | Use under [`LICENSE-SMALL-BUSINESS.md`](https://github.com/ald3nte/WebBotAuth/blob/main/LICENSE-SMALL-BUSINESS.md); no certificate or License ID |
| **Commercial Standard** | **$199 / year** per legal entity | Required at or above USD 1,000,000 Annual Gross Revenue; also available below it for a certificate, updates and email support (initial response target 2 business days); unlimited developers within the Licensed Entity | [Buy Commercial Standard](https://webbotauth.codeblinders.dev/pricing.html) or contact `sales@codeblinders.dev` |
| **Commercial Enterprise** | **From $899 / year** | Priority support (1 business day), multi-entity coverage, integration support and custom terms; available for any size | [Contact sales](mailto:sales@codeblinders.dev) |

**Version scope:** WebBotAuth 1.2.0 and later are distributed under this Small
Business / Commercial model. WebBotAuth 1.1.0 and earlier remain under the license
terms that applied when they were released (the earlier free license or the
Commercial License, as applicable); those grants are not retroactively revoked. The
earlier free license file is retired from 1.2.0 onward and is no longer included in
new packages or the current tree.

### License fit at a glance

This is a summary, not legal advice; the license texts (and the Terms of Service for
purchases) govern. Full answers and examples are in
[docs/FAQ.md#license-fit](https://github.com/ald3nte/WebBotAuth/blob/main/docs/FAQ.md#license-fit).

| Scenario | Answer |
| --- | --- |
| Individual building a personal bot, learning RFC 9421, or a hobby project | Small Business License (free); no certificate or License ID |
| Individual contributing to a non-commercial open-source project | Small Business License (free) |
| Company, JDG, sole proprietorship, partnership or other entity (with Affiliates) strictly below USD 1,000,000 Annual Gross Revenue, including commercial production use | Small Business License (free) |
| Organization (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue | Commercial License (paid); Commercial Standard is $199/year per legal entity, Enterprise from $899/year |
| Threshold crossing during a measurement period | Commercial License must be purchased within 30 days from the end of that measurement period; the existing deployment may operate during the 30-day period |
| Agency or contractor building, hosting or operating a solution for a client | The end client's (beneficiary's) Annual Gross Revenue decides, not the agency's; if the end client is at or above USD 1,000,000, the deployment needs a Commercial License |
| Own product, hosted service or SaaS offering | Assessed on the Licensee's own Annual Gross Revenue (consolidated with Affiliates), not by its customers' revenue |
| Employee or contractor using it for an employer or client | The employer's or end client's eligibility and Annual Gross Revenue govern; an individual cannot claim Small Business eligibility for an entity at or above USD 1,000,000. A Commercial License covers employees and contractors working for the Licensed Entity |
| Development, test, staging, CI or production | Same USD 1,000,000 threshold and one 30-day evaluation for each organization; no separate free business development exception — at or above the threshold a Commercial License is required after the evaluation |
| Non-profit, university, public entity or open-source organization at or above USD 1,000,000 Annual Gross Revenue | Commercial License (paid); no separate exception |
| Organization below USD 1,000,000 wanting a certificate, support, updates or Enterprise terms | Commercial License (paid); available below the threshold for these benefits |
| Multiple entities / Affiliates under a Commercial License | A Commercial License covers only the Licensed Entity named in the certificate or Order Form; Affiliates are covered only if expressly listed |
| 30-day evaluation | Available once for each organization for up to 30 calendar days, including a production pilot; afterwards the threshold applies. No automatic extension — contact `sales@codeblinders.dev` if you need more time |
| Invoice, refund or cancellation | Paddle is merchant of record and issues the invoice/receipt; first purchase 14-day refund per the [Refund Policy](https://webbotauth.codeblinders.dev/refunds.html); cancel future renewals in Paddle before renewal |

### Commercial License ID in code

Commercial license holders must configure their certificate's License ID in the
WebBotAuth options they use — this is a required configuration step for Commercial
deployments. WebBotAuth does not validate or enforce `LicenseId` at runtime, does
not read or transmit it, and there is no license key, activation or DRM. The
Small Business License is free and has no certificate and no License ID, so free
Small Business users do not configure `LicenseId`.

```csharp
builder.Services.AddWebBotAuthDirectoryResolver(options =>
{
    options.LicenseId = "WBA-2026-0001"; // from your license certificate (Commercial license holders)
});
```

Enter the License ID from your certificate in `WebBotAuthSigningOptions`,
`WebBotAuthVerificationOptions`, `WebBotAuthDirectoryOptions`,
`WebBotAuthMiddlewareOptions`, `WebBotAuthDirectoryEndpointOptions` or
`WebBotAuthSigningHandlerOptions`. It is configuration metadata required for
Commercial deployments only; it is not a license key and is not validated or
enforced at runtime.

BouncyCastle.Cryptography (MIT) is used for Ed25519 and is distributed under its
own license.

## Specifications

- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
- [draft-ietf-webbotauth-httpsig-protocol-01 — Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
- [IETF draft conformance & tracking](https://github.com/ald3nte/WebBotAuth/blob/main/docs/spec-tracking.md)
- [RFC 9530 — Digest Fields](https://www.rfc-editor.org/rfc/rfc9530)
- [RFC 9651 — Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc9651)
- [RFC 7517 — JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7638 — JSON Web Key Thumbprint](https://www.rfc-editor.org/rfc/rfc7638)
