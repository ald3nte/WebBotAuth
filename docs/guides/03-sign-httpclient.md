# 03 — Sign requests with HttpClient

This guide signs outgoing HTTP requests with Web Bot Auth using `WebBotAuthSigningHandler`.

## 1. Install

```bash
dotnet add package WebBotAuth.HttpClient --version 1.1.0
```

## 2. Create or load your signing key

For development you can generate an Ed25519 key. **Do not ship the private key inside a distributed client application, and never commit it to source control.**

```csharp
using WebBotAuth;

JsonWebKey privateKey = WebBotAuthKeyGenerator.GenerateEd25519();
Console.WriteLine("Public JWKS to publish at your directory:");
Console.WriteLine(new JsonWebKeySet(new[] { privateKey.ToPublic() }).ToJson());
```

In production store the private key in a secret manager, or better keep it in a KMS/HSM and use [`IWebBotAuthAsyncSigner`](05-kms-hsm-signing.md).

## 3. Configure the handler

```csharp
using WebBotAuth;
using WebBotAuth.HttpClient;

var agentUrl = new Uri("https://bot.example/.well-known/http-message-signatures-directory");

using var signingHandler = new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
{
    Key = privateKey,
    SignatureAgent = agentUrl,
    Signing = new WebBotAuthSigningOptions
    {
        Lifetime = TimeSpan.FromMinutes(2),
    },
});

using var http = new HttpClient(signingHandler);

var response = await http.PostAsync(
    "https://origin.example/api/orders?page=2",
    new StringContent("{\"order\":42}", Encoding.UTF8, "application/json"));
```

`SignatureAgent` **must be an HTTPS URL** and must point to the directory where you publish the matching public key (see [04 — Publish a signed key directory](04-publish-key-directory.md)). The well-known path is `/.well-known/http-message-signatures-directory`.

For non-well-known directory URLs, the verifier's resolver accepts JSON media types (`application/json`, `application/*+json`); the well-known endpoint requires `application/http-message-signatures-directory+json`.

## 4. What the handler sends

For each request the handler:

1. Buffers the request body and replaces it with `ByteArrayContent` (preserving content headers except `Content-Length`).
2. Adds `Content-Digest: sha-256=:...:` when there is a request body and `IncludeContentDigest` is `true` (default).
3. Adds the `Signature-Agent` Dictionary member for the configured label: `sig1="https://bot.example/..."`.
4. Covers `@authority`, `@method`, `@path`, unique `@query-param`s, `signature-agent;key="sig1"` and `content-digest` (when a digest exists), plus any `AdditionalComponents`.
5. Sets a fresh `created`, `expires` (from `Lifetime`), `nonce` (128-bit random by default), `alg` (unless `IncludeAlgorithm = false`), `keyid` (the JWK thumbprint), and `tag="web-bot-auth"`.
6. Copies `Signature-Agent`, `Signature-Input`, `Signature` and `Content-Digest` onto the outgoing request and forwards it.

GET requests without content have no `Content-Digest` by default. Set `IncludeEmptyContentDigest = true` to send and cover a digest of the empty body.

## 5. Options

```csharp
new WebBotAuthSigningHandlerOptions
{
    Key = privateKey,                       // or Signer = myAsyncSigner
    SignatureAgent = agentUrl,
    Signing = new WebBotAuthSigningOptions
    {
        Label = "sig1",
        Lifetime = TimeSpan.FromMinutes(2),
        CoverQueryParameters = true,        // cover each query parameter that occurs once
        CoverTargetUri = false,             // also cover @target-uri if true
        IncludeAlgorithm = true,
        GenerateNonce = true,
        AdditionalComponents = { new ComponentIdentifier("x-request-purpose") },
    },
    ShouldSign = request => request.RequestUri!.Host.EndsWith("example.com", StringComparison.OrdinalIgnoreCase),
    IncludeContentDigest = true,
    IncludeEmptyContentDigest = false,
}
```

`ShouldSign` lets you sign only requests to specific hosts or paths; other requests pass through unchanged. The handler (and `WebBotAuthSigningOptions`) only produces the Dictionary `Signature-Agent` form required by the draft; there is no legacy bare-String signing option. Legacy bare-String `Signature-Agent` is only a verification-side compatibility switch: `WebBotAuthVerificationOptions.AcceptLegacySignatureAgentString` (default `true`; set it to `false` for strict Dictionary-only verification).

## 6. Body buffering and retries

- The handler calls `ReadAsByteArrayAsync` for requests with content. Avoid signing multi-hundred-megabyte streamed uploads with this handler; for large uploads sign a precomputed digest manually or exclude those endpoints via `ShouldSign`.
- **Retries:** each time `SendAsync` runs, the handler creates a new signature with a new `created` and `nonce`. If you retry the same `HttpRequestMessage` instance, create/rewind content as usual; do not copy old `Signature`/`Signature-Input` headers between requests.
- If an origin responds with `401`/`403` and an `Accept-Signature` header requesting additional components, add them via `AdditionalComponents` and resend a new request (new body stream).

## 7. Chained signatures

When an outer signature covers `"signature";key="sig1"`, draft-01 requires it to also cover `"signature-input";key="sig1"` and every component identifier listed by the `sig1` signature. The signer adds those automatically from the request's existing `Signature-Input` header:

```csharp
var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/items?id=7"), headers);
WebBotAuthSigner.SignRequest(message, innerKey, new WebBotAuthSigningOptions { Label = "sig1" });

var outerKeyParam = new SfParameters();
outerKeyParam["key"] = "sig1";
WebBotAuthSigner.SignRequest(message, outerKey, new WebBotAuthSigningOptions
{
    Label = "sig2",
    AdditionalComponents = { new ComponentIdentifier("signature", outerKeyParam) },
});
```

The verifier rejects an incomplete chain with `invalid_signature_chain`.

## 8. Key rotation

1. Generate a new key pair.
2. Publish the new public key **alongside** the old one in your directory (see guide 04).
3. Wait until verifiers can refresh the cached directory (at most your directory's `Cache-Control: max-age`; also consider their negative caches).
4. Switch the bot's signer to the new key.
5. After a transition period, remove the old public key from the directory.

`keyid` is always the JWK SHA-256 thumbprint (RFC 7638 / OKP). `WebBotAuthSigner` rejects an explicit `KeyId` that differs from the signing key's thumbprint.

## 9. Verify your own requests locally

Use the offline demo for the full round-trip, or construct `HttpSignatureMessage` from your request and call `WebBotAuthVerifier` with an `InMemoryWebBotAuthKeyResolver` (as `samples/WebBotAuth.LocalDemo` does). The verifier must see the same method, URI, covered headers and body that were signed. For test recipes (manual clock, fake directory, scenario table) see [11 — Testing WebBotAuth integrations](11-testing.md).

## Common mistakes

| Symptom | Cause |
| --- | --- |
| `invalid_signature_agent` | `Signature-Agent` not HTTPS, wrong member label, parameters on the member, or missing header |
| `signature_agent_not_covered` | Directory label differs from `Signing.Label`, so the covered `signature-agent;key="..."` does not match the header member |
| `signature_mismatch` | A proxy or handler changed a covered component (host, path, query, header, body) after signing |
| `content_digest_invalid` | Body changed after the digest was computed (for example middleware re-serialized JSON) |
| `key_resolution_failed` | The origin cannot fetch your directory (DNS, TLS, firewall, redirect, wrong media type, or SSRF protection) |
| `key_not_found` | Your public key is not in the directory, has the wrong `kid`, or is outside `nbf`/`exp` |
| `replay_detected` | The same nonce reached the same verifier twice; generate a new request/signature instead of resending copied headers |
