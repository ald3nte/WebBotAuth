# 04 — Publish a signed key directory

Bots publish their public keys at an HTTPS URL named in `Signature-Agent`. The recommended location is the well-known URI:

```text
https://<agent-host>/.well-known/http-message-signatures-directory
```

In draft-01, the value your bot puts in `Signature-Agent` is the URL where the JWKS is served directly — normally the full well-known URL above. WebBotAuth also accepts origin-only values and resolves them to the well-known directory automatically, and its signing handler normalizes an origin `SignatureAgent` to the full directory URL. Publishing the full URL keeps you compatible with strict draft-01 verifiers too. See [00 — Start here](00-start-here.md#live-provider-compatibility-built-in) for details.

## 1. Serve the directory in ASP.NET Core

```csharp
using WebBotAuth;
using WebBotAuth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

var currentKey = WebBotAuthKeyGenerator.GenerateEd25519(); // load from a secret store in production

app.UseWebBotAuthDirectory(new WebBotAuthDirectoryEndpointOptions
{
    SigningKeys = new[] { currentKey },
    CacheMaxAge = TimeSpan.FromMinutes(30),
    ProofLifetime = TimeSpan.FromHours(24),
    LastModified = DateTimeOffset.UtcNow,
});

app.Run();
```

The endpoint handles `GET`, `HEAD` and `OPTIONS` at `/.well-known/http-message-signatures-directory` (other methods return `405`). It sends:

- `Content-Type: application/http-message-signatures-directory+json`,
- `Content-Digest: sha-256=:...:`,
- `ETag` for the exact body and conditional `If-None-Match` → `304`,
- `Cache-Control: public, max-age=...` (or `no-store` when `CacheMaxAge == 0`),
- `Signature-Input` / `Signature` — one possession proof per signing key with `tag="http-message-signatures-directory"`, covering `@authority;req` and `content-digest`,
- CORS headers (`Access-Control-Allow-Origin: *` by default, safe because the directory is public and unauthenticated).

The generated JWKS contains only the public halves. Each published key has `use="sig"`, `kid` equal to its JWK SHA-256 thumbprint, and no private members.

## 2. Verification by the resolver

An origin using `WebBotAuthDirectoryKeyResolver`:

- fetches only `https` URLs, does not follow redirects and blocks private/loopback/reserved addresses by default,
- requires `application/http-message-signatures-directory+json` for the well-known path (other URLs require a JSON media type),
- enforces time, byte and key-count limits,
- caches positively (`Cache-Control`, `Expires`, default 5 minutes) and negatively (failed fetches, 60 seconds by default, capped by `Retry-After` to 5 minutes),
- validates possession proofs when `SignaturePolicy` is `ValidatePresent` (default) or `RequireProofForUse`.

With `WebBotAuthDirectorySignaturePolicy.RequireProofForUse`, only keys whose thumbprint carries a valid proof are usable. A proof is valid when:

- its `tag` is `http-message-signatures-directory`,
- it covers `@authority;req` and `content-digest`,
- `Content-Digest` matches the response body,
- it has `created` (not in the future), `expires` (not passed, `expires > created`) and `keyid` equal to a published key's thumbprint,
- the signature verifies with that published key.

## 3. Key rotation

1. Add the new key to `SigningKeys` while keeping the old key: `SigningKeys = new[] { oldKey, newKey }`.
2. Deploy. The endpoint signs the directory with **every** key in `SigningKeys`; each published key gets its own proof.
3. Wait at least your directory's cache lifetime (plus a safety margin for consumer caches).
4. Switch your bots to sign with the new key.
5. After the transition period, remove the old key and deploy again.

Because clients pin signatures by `keyid` (thumbprint), two keys can coexist safely. Never reuse a key across different directory authorities.

## 4. Hosting and proxy rules

- The directory host needs a valid public HTTPS certificate.
- Do not redirect the directory URL; verifiers reject 3xx responses.
- Do not alter response bodies or headers (`Content-Digest`, `Signature`, `Signature-Input`, `ETag`, `Content-Type`) in proxies/CDNs.
- A CDN may cache the well-known response, but it must preserve `ETag`, `Cache-Control` and the signature headers and must not serve stale/transformed content under a different body.
- Egress from verifiers must be allowed to fetch port 443 on your host.
- The directory is public bootstrap material: do not put it behind bot protection, CAPTCHA or authentication.

## 5. Development and testing

- `samples/WebBotAuth.LocalDemo` round-trips a signed directory through `WebBotAuthDirectoryKeyResolver` with `RequireProofForUse`.
- Test with `curl -i https://your-host/.well-known/http-message-signatures-directory`; expect `200`, the directory media type, `Content-Digest`, `Signature-Input` and `Signature`.
- Test `curl -i -H 'If-None-Match: "<etag>"' ...` and expect `304`.
- For automated tests, pass a fake `HttpMessageHandler` to `WebBotAuthDirectoryKeyResolver(options, handler, timeProvider)` or use the `WebBotAuthDirectoryEndpoint.HandleAsync` fake-directory recipe in [11 — Testing WebBotAuth integrations](11-testing.md). With an injected handler no sockets or DNS are used, `AllowPrivateNetwork` stays `false`, and reserved names such as `https://agent.example/.well-known/http-message-signatures-directory` work. Keep `AllowPrivateNetwork = true` for a real localhost socket test only.

## 6. Common mistakes

| Problem | Error seen by verifiers | Fix |
| --- | --- | --- |
| `kid` in a well-known directory is not the key thumbprint | Strict draft-01 verifiers (including `StrictDraft01 = true`) reject it; interoperable WebBotAuth accepts operator key labels | Let the endpoint build the JWKS (it sets `kid` to the thumbprint) for widest compatibility |
| Symmetric (`oct`) key in directory | Directory fetch fails: symmetric keys are forbidden | Publish asymmetric keys only |
| Wrong content type | `Directory response has an unacceptable Content-Type` | Serve `application/http-message-signatures-directory+json` on the well-known path |
| HTTP instead of HTTPS | `Signature-Agent URL must use the https scheme` | Use HTTPS with a trusted certificate |
| Redirect (301/302) | `Directory returned HTTP 302` | Serve directly at the final URL |
| Proof `created` in the future or expired | `Directory response signature is invalid` | Synchronize clocks, adjust `ProofLifetime`, redeploy |
| Key not updated after rotation | `key_not_found` | Add new key before switching, respect cache max-age |
| Directory unreachable from origin | `key_resolution_failed` | Allow egress 443, check DNS/SNI/firewall, ensure directory is public |
| Private network test fails | `The Signature-Agent host is a non-public IP address` | Use a public tunnel; never disable SSRF protection in production |
