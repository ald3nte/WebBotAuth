# 10 — Security model, limitations and compatibility

## What WebBotAuth does

- Implements RFC 9421 HTTP Message Signatures and the IETF Web Bot Auth profile (`draft-ietf-webbotauth-httpsig-protocol-01`) for request signing and verification.
- Validates JWK/JWKS key material and RFC 7638 / OKP JWK thumbprints, `Content-Digest` (RFC 9530) and the profile's required signature parameters.
- Discovers keys via HTTPS `Signature-Agent` directories with bounded fetches, SSRF filtering and caching; validates Appendix B possession proofs when configured.
- Enforces timestamps, lifetime, clock skew, profile coverage, `Signature-Agent` binding, test-key rejection, algorithm allowlists and atomic nonce replay protection.
- Interoperates with deployed draft variants: canonicalizes origin-only `Signature-Agent` values to the well-known directory, verifies legacy directory-proof coverage (including request-style proofs), and matches operator key labels such as short `kid` values. Set `StrictDraft01 = true` on `WebBotAuthVerificationOptions` and/or `WebBotAuthDirectoryOptions` to require thumbprint `keyid` values and keyid-to-key binding, reject non-thumbprint `kid` labels in well-known directories, and require strict draft-01 directory-proof coverage and thumbprint proof keyids; it does not disable origin-only `Signature-Agent` canonicalization, and legacy bare String values are controlled separately by `AcceptLegacySignatureAgentString`. See the [tolerance table](../spec-tracking.md#tolerances-and-deviations).

## What it does NOT do

- **It does not detect humans versus bots.** A valid signature proves control of a key published at the agent URL; unsigned requests are simply unsigned. Browsers do not send Web Bot Auth signatures.
- **It does not decide whether a bot is "good" or authorized.** That is your trust and authorization policy (guide 07).
- **It is not a WAF, CAPTCHA, rate limiter or IP reputation system.**
- **It does not provide confidentiality.** Use TLS; headers and bodies are visible to intermediaries.
- **It does not protect against a compromised signer host or leaked private key.**
- **It does not assign URL identity to redistributed key material without a valid proof**; for direct resolution, possession of a well-known directory over TLS binds the URL to the domain. Check `DirectoryResponseSigned` when you require Appendix B proof for the specific key.
- **It does not stop replay of signatures without a nonce.** Built-in signing generates a nonce, but you should enable `RequireNonce = true` for policy requiring every agent to send one, and use a shared replay cache in multi-instance deployments.
- **It does not replace trust policy or manufacture identity for unsigned agents.** WebBotAuth verifies deployed wire variations (origin-only `Signature-Agent`, legacy directory-proof coverage, operator key labels) when a valid signature and keys exist. It still requires an explicit allowlist in production, and agents that do not sign or publish keys remain `NotSigned`; see [00 — Start here](00-start-here.md#live-provider-compatibility-built-in) for fallback guidance.
- **It does not turn ordinary model traffic into signed traffic.** The model name (GPT Luna, Claude, Gemini, etc.) does not sign requests; the client/operator does. Standard ChatGPT web search (`ChatGPT-User`), DataForSEO LLM Responses, OpenCode/IDE agents and API clients remain `NotSigned` unless that client implements Web Bot Auth. Only signed cloud browser/agent traffic or your own signing agent reaches `Verified`; see [which requests actually get signed](00-start-here.md#which-requests-actually-get-signed-the-part-that-surprises-people).

## Standards status

The Web Bot Auth protocol is an IETF Internet-Draft (`draft-ietf-webbotauth-httpsig-protocol-01`, October 2026), not a final RFC. Expect clarifications and changes; the library follows SemVer and ships updated test vectors and behavior in minor/major releases. Pin package versions and read `CHANGELOG.md` before upgrading. See [IETF draft conformance & tracking](../spec-tracking.md) for the requirement matrix, tolerances, vector map and revision-tracking process.

## Defaults

### Verification (`WebBotAuthVerificationOptions`)

| Option | Default |
| --- | --- |
| `AllowedClockSkew` | 60 seconds (range 0–5 min) |
| `MaxSignatureLifetime` | 24 hours (`null` disables) |
| `RejectKnownTestKeys` | `true` |
| `AcceptLegacySignatureAgentString` | `true` (set `false` for strict draft-01 Dictionary-only verification) |
| `StrictDraft01` | `false` (set `true` to require thumbprint `keyid` and keyid-vs-`kid` binding; origin-only canonicalization remains enabled and legacy bare String is controlled by `AcceptLegacySignatureAgentString`) |
| `DefaultRsaAlgorithm` | `rsa-pss-sha512` |
| `RequireNonce` | `false` |
| `EnableReplayProtection` | `true` |
| `ValidateContentDigest` | `true` |
| `MaxSignaturesPerMessage` | 16 |
| `AllowedAlgorithms` | `null` (all asymmetric algorithms except HMAC) |
| Trust options | `null` (no allowlist — configure in production) |

### Directory resolver (`WebBotAuthDirectoryOptions`)

| Option | Default |
| --- | --- |
| `RequestTimeout` | 5 seconds (range 100 ms–2 min) |
| `MaxResponseBytes` | 262,144 bytes (256 KiB, enforced after decompression) |
| `MaxKeys` | 100 |
| `MaxConcurrentFetches` | 8 |
| `MaxConnectionsPerServer` | 4 |
| `DefaultCacheDuration` | 5 minutes |
| `MaxCacheDuration` | 24 hours |
| `NegativeCacheDuration` | 60 seconds (max 5 minutes) |
| `AllowPrivateNetwork` | `false` |
| `SignaturePolicy` | `ValidatePresent` |
| `StrictDraft01` | `false` (set `true` to require thumbprint `kid` in well-known directories, strict draft-01 proof coverage and thumbprint proof keyid) |
| `RejectKnownTestKeys` | `true` |

### Middleware (`WebBotAuthMiddlewareOptions`)

| Option | Default |
| --- | --- |
| `Policy` | `PassThrough` |
| `RejectionStatusCode` | 403 |
| `MaxBufferedBodyBytes` | 1 MiB |
| `AcceptSignature` | asks for authority, method, path, signature-agent; created; expires; keyid; tag |
| `Verification` | `new WebBotAuthVerificationOptions()` |

### Signer defaults

Label `sig1`, lifetime 5 minutes, nonce generated (128-bit base64url), `alg` included, query parameters covered, `Content-Digest` SHA-256 for bodies, no empty-body digest unless enabled.

## Algorithms

| Allowed in Web Bot Auth | Notes |
| --- | --- |
| `ed25519` | Via BouncyCastle.Cryptography (MIT); public key 32 bytes; signature 64 bytes |
| `ecdsa-p256-sha256` | EC P-256, IEEE P1363 signature format |
| `ecdsa-p384-sha384` | EC P-384, IEEE P1363 signature format |
| `rsa-pss-sha512` | RSASSA-PSS with SHA-512 |
| `rsa-v1_5-sha256` | RSASSA-PKCS1-v1_5 with SHA-256 |
| `hmac-sha256` | Parsed by the RFC 9421 core, **rejected** by the Web Bot Auth profile |

`oct` keys and malformed known key types fail closed in directories. The directory resolver skips structurally valid entries with an unsupported `kty` (for example AKP/ML-DSA), unsupported OKP/EC curves other than Ed25519 and P-256/P-384, or a non-signing `use` value; valid signing keys in the same directory remain usable. Public `JsonWebKeySet.Parse` remains strict and throws for unsupported entries.

## Threat considerations

See [`docs/security/threat-model.md`](../security/threat-model.md) for the structured threat model: assets, adversaries, trust boundaries, per-threat mitigations mapped to code and tests, assumptions, non-goals and open items. One open item is **R9-FU1**: the Structured Fields parser stores dictionary members and parameters in list-backed collections with linear lookup, so parsing is quadratic in the number of members or parameters. Kestrel request-header limits bound this in the ASP.NET Core path; direct parser or verifier callers should cap untrusted input until the parser data-structure/caps fix, which is tracked for a future release and is not part of 1.2.0 (1.2.0 is the licensing-model release with no API or behavior changes).

- **SSRF:** untrusted `Signature-Agent` values could target internal services. Defaults block private/loopback/reserved addresses for literal IPs and for DNS answers resolved through `ConnectCallback`, disable redirects and limit response sizes. `AllowPrivateNetwork = false` is essential; enabling it on untrusted input removes this protection.
- **DNS rebinding:** DNS answers are filtered at connection time through the network guard.
- **Decompression bombs / oversized directories:** size is enforced while reading the decompressed stream (256 KiB default) and `MaxKeys` bounds parsed keys.
- **Slowloris / fetch storms:** request timeout, max concurrent fetches, per-server connection limit, request coalescing, positive/negative caching.
- **Replay:** nonce is consumed atomically only after valid signature and policy checks. The default cache is in-process; use a shared atomic store for multi-instance deployments (guide 06).
- **Spoofing:** signatures don't establish trust; use allowlists/custom validators. Test keys are rejected by default.
- **Algorithm confusion/downgrade:** the declared `alg` must be allowed and compatible with the key; `AllowedAlgorithms` can narrow the set.
- **Key revocation/rotation:** caches delay removal by up to cache max-age; use short cache lifetimes when revocation latency matters. Directory proofs expire and fail closed with `RequireProofForUse`.
- **Cross-signature:** each signature is verified independently against its own key, covered components and `Signature-Agent` member; covering another signature does not make it valid. Chained signatures must cover `signature-input` and inner components (enforced).

## Compatibility and support

- Packages target `net8.0`, `net9.0` and `net10.0`; usable from .NET 8, 9, 10 and 11 applications. No .NET Framework / .NET Standard 2.0 build.
- `net10.0` (LTS, upstream support to 2028-11-14) is the supported target. .NET 11 applications consume the `net10.0` assets and are exercised by the forward-compat CI job; no `net11.0` package asset is planned.
- `net8.0` and `net9.0` are best-effort only: both are out of support upstream since 2026-11-10 and carry no support commitment. They are planned for removal in 2.0.0; upgrading to .NET 10 is recommended. See the [runtime support and retirement policy](../../README.md#compatibility) in the README for the canonical policy, notice mechanism and triggers.
- `WebBotAuth.AspNetCore` requires the `Microsoft.AspNetCore.App` shared framework.
- Dependencies: `BouncyCastle.Cryptography` 2.7.0 (MIT) for Ed25519; all other cryptography uses `System.Security.Cryptography`.
- Supported versions: latest 1.x receives security fixes. See `SECURITY.md` for reporting and timelines.
- Public API follows SemVer. Preview/non-final draft changes may require minor or major releases.
- No telemetry is sent by the library. The only outbound network call is the directory GET during key resolution (or when you call the resolver).

## Production hardening checklist

- [ ] `RequireVerified` (or explicit handling of every outcome) on protected endpoints.
- [ ] Explicit trust allowlist/validator; test that untrusted agents are rejected before fetch.
- [ ] Shared atomic replay cache for multiple instances.
- [ ] `AllowPrivateNetwork = false`; directory egress restricted to public HTTPS.
- [ ] Forwarded headers only from trusted proxies.
- [ ] Diagnostics enabled/exported as needed ([observability](../observability.md)): built-in `Debug` logging and traces/metrics with bounded, secret-free tags; alerts on `key_resolution_failed`/`replay_cache_unavailable` spikes.
- [ ] Package versions pinned; dependency update process; read `CHANGELOG.md` before upgrades.
- [ ] Key rotation runbook; directory endpoint availability monitored.
