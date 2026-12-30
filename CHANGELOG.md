# Changelog

All notable changes to WebBotAuth are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [Unreleased]

### Added

- `net10.0` target framework for the `WebBotAuth`, `WebBotAuth.HttpClient` and
  `WebBotAuth.AspNetCore` packages and for the test suite.
- .NET 11 forward-compatibility CI job: an opt-in `net11.0` test target
  (`-p:EnableNet11ForwardCompat=true`) running against the `net10.0` package
  assets. The job is non-blocking initially and can be promoted to a required
  check after one green cycle.
- Samples now target `net10.0`.

### Changed

- The release workflow is split into a `verify` job without an environment
  (tests, packs, verifies and uploads packages on every trigger) and a
  `publish` job that is the only job in the protected `release` environment.
  Dry-run dispatch (`publish=false`) no longer enters the `release`
  environment, while publishing remains restricted to `v*` tags.
- CI, CodeQL and release workflows use .NET SDK 10 with the .NET 8, 9 and 10
  runtimes installed.
- `scripts/verify-packages.ps1` verifies the `net8.0`, `net9.0` and `net10.0`
  package assets (libraries, XML docs, symbols) and the matching nuspec
  dependency groups.
- `VersionPrefix` is `1.1.0`.

### Deprecated

- The `net8.0` and `net9.0` target frameworks are best-effort for the rest of
  1.x: both are out of support upstream since 2026-11-10, carry no support
  commitment and are planned for removal in 2.0.0. See the runtime support and
  retirement policy in `README.md`.

## [1.0.0] - 2026-12-28

### Added

- `WebBotAuth` core library:
  - RFC 9651 Structured Fields parser/serializer subset for signature fields.
  - RFC 9421 HTTP Message Signatures: signature base construction, derived
    components, `sf` parameter reserialization, request/response factories.
  - Algorithms: Ed25519 (BouncyCastle), ECDSA P-256/P-384, RSA-PSS-SHA512,
    RSA-v1_5-SHA256; `hmac-sha256` rejected by the Web Bot Auth profile.
  - Web Bot Auth draft-01 signing (`WebBotAuthSigner`) and verification
    (`WebBotAuthVerifier`), including timestamps, lifetime, clock skew, tag,
    keyid thumbprint, coverage and `Signature-Agent` rules, nonce replay
    protection and test-key rejection.
  - RFC 7517 JWK/JWKS parsing and RFC 7638 thumbprints.
  - RFC 9530 `Content-Digest` computation and validation.
  - `WebBotAuthDirectoryKeyResolver` with bounded fetching, redirect refusal,
    conditional GET/304, positive/negative caching, stale-on-error, request
    coalescing, media type and media type enforcement, SSRF filtering, and
    Appendix B signed directory response validation.
  - Trust policy: `AllowedAgentIdentifiers`, `AllowedAgentHosts`,
    `AgentTrustValidator`, optional algorithm allowlist.
  - Chained signatures: automatic coverage of `signature-input` and inner
    components in the signer; strict enforcement with `invalid_signature_chain`
    in the verifier; parameter-order-insensitive component equivalence per
    RFC 9421 Section 2.3.
  - Async KMS/HSM signing abstraction `IWebBotAuthAsyncSigner` and
    `JwkWebBotAuthSigner`.
- `WebBotAuth.HttpClient`: `WebBotAuthSigningHandler` delegating handler.
- `WebBotAuth.AspNetCore`: `WebBotAuthMiddleware`, DI/pipeline helpers, signed
  well-known directory endpoint.
- Live interoperability (enabled by default):
  - origin-only `Signature-Agent` values (for example `https://chatgpt.com`,
    `https://agent.bot.goog`) are canonicalized to the host's well-known
    directory URL; `WebBotAuthSigningHandler` emits the canonical directory URL;
  - deployed directory-proof variants are verified cryptographically, including
    `@authority;req` without `content-digest` and request-style `@authority`
    proofs;
  - operator key labels (such as Google's short `kid` values) are matched by
    exact `kid` after thumbprint lookup; ambiguous labels fail closed;
  - `StrictDraft01` on `WebBotAuthVerificationOptions` and
    `WebBotAuthDirectoryOptions` opts out and restores strict draft-01-only
    rules.
- Test suite covering RFC 9421 and Web Bot Auth draft vectors, resolver
  behaviour, SSRF ranges, replay cache, handlers, middleware, directory
  endpoint, live interoperability variants and enterprise trust policy
  (159 tests on each target framework).
- Repository & documentation: 10 guides (`docs/guides/`), release runbook,
  security policy, support, contributing/CLA, code of conduct, issue/PR
  templates, CI and Trusted Publishing release workflows, Dependabot, package
  icon and third-party notices, static landing page under `site/`.

[Unreleased]: https://github.com/ald3nte/WebBotAuth/compare/v1.0.0...HEAD
[1.0.0]: https://www.nuget.org/packages/WebBotAuth/1.0.0
