# Changelog

All notable changes to WebBotAuth are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [1.1.0] - 2026-12-30

### Added

- `net10.0` target framework for the `WebBotAuth`, `WebBotAuth.HttpClient` and
  `WebBotAuth.AspNetCore` packages and for the test suite.
- .NET 11 forward-compatibility CI job: an opt-in `net11.0` test target
  (`-p:EnableNet11ForwardCompat=true`) running against the `net10.0` package
  assets. The job is non-blocking initially and can be promoted to a required
  check after one green cycle.
- Samples now target `net10.0`.
- `docs/spec-tracking.md`: IETF draft-01 conformance matrix, tolerance/deviations
  table, Appendix E test-vector map, change log and draft-revision process,
  linked from `README.md`, the guides and `CONTRIBUTING.md`.
- Telemetry-free diagnostics: public `WebBotAuthDiagnostics` name constants,
  `ActivitySource`/`Meter` instrumentation for verification, directory
  fetch/cache and replay with bounded redacted tags, and opt-in `Debug`
  logging (EventId `1000`) in `WebBotAuth.AspNetCore`; see
  `docs/observability.md`.
- Structured threat model published at `docs/security/threat-model.md`, with
  assets, adversaries, trust boundaries, per-threat mitigations mapped to code
  and tests, residual risks, non-goals and open items, linked from
  `SECURITY.md` and guide 10.
- Release workflow generates a CycloneDX 1.6 JSON software inventory (SBOM)
  for the runtime package closure, validates it against the packed packages
  and attaches it to the GitHub Release and workflow artifacts.
- Build provenance attestations for the three `.nupkg` and three `.snupkg`
  release packages, self-verified in `verify`, gated before publishing and
  verifiable with `gh attestation verify`.
- Automatic GitHub Release created or updated after publishing, with notes
  extracted from the matching `CHANGELOG.md` version section plus package
  links, SBOM filename, checksums and attestation verification command.
- Deterministic parser property tests (input exception taxonomy, generated
  valid-field round-trip/idempotency, duplicate-key handling, JSON Web Key Set
  and URL invariants, malformed verifier headers returning `Invalid`) and
  32 KiB parser timing-budget tests.
- Public FAQ (`docs/FAQ.md`, `site/faq.html`) covering when not to use
  WebBotAuth, license fit, security and procurement, and the compatibility
  matrix; site copy now states "signed agents only" above the fold and uses
  canonical pricing/TFM wording.
- `scripts/check-copy-consistency.py` (stdlib-only consistency/link/legal-hash
  checker with self-tests) wired into CI and the Pages workflow before
  artifact upload.
- Clarified `LicenseId` as a required configuration step for licensed
  deployments that is not validated or enforced at runtime (no license key,
  activation or DRM) across README, quickstart, FAQ/site, buyer emails, XML
  docs and the test name.
- Legal-document integrity maintenance: `scripts/check-copy-consistency.py`
  now also checks the `LICENSE-COMMERCIAL.md` version/effective-date labels,
  `terms.html` Last updated date, config/wrangler/document versions and the
  warn-only `LICENSE-COMMUNITY.md` version status, plus an optional private
  `--archive` check (`LEGAL-ARCHIVE-CURRENT`). `scripts/legal-archive.py`
  snapshots and verifies the private immutable legal archive, and the release
  `verify` job runs the checker self-tests and plain check before packing.
- Encrypted D1 backup and restore verification scripts: `scripts/d1-backup.ps1`
  (WBA1 AES-256-CBC + HMAC-SHA256 with PBKDF2, manifest hashes, retention and
  `-SelfTest`), `scripts/d1-restore-verify.ps1` (manifest/MAC verification,
  SQL verification and optional local D1 import) and `scripts/verify-d1-sql.py`
  (integrity, table/column checks and aggregate counts only).
- Public API compatibility gates: `PublicApiAnalyzers` with per-package
  `PublicAPI.Shipped.txt`/`PublicAPI.Unshipped.txt` files and pack-time
  package validation against the 1.0.0 baseline; a single `eng/packages.json`
  manifest drives packing and package verification; `scripts/smoke-test-published.ps1`
  verifies a published version in an isolated clean NuGet cache.
- Paddle license worker lifecycle: renewal handling by subscription, license
  status handling for cancellation, past-due and approved refunds/chargebacks,
  durable alert outbox, deep `/health` checks, additive `0002_lifecycle.sql`
  migration, Node 22 tests in CI and npm Dependabot/audit coverage.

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
- The directory resolver now skips structurally valid entries with an
  unsupported `kty` or curve and entries with a non-signing `use` value, so a
  mixed directory that previously failed as malformed resolves as `Found`
  for its supported signing keys. Public `JsonWebKeySet.Parse` remains
  strict. `oct`/symmetric keys, malformed known key types, raw `MaxKeys`
  overflow, ambiguous accepted `kid` values and directory proofs referencing
  only skipped keys remain fail-closed.
- Documentation no longer describes `StrictDraft01` as restoring
  draft-01-only syntax: it does not disable origin-only `Signature-Agent`
  canonicalization, and legacy bare String acceptance is controlled by
  `AcceptLegacySignatureAgentString`.
- Release workflow actions are pinned to commit SHAs; each job declares
  least-privilege permissions (`verify`, `publish`, `release`), checkouts do
  not persist credentials, and the CHANGELOG version section and tag match
  are checked on tag refs.
- `SECURITY.md` response targets now state acknowledgement within 2 business
  days, triage within 5 business days, own-code high/critical mitigation
  within 3 business days and patch within 30 days, and dependency fixes within
  2 business days after the upstream project publishes a fixed release;
  remaining CI, CodeQL and Pages workflow actions are pinned to commit SHAs.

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

[Unreleased]: https://github.com/ald3nte/WebBotAuth/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/ald3nte/WebBotAuth/compare/v1.0.0...v1.1.0
[1.0.0]: https://www.nuget.org/packages/WebBotAuth/1.0.0
