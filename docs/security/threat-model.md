# WebBotAuth threat model

**Version:** 1.2.0
**Owner:** WebBotAuth maintainers
**Last reviewed:** 2027-01-01
**Next review:** 2028-01-01, or earlier after a major scope or architecture change
**1.2.0 note:** licensing-model release only; no API, runtime, diagnostic or default changes, so the technical threat model is unchanged from 1.1.0.

## 1. Purpose and scope

This document is the structured, testable threat model for the `WebBotAuth`,
`WebBotAuth.HttpClient` and `WebBotAuth.AspNetCore` packages and their release
pipeline. It complements:

- [`SECURITY.md`](../../SECURITY.md) — reporting process, supported versions,
  response targets and the security policy scope;
- [guide 10 — Security model, limitations and compatibility](../guides/10-security-model-and-compatibility.md) —
  defaults, limitations and the production hardening checklist.

Status statement: this model describes the current design and tests. No
independent review, third-party certification or production fuzzing campaign
has been completed for this project. No external review report exists and no
compliance certification is claimed. The project does not claim a secure
supply chain; it publishes a software inventory (SBOM) and GitHub Actions
build provenance attestations as described in §6.

Scope includes the library parsers and verifiers, the directory resolver and
its network guard, the replay cache, the ASP.NET Core middleware and directory
endpoint, the signing handler, and the `release.yml` workflow. It excludes
third-party services (GitHub, NuGet, Paddle), the cryptographic primitives in
the .NET base class library and BouncyCastle, and application-specific
business logic built on top of the library.

## 2. Data flow

**Verification (origin side).** An untrusted HTTP request reaches the origin
(Kestrel or a direct `WebBotAuthVerifier.VerifyAsync` caller). The verifier
parses `Signature-Input` and `Signature` Structured Fields, validates profile
parameters and coverage, resolves the `Signature-Agent` URL to a key (from an
in-memory resolver or by fetching an HTTPS well-known directory), builds the
RFC 9421 signature base from the request, checks the signature, and consumes
any nonce in the replay cache only after the signature and policy checks
succeed. The result is an `Outcome` (`NotSigned`, `Verified`, `Invalid`,
`Unverified`) with per-signature reason codes; the origin decides whether to
allow the request.

**Signing (agent side).** A signing agent holds a private key in memory or an
HSM/KMS (`IWebBotAuthAsyncSigner`), signs a request with
`WebBotAuthSigner.SignRequest` or `WebBotAuthSigningHandler`, includes a
`Signature-Agent` directory URL, timestamps, `keyid`, `tag` and by default a
nonce and `Content-Digest`.

**Directory resolution.** The resolver validates the `Signature-Agent` URL
(HTTPS, no userinfo or fragment), normalizes the well-known directory path,
checks the configured trust policy before any network access, connects only
to addresses allowed by the network guard, refuses redirects, bounds response
bytes after decompression and key count, parses the JWKS, optionally verifies
Appendix B directory-response proofs, and caches positive and negative
results.

**Release.** A `v*` tag push (or an authorized dispatch) runs `verify`: tests,
NuGet vulnerability audit, pack, package layout verification, CycloneDX SBOM
generation and validation, build provenance attestation for the packages and
self-verification, then uploads workflow artifacts. `publish` (protected by
the `release` environment) re-verifies packages and attestations, obtains a
short-lived NuGet API key through OIDC Trusted Publishing and pushes with
`--skip-duplicate`. `release` creates or updates the GitHub Release from the
matching `CHANGELOG.md` section with the packages, SBOM and checksums.

## 3. Assets

| Asset | Why it matters |
| --- | --- |
| Signer private keys and KMS/HSM credentials | Forgery of signed agent traffic; key exfiltration |
| Directory and domain trust | Substituting keys or impersonating an agent |
| Verifier fail-closed decisions and reason codes | Origin authorization policy depends on accurate `Outcome` |
| Replay-cache atomicity | Replaying a captured valid request |
| Origin CPU, memory and egress capacity | Denial of service through parsing, fetching or large bodies |
| Release credentials (`NUGET_USER`, OIDC token, `GITHUB_TOKEN`) and package integrity | Publishing malicious or modified packages, or tampering with a GitHub Release |
| Published metadata (SBOM, attestations, checksums, release notes) | Consumer verification of what was built and where |

## 4. Adversaries and assumptions

**Adversaries**

- An unauthenticated network client sending arbitrary unsigned or malformed
  requests, headers and bodies.
- A malicious or compromised signed agent publishing hostile
  `Signature-Agent` URLs, directory responses, proofs or signatures.
- A network attacker between the verifier and a directory host.
- A malicious dependency, or a compromised CI actor/runner token.
- A compromised or leaked signing key (including a key that is validly
  published but used by an attacker).

**Assumptions**

- TLS protects traffic between agents, origins and directory hosts; the
  operating system trust store is not compromised.
- `AllowPrivateNetwork` stays `false` for untrusted input; if it is enabled,
  the operator accepts that SSRF filtering is disabled.
- Production deployments configure an explicit trust allowlist
  (`AllowedAgentIdentifiers`, `AllowedAgentHosts` and/or
  `AgentTrustValidator`). With no trust options every correctly signed agent
  is accepted as `Verified`; "verified" means the signature is valid, not
  that the agent is authorized.
- In the ASP.NET Core path, Kestrel's default request-header size limit
  (32 KiB total) bounds header input. Direct parser or verifier callers do
  not get that bound and must impose their own input-size limits until
  R9-FU1 is resolved.
- `RequireNonce` is opt-in (`false` by default); deployments that need replay
  protection for every agent enable it. Multi-instance deployments use a
  shared atomic `IWebBotAuthReplayCache`.
- The OS, .NET runtime/BCL and BouncyCastle cryptographic primitives are
  trusted; this model does not review their internals.

## 5. Trust boundaries

| Boundary | Entry points | Controls |
| --- | --- | --- |
| Network to origin | Kestrel request headers/body, middleware | Kestrel header limits, `MaxBufferedBodyBytes` (1 MiB), verifier parsing and policy |
| Library API | `SfParser`, `SignatureInput`, `HttpSignatureFields`, `WebBotAuthAgentUrls`, `JsonWebKeySet.Parse`, `WebBotAuthVerifier` | Documented exception taxonomy, validation, fail-closed outcomes; callers bound input size |
| Verifier to directory egress/DNS | `WebBotAuthDirectoryKeyResolver` | HTTPS only, network guard, redirect refusal, timeouts, byte/key caps, trust policy before fetch |
| Verifier to replay store | `IWebBotAuthReplayCache` | Atomic `TryUseAsync`, fail-closed on store error (`replay_cache_unavailable`) |
| Signer to KMS | `IWebBotAuthAsyncSigner`, `JwkWebBotAuthSigner` | Private material stays in the signer/KMS; public key only in output |
| CI to NuGet and GitHub attestation store | `release.yml` `publish` and `verify` jobs | Least-privilege job permissions, protected `release` environment, OIDC Trusted Publishing, SHA-pinned actions |
| Package to consumer | `.nupkg`/`.snupkg` on NuGet and GitHub Release | Package verification, SBOM, build provenance attestations, `SHA256SUMS.txt`; no NuGet author signing yet |

## 6. Threat table

| ID | Scenario | Mitigation (default / code) | Tests / evidence | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | Signature forgery or algorithm confusion (e.g. `hmac-sha256`, key/alg mismatch, `keyid` substitution) | `hmac-sha256` is rejected by the Web Bot Auth profile; declared `alg` must be supported, allowed by `AllowedAlgorithms` and compatible with the key; thumbprint/`keyid` binding enforced (`StrictDraft01` requires thumbprint `keyid`); optional `alg` is inferred only from the key; published test keys rejected by default (`RejectKnownTestKeys`) | `Rfc9421VectorTests`, `WebBotAuthDraftVectorTests`, `SigningAndVerifierPolicyTests` (`SignRequest_RejectsHmacAndInvalidInputs`, algorithm/coverage tests), `LiveCompatibilityTests`, `ParserPropertyTests` | Cryptographic primitives are BouncyCastle/BCL and out of scope; profile interoperability tolerances widen accepted syntax when `StrictDraft01` is false |
| T2 | Directory poisoning, key substitution or proof omission | HTTPS only with well-known path binding; trust policy evaluated before fetch; network guard blocks non-public addresses; redirects not followed; bounded response (256 KiB after decompression) and `MaxKeys` (100); Appendix B proof policies (`ValidatePresent` default, `RequireProofForUse` opt-in, `Ignore`); `StrictDraft01` strictness; ambiguous accepted `kid` values and proofs over skipped keys fail closed; unsupported valid entries are skipped without weakening proof checks | `DirectoryResolverTests`, `DirectoryResilienceTests`, `DirectoryKeySetParsingTests`, `LiveCompatibilityTests` (legacy proof variants), `WebBotAuthDraftVectorTests` (`E23_*`) | With default `ValidatePresent`, keys without a directory proof remain usable and trust rests on TLS/domain possession; cache max-age (24 h default) delays key removal; operator must enable `RequireProofForUse` for proof-only policy |
| T3 | Replay of a captured valid signature | Nonce consumed atomically only after signature and policy checks succeed; invalid signatures never consume nonces; `created`/`expires`, lifetime (24 h default) and clock skew (60 s default) enforced; `EnableReplayProtection` true; `RequireNonce` available for strict policy; replay store errors fail closed (`replay_cache_unavailable`) | `SigningAndVerifierPolicyTests` (`Verify_ReplayProtection_ConsumesValidNoncesAtomically_AndIgnoresInvalidAttempts`, `ReplayCache_EvictsExpiredEntriesAndEnforcesMaxCapacity`) | Default `RequireNonce` is false, so a valid signature without a nonce can be replayed within its lifetime; default cache is in-process, so multi-instance deployments need a shared store; cache capacity eviction is bounded by design |
| T4 | SSRF or DNS rebinding through `Signature-Agent` | Default block list covers loopback, private, link-local, CGNAT, multicast, reserved and transition addresses for literal IPs and DNS answers resolved through `ConnectCallback`; redirects refused; `AllowPrivateNetwork` defaults to `false`; URL rejects non-HTTPS, userinfo and fragments; trust policy runs before any fetch | `NetworkGuard_BlocksNonPublicRanges`, `Resolve_BlockedLiteralAddresses_FailWithoutNetworkAccess`, `Resolve_Redirects_AreNotFollowed`, `CoreHelpersTests.AgentUrls_*` | Enabling `AllowPrivateNetwork` removes address filtering; a custom `HttpMessageHandler` passed to the resolver bypasses the guard (intended for trusted tests); egress firewalls are still recommended |
| T5 | CPU/memory exhaustion through headers, directory responses or bodies | Kestrel header limit (32 KiB total in ASP.NET path); middleware body buffer cap `MaxBufferedBodyBytes` (1 MiB); directory timeout, concurrency, connection, byte and key limits; `MaxSignaturesPerMessage` (16 default) bounds work after parsing; parser property and timing tests expose the list-backed `SfDictionary`/`SfParameters` quadratic behavior | `ParserPropertyTests`, `ParserPerformanceTests` (32 KiB dictionary/parameter median ≤ 2000 ms), `DirectoryResolverTests` / `DirectoryResilienceTests`, `HttpClientAndAspNetCoreTests.Middleware_*`, `Verify_EnforcesHeaderSyntaxAndSignatureCountLimits` | **R9-FU1:** parser storage is O(n²) in member/parameter count and `MaxSignaturesPerMessage` is checked only after parsing; direct API callers have no built-in input cap and must bound untrusted input until a future release's data-structure fix/caps (1.2.0 is the licensing-model release with no API or behavior changes); large bodies up to 1 MiB are buffered when policy requires body signatures |
| T6 | Key compromise, rotation or revocation latency | Proof lifetimes bound directory proof use; positive cache bounded by `MaxCacheDuration`; negative cache bounded to 60 s (max 5 min); `RequireProofForUse` fails closed for unproven/expired proofs; operators can shorten cache lifetimes | `DirectoryResolverTests`, `LiveCompatibilityTests`, `WebBotAuthDraftVectorTests` (`E23_DirectorySignature_RejectsTamperedBodyAndFutureCreated`) | Not protected against a leaked or compromised private key until directory/cache/policy stop trusting it; default 24 h max cache delays revocation; key-rotation/revocation improvements are tracked separately (roadmap R2) |
| T7 | Spoofing or treating "valid" as "trusted" | `Outcome` keeps `Verified`, `Invalid`, `Unverified` and `NotSigned` distinct; optional allowlists and custom validator checked before key resolution; test keys rejected; agent must cover its own `Signature-Agent` member; chained signatures must cover `signature-input` and inner components | `EnterpriseFeaturesTests` (allowlist/subdomain/lookalike/deny-all tests), `SigningAndVerifierPolicyTests` (`Verify_EnforcesAlgorithmCoverageAndSignatureAgentRules`, multi-signature aggregation), `SignatureChainTests` | Default trust options are `null` (no allowlist); origin must configure trust policy in production; deployed legacy `Signature-Agent` and operator `kid` forms are accepted unless `StrictDraft01`/`AcceptLegacySignatureAgentString` are tightened |
| T8 | Middleware fail-open misconfiguration | Middleware policy default is `PassThrough` (never silently claims verification); operators choose `RequireVerified` or handle every outcome; rejection status defaults to 403; buffered body cap 1 MiB; DI helpers and signed well-known directory endpoint are bounded; guide 10 checklist documents required settings | `HttpClientAndAspNetCoreTests` (`Middleware_HandlesPassThroughRejectionsCustomCallbackOversizedBodyAndDiExtensions`, directory endpoint end-to-end), guide 10 hardening checklist | `PassThrough` is intentionally non-enforcing; an application that forgets to configure `RequireVerified` or inspect outcomes does not reject unsigned or invalid requests |
| T9 | Fetch storms, slowloris or worker exhaustion | `RequestTimeout` 5 s (range 100 ms–2 min), `MaxConcurrentFetches` 8, `MaxConnectionsPerServer` 4, request coalescing, positive cache 5 min default, negative cache 60 s default with 5 min cap, bounded response read and timeouts | `DirectoryResolverTests` (cache, negative cache, stale-on-error, coalescing), `Resolve_ConcurrentCallers_ShareOneFetch_AndCancellationDoesNotPoisonWaiters`, `DirectoryResilienceTests` | An attacker controlling many distinct allowed hosts can trigger one bounded fetch per host; origin egress restriction and rate limiting remain operator controls |
| T10 | Release supply chain: compromised dependency, CI actor or tampered artifacts | `release.yml` uses three least-privilege jobs: `verify` (`contents: read`, `id-token: write`, `attestations: write`, no environment), `publish` (`contents: read`, `id-token: write`, `attestations: read`, `environment: release`, no attestations write), `release` (`contents: write` only); all `uses:` in `release.yml` are pinned to commit SHAs with version comments; `persist-credentials: false`; NuGet Trusted Publishing short-lived key; `verify-packages.ps1`, `check-vulnerabilities.py`, `verify-sbom.py`; provenance attestations for 3 `.nupkg` + 3 `.snupkg` verified in `verify` and gated in `publish` before NuGet login; tags must match `VersionPrefix` and a non-empty `CHANGELOG.md` section; Release assets include packages, SBOM and `SHA256SUMS.txt`; reruns are idempotent | `release.yml`, `dotnet-tools.json` (`CycloneDX` 6.3.2), `scripts/verify-sbom.py`, `scripts/changelog-notes.py`, `scripts/verify-packages.ps1`, `scripts/check-vulnerabilities.py` | Build is not hermetic: no NuGet lock files, restore pulls from nuget.org, `CycloneDX` tool is pinned by version only, and `ci.yml`/`codeql.yml`/`pages.yml` still use major tags until a follow-up commit; no NuGet author package signing; provenance proves the GitHub Actions build workflow/commit, not code correctness or absence of malicious code; trust in GitHub, NuGet and the runner image remains |

## 7. Secure defaults

| Component | Default | Where documented | Code / tests |
| --- | --- | --- | --- |
| Verifier | `AllowedClockSkew` 60 s; `MaxSignatureLifetime` 24 h; `RejectKnownTestKeys` true; `EnableReplayProtection` true; `ValidateContentDigest` true; `MaxSignaturesPerMessage` 16; `RequireNonce` false (opt-in); `StrictDraft01` false; trust options `null` (configure in production) | Guide 10 "Verification" defaults | `WebBotAuthVerification.cs`, `WebBotAuthVerifier.cs`, `SigningAndVerifierPolicyTests` |
| Directory resolver | `RequestTimeout` 5 s; `MaxResponseBytes` 256 KiB; `MaxKeys` 100; `MaxConcurrentFetches` 8; `MaxConnectionsPerServer` 4; `DefaultCacheDuration` 5 min; `MaxCacheDuration` 24 h; `NegativeCacheDuration` 60 s; `AllowPrivateNetwork` false; `SignaturePolicy` `ValidatePresent`; `RejectKnownTestKeys` true | Guide 10 "Directory resolver" defaults | `WebBotAuthDirectoryKeyResolver.cs`, `WebBotAuthNetworkGuard.cs`, `DirectoryResolverTests`, `DirectoryResilienceTests` |
| Middleware | `Policy` `PassThrough`; `RejectionStatusCode` 403; `MaxBufferedBodyBytes` 1 MiB; verification defaults as above | Guide 10 "Middleware" defaults | `WebBotAuthMiddleware.cs`, `HttpClientAndAspNetCoreTests` |
| Signer | Label `sig1`; 5 min lifetime; 128-bit nonce generated; `alg` included; query parameters covered; `Content-Digest` SHA-256 for bodies; no empty-body digest unless enabled | Guide 10 "Signer defaults" | `WebBotAuthSigning.cs`, `SigningAndVerifierPolicyTests` |
| Release workflow | SHA-pinned actions, per-job least privilege, protected `release` environment on `publish` only, attestation gate before push, CHANGELOG section check on tag refs | `docs/RELEASING.md`, this document | `.github/workflows/release.yml`, actionlint |

## 8. Supply chain: SBOM and build provenance

**Software inventory (SBOM).** The `verify` job restores the pinned
`CycloneDX` .NET tool from `dotnet-tools.json` (version 6.3.2, fetched from
nuget.org at CI time and pinned by version only), generates CycloneDX 1.6
JSON from the restored dependency graph (`src/WebBotAuth/WebBotAuth.csproj`,
`--disable-package-restore`, `--exclude-dev`), and validates it with `scripts/verify-sbom.py`
before generating attestations. The SBOM covers runtime third-party NuGet
packages for the shared package closure — currently
`BouncyCastle.Cryptography` 2.7.0 — and is checked against every nuspec
dependency. It does not cover build/test packages, the .NET shared framework,
the tool itself, source files or vendored code, and it is not embedded in the
`.nupkg` files. It is generated at `artifacts/sbom/webbotauth-<version>.cdx.json`,
uploaded as the `sbom` workflow artifact and attached to the GitHub Release as
the flat basename `webbotauth-<version>.cdx.json`; `SHA256SUMS.txt` lists the
flat release asset names so `sha256sum -c SHA256SUMS.txt` passes in a
directory of downloaded release assets.

**Build provenance attestation.** `actions/attest-build-provenance` creates a
SLSA provenance v1 attestation for each `.nupkg` and `.snupkg` using the
`verify` job's OIDC token. The attestation is stored in the repository's
GitHub attestation store (not inside the package and not visible on
nuget.org). It records the subject digest and the workflow/commit that built
the file. This is a GitHub Actions build provenance attestation
(SLSA Build L2-equivalent), not a higher-level SLSA claim and not a
bit-for-bit rebuild guarantee. `verify` self-verifies; `publish` verifies the downloaded bytes
before `NuGet/login` so unattested bytes are never pushed.

Consumer verification:

```bash
gh attestation verify WebBotAuth.1.2.0.nupkg \
  --repo ald3nte/WebBotAuth \
  --signer-workflow ald3nte/WebBotAuth/.github/workflows/release.yml
```

What the attestation does not prove: that the source code is free of
vulnerabilities, that dependencies are benign, or that the package was built
on an isolated/trusted runner outside GitHub's hosted service. NuGet author
package signing is not configured; a decision on it remains an open item.

**Storage map**

| Location | Contents |
| --- | --- |
| GitHub Release assets | `WebBotAuth*.nupkg`, `*.snupkg`, `webbotauth-<version>.cdx.json`, `SHA256SUMS.txt` (flat basenames; `SHA256SUMS.txt` lists the same flat names) |
| GitHub attestation store (repository-scoped) | Build provenance attestations for the 6 package files |
| Actions artifacts (7 days) | `packages` (6 files), `sbom` (1 JSON) |
| NuGet.org | 6 package files only (no SBOM or attestation visible on nuget.org) |

## 9. Explicit non-goals

- Unsigned traffic and bot detection or good-bot scoring; a valid signature
  does not mean an agent is authorized or welcome.
- Confidentiality of signed requests or headers; use TLS.
- Protecting against a compromised signer host, compromised origin or leaked
  private key.
- Preventing replay of signatures without a nonce when `RequireNonce` is
  disabled.
- Acting as a WAF, CAPTCHA, IP reputation system or rate limiter.
- Reviewing the internals of BouncyCastle or the .NET base class library.
- Security certifications, compliance attestations or independent review
  claims beyond what is explicitly published.

## 10. Open items

| ID | Item | Priority / target | Status |
| --- | --- | --- | --- |
| R9-FU1 | Replace list-backed linear `SfDictionary`/`SfParameters` lookups (or add bounded caps) to remove parser O(n²) behavior and define direct-API input limits; coordinate with R8 input hardening; timing tests become the regression guard | P1, future release | Open |
| R9-FU2 | Optional nightly property/fuzzing harnesses over the public parsers, URL/JWKS parsing, `ContentDigest` and verifier with documented exception taxonomy and persisted corpus | P2 | Open |
| R9-FU3 | Independent protocol/verifier security review after scope freeze; not a cryptographic certification | P2, budget and demand gated | Open |
| — | Pin actions in `ci.yml`, `codeql.yml` and `pages.yml` to commit SHAs (follow-up to `release.yml`) | Follow-up | Open |
| — | Evaluate NuGet lock files / locked restore for hermeticity; evaluate NuGet author package signing | Follow-up | Open |
