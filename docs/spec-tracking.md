# IETF Web Bot Auth specification tracking

This document is the public conformance and change-tracking map for the
Web Bot Auth Internet-Draft implemented by this repository. It records what
the library implements, where it deliberately tolerates deployed deviations,
which test vectors are covered, and how future draft revisions are triaged.

**Tracked draft:** [`draft-ietf-webbotauth-httpsig-protocol-01`](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/01/) —
*HTTP Message Signatures for automated traffic* — Thibault Meunier
(Cloudflare) and Sandor Major (Google), published **2026-10-29**, expires
**2027-05-02**. Source and issue tracker:
[`webbotauth/draft-ietf-webbotauth-httpsig-protocol`](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol).

**Last verified:** 2026-12-28. Refresh this document at least monthly, even
when nothing has changed, and record the new verification date.

The library targets draft-01 only. There is no `WebBotAuthSpecVersion`,
`Draft02` mode, speculative enum or draft-02 wire format. Documentation and
robustness work here does not pre-commit a future draft mode. The
`StrictDraft01` option is a boolean that disables the tolerances listed below;
it does **not** restore draft-01-only syntax overall (see
[Tolerances and deviations](#tolerances-and-deviations)). Guide 10 contains
the defaults tables and guide 00 contains the live-provider table; they are
not duplicated here.

Attribution: test vectors in `WebBotAuthDraftVectorTests` and
`Rfc9421VectorTests` are derived from the cited IETF drafts and RFCs under
their respective IETF Trust / RFC Editor terms. Draft code components are
provided under the Revised BSD License described in the draft's Copyright
Notice.

## Conformance matrix

Status vocabulary: **Conformant** (implements the requirement), **Tolerant**
(accepts non-conformant input in default mode; named in the tolerance table),
**N/A** (requirement does not apply because the library has no corresponding
feature or enforcement boundary; reason given), **Gap** (known missing
behaviour).

| ID/section | MUST/SHOULD (short quote/paraphrase) | Status | Implementation anchor | Test anchor | Notes |
| --- | --- | --- | --- | --- | --- |
| §4.1 | Verifiers MUST NOT attach policy to an unresolved `Signature-Agent` URL. | Conformant | `WebBotAuthVerifier` | `EnterpriseFeaturesTests.Verify_AllowedAgentIdentifiers_BlocksUntrustedAgentsBeforeNetworkFetch` | Trust checks run before fetch; a signature is only `Verified` after a resolved key verifies it. |
| §4.3 | A signed request MUST carry `Signature-Agent`. | Conformant | `SignatureAgentHeader.TryGetAgent`, `WebBotAuthVerifier` | `SigningAndVerifierPolicyTests.Verify_EnforcesAlgorithmCoverageAndSignatureAgentRules` | Missing or malformed header yields `invalid_signature_agent`. |
| §4.4 | A verifier MUST NOT attribute a request to a `Signature-Agent` URL unless it made the URL-to-key association. | Conformant | `WebBotAuthVerifier`, `WebBotAuthDirectoryKeyResolver` | `DirectoryResilienceTests.Resolver_MixedUnknownKtyDirectory_ResolvesAcceptedKeyAndCachesSkippedAsNotFound` | Association comes from the verifier's own fetch or a verified Appendix B proof; lookup is keyed by `(URL, keyid)`. |
| §4.4 | Where the same URL/key pair comes from multiple sources, the newer pair wins (including removed keys). | N/A | `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_ValidDirectoryWithoutKey_ReplacesCacheWithNotFound` | No ingestion API for redistributed key material. The resolver refreshes its own directly fetched directory and replaces the cached entry on any successful response. |
| §5.2 | Agents MUST cover at least one of `@authority` or `@target-uri`. | Conformant | `WebBotAuthSigner`, `WebBotAuthVerifier` | `SigningAndVerifierPolicyTests.Verify_EnforcesAlgorithmCoverageAndSignatureAgentRules` | Signer covers `@authority` (and optionally `@target-uri`); verifier rejects missing coverage. |
| §5.2 | Agents MUST include `created` and `expires`; `expires` is RECOMMENDED to be at most 24 hours after `created`. | Conformant | `WebBotAuthVerifier`, `WebBotAuthSigningOptions`, `WebBotAuthVerificationOptions` | `SigningAndVerifierPolicyTests.Verify_EnforcesRequiredParametersTimestampsAndSkewBoundaries` | Default signer lifetime is 5 minutes; verifier `MaxSignatureLifetime` defaults to 24 hours. |
| §5.2 | `keyid` MUST be a base64url JWK SHA-256 thumbprint (RSA, EC, Ed25519). | Tolerant | `WebBotAuthVerifier`, `JwkThumbprint` | `LiveCompatibilityTests.Verifier_AcceptsShortKeyIdMatchingKeyKid_AndStrictModeRejectsIt`, `SigningAndVerifierPolicyTests.SignRequest_RejectsKeyIdThatDiffersFromSigningKeyThumbprint` | Signer always emits the thumbprint; default verifier accepts operator labels; `StrictDraft01` requires a thumbprint. |
| §5.2 | `tag` MUST be `web-bot-auth`. | Conformant | `WebBotAuthVerifier`, `WebBotAuthConstants` | `SigningAndVerifierPolicyTests.Verify_EnforcesRequiredParametersTimestampsAndSkewBoundaries` | Wrong or missing tag is rejected. |
| §5.2 | Agents SHOULD also cover `@method`, `@path`, `@target-uri` and `@query-param`. | Conformant | `WebBotAuthSigner`, `WebBotAuthSigningOptions` | `HttpClientAndAspNetCoreTests.SigningHandler_SignsGetAndPostRequests_AndVerifiesEndToEnd` | Signer covers method, path and (by default) query parameters; `CoverTargetUri` is opt-in. |
| §5.2 | An agent that needs body integrity MUST send and cover `Content-Digest`. | Conformant | `WebBotAuthSigner`, `ContentDigest.TryValidate`, `WebBotAuthVerifier` | `SigningAndVerifierPolicyTests.Verify_DetectsAnyTamperingOfCoveredRequestParts` | Signer computes the SHA-256 digest for bodies; verifier validates a covered digest. |
| §5.2.1 | `Signature-Agent` member values MUST be String Items containing an absolute URI with an `https` scheme. | Conformant | `SignatureAgentHeader.TryGetAgent`, `WebBotAuthAgentUrls.TryCreate` | `CoreHelpersTests.AgentUrls_RejectUnsupportedForms` | Non-HTTPS and malformed URIs are rejected; origin-only canonicalization is a documented tolerance. |
| §5.2.1 | Dictionary members MUST NOT carry parameters; a verifier MUST ignore a member that carries parameters. | Conformant | `SignatureAgentHeader.TryGetAgent` | `SigningAndVerifierPolicyTests.Verify_EnforcesAlgorithmCoverageAndSignatureAgentRules` | Parameterized member is ignored rather than accepted. |
| §5.2.1 | Signers MUST send the Dictionary form; a verifier MAY accept the legacy bare String form. | Conformant | `WebBotAuthSigner`, `SignatureAgentHeader.TryGetAgent` | `LiveCompatibilityTests.SignatureAgentHeader_CanonicalizesLegacyOriginBareString`, `WebBotAuthDraftVectorTests.E12_RsaPssLegacyStringSignatureAgent_Verifies` | Signer emits the Dictionary form. Legacy acceptance is on by default and disabled by `AcceptLegacySignatureAgentString = false`. |
| §5.2.1 | A signed request MUST cover its labelled `Signature-Agent` member. | Conformant | `WebBotAuthVerifier` | `SigningAndVerifierPolicyTests.Verify_EnforcesAlgorithmCoverageAndSignatureAgentRules` | Missing member or missing coverage is rejected; legacy String binds to the signature label. |
| §5.2.2 | Each signer MUST provide a `Signature-Agent` member for its label; a verifier MUST NOT attribute a signature to an uncovered member. | Conformant | `WebBotAuthVerifier` | `SigningAndVerifierPolicyTests.Verify_MultiSignatureAndChainedSignatures_AggregateOutcomesCorrectly` | Each signature is attributed only through its own label. |
| §5.2.2 | A signer covering `"signature";key=X` MUST also cover `"signature-input";key=X` and every component identifier it lists. | Conformant | `WebBotAuthSigner`, `WebBotAuthVerifier` | `SignatureChainTests.SignerAndVerifier_SupportConformingChainedSignatures`, `SignatureChainTests.Verifier_RejectsChainedSignatureWithoutRequiredInnerCoverage` | Signer expands the required components; verifier enforces the chain rule. |
| §5.2.2 | A signer that cannot cover those inner components MUST NOT cover the inner signature member. | Conformant | `WebBotAuthSigner` | `SignatureChainTests.SignerAndVerifier_SupportConformingChainedSignatures` | Signer expands from the message it can actually cover. |
| §5.2.2 | Verifiers MUST validate each signature independently against its own covered components and key. | Conformant | `WebBotAuthVerifier` | `SigningAndVerifierPolicyTests.Verify_MultiSignatureAndChainedSignatures_AggregateOutcomesCorrectly` | Per-label validation and outcome aggregation. |
| §5.2.3 | No additional nonce requirements; replay protection follows RFC 9421. | Conformant | `WebBotAuthSigner`, `WebBotAuthVerifier`, `IWebBotAuthReplayCache` | `SigningAndVerifierPolicyTests.Verify_ReplayProtection_ConsumesValidNoncesAtomically_AndIgnoresInvalidAttempts` | Nonce is generated by default and optional for verification; `RequireNonce` is opt-in. |
| §5.2.4 | Agents MAY cover additional headers; origins MAY ignore them. | Conformant | `WebBotAuthSigningOptions` | `SigningAndVerifierPolicyTests.SignRequest_AndVerify_RoundTripsAllAllowedAlgorithms` | `AdditionalComponents` covers extra headers. |
| §5.2.5 | An agent SHOULD send a request with the generated signature. | Conformant | `WebBotAuthSigner`, `WebBotAuthSigningHandler` | `HttpClientAndAspNetCoreTests.SigningHandler_SignsGetAndPostRequests_AndVerifiesEndToEnd` | Signing handler signs requests selected by its predicate. |
| §5.3 | An origin SHOULD request a signature with `Accept-Signature`; an agent that signs in response MUST satisfy §5.2. | Conformant | `WebBotAuthMiddlewareOptions.AcceptSignature` | `HttpClientAndAspNetCoreTests.Middleware_HandlesPassThroughRejectionsCustomCallbackOversizedBodyAndDiExtensions` | Default 403 response advertises the draft-01 parameters; signer output satisfies §5.2. |
| §5.3 | Signature requests MUST be consistent with §5.2; agents MAY ignore requests outside their signing policy. | Conformant | `WebBotAuthMiddlewareOptions`, `WebBotAuthSigningHandlerOptions` | `HttpClientAndAspNetCoreTests.SigningHandler_SupportsShouldSignPredicateEmptyDigestAndChainedHandlers` | Handler exposes a `ShouldSign` predicate; default request advertises §5.2 profile parameters. |
| §5.3 | An origin SHOULD include `Accept-Signature` when refusing a request and SHOULD NOT expect signatures it never requests without a private arrangement. | Conformant | `WebBotAuthMiddlewareOptions.AcceptSignature`, `WebBotAuthMiddlewareOptions.RejectionStatusCode` | `HttpClientAndAspNetCoreTests.Middleware_HandlesPassThroughRejectionsCustomCallbackOversizedBodyAndDiExtensions` | `RequireVerified` rejects with 403 and `Accept-Signature` by default. |
| §5.4 | Key lookup MUST be keyed on the `(URL, key)` pair, not on the key alone. | Conformant | `WebBotAuthDirectoryKeyResolver`, `WebBotAuthVerifier` | `DirectoryResolverTests.Resolve_QueryIsPartOfFetchButNotIdentifierOrCacheKey` | Cache and lookup are scoped to the normalized agent identifier; no global key index. |
| §5.5 | The fetched resource MUST return 200; verifiers MUST treat all other status codes as discovery failures and MUST NOT follow redirects. | Conformant | `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_Redirects_AreNotFollowed`, `DirectoryResolverTests.Resolve_FailedFirstFetch_IsNegativeCached_AndHonorsRetryAfterWithinFiveMinuteCap` | Non-200 responses fail; redirects are refused. |
| §5.5 | The resolved URL is the identifier with any query discarded; the fetch uses the member value as sent. | Conformant | `WebBotAuthAgentUrls.TryCreate`, `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_QueryIsPartOfFetchButNotIdentifierOrCacheKey` | Query is kept for the GET but dropped from identifier and cache key. |
| §5.5 | Identifiers are compared after RFC 3986 normalization. | Conformant | `WebBotAuthAgentUrls.TryCreate` | `CoreHelpersTests.AgentUrls_Normalize` | Normalization plus the documented origin-only tolerance. |
| §5.5 | At the well-known URI a JWK `kid`, when present, MUST equal the thumbprint. | Tolerant | `WebBotAuthDirectoryKeyResolver` | `LiveCompatibilityTests.Resolver_WellKnownShortKid_WorksByDefaultAndStrictModeRejectsIt`, `DirectoryResolverTests.Resolve_WellKnownDirectory_AcceptsOperatorKidLabels_AndStrictModeRequiresThumbprint` | Default accepts operator labels in well-known directories; `StrictDraft01` enforces thumbprint equality. |
| §5.5 | At other URLs `kid` is an operator label; the verifier computes thumbprints when `keyid` does not match `kid`. | Conformant | `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_NonWellKnownDirectory_MatchesKidOrThumbprint` | Thumbprint match first, unique exact `kid` fallback. |
| §5.5.1 | The resource MUST be a JWKS per RFC 7517 §5; verifiers SHOULD validate the directory format and reject malformed entries. | Tolerant | `JsonWebKeySet.ParseForDirectory`, `WebBotAuthDirectoryKeyResolver` | `DirectoryKeySetParsingTests.ParseForDirectory_SkipsUnknownKtyAndKeepsValidEd25519`, `DirectoryResolverTests.Resolve_RejectsMalformedDirectories` | Structurally valid unsupported `kty`/`crv` and non-signing `use` entries are skipped; `oct` and malformed known key types still fail closed. |
| §5.5.1 | JWK `alg` follows RFC 7517 §4.4; the signature `alg` parameter follows the IANA HTTP Signature Algorithms registry. | Conformant | `JsonWebKey`, `HttpSignatureAlgorithms.TryParseName` | `SigningAndVerifierPolicyTests.Verify_EnforcesAlgorithmCoverageAndSignatureAgentRules` | `alg` members must be strings; unknown or profile-forbidden signature algorithms are rejected. |
| §5.5.1 | The directory MUST be served over HTTPS. | Conformant | `WebBotAuthAgentUrls.TryCreate`, `WebBotAuthDirectoryKeyResolver` | `CoreHelpersTests.AgentUrls_RejectUnsupportedForms`, `DirectoryResolverTests.Resolve_BlockedLiteralAddresses_FailWithoutNetworkAccess` | Agent/directory URLs require HTTPS; the network guard blocks non-public addresses. |
| §5.5.1 | A well-known directory MUST be served with media type `application/http-message-signatures-directory+json`. | Conformant | `WebBotAuthConstants.DirectoryMediaType`, `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_MediaTypeRules_DependOnWellKnownUri` | Other JSON media types are accepted only for non-well-known identifiers. |
| §5.5.2 | Directory operators SHOULD rotate keys by publishing old and new together before removing the old key. | Conformant | `WebBotAuthDirectoryEndpointOptions.SigningKeys` | `HttpClientAndAspNetCoreTests.DirectoryEndpoint_ServesSignedWellKnownJwks_VerifiedByDirectoryKeyResolver_AndMiddlewareEndToEnd` | Endpoint publishes 1–100 keys with one proof per key. |
| §5.5.2 | Verifiers SHOULD cache directory contents and refresh on expiration (Appendix C.4). | Conformant | `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_CachesUntilMaxAge_ThenRevalidatesWithIfNoneMatch` | Positive/negative caching, conditional GET and stale-on-error. |
| §5.5.3 | A verifier MUST NOT attribute a request to a URL from redistributed keys without a valid Appendix B proof whose `expires` has not passed. | N/A | `WebBotAuthDirectoryKeyResolver` | `LiveCompatibilityTests.Resolver_LegacyAuthorityReqProof_VerifiesWithRequireProofForUse` | No redistributed-key ingestion API exists; the resolver only consumes its own direct fetch. Proof verification and expiry checks are implemented when proofs are present. |
| §5.6 | Sessions must be bounded to the signature's `expires` and covered scope; session establishment is out of scope. | N/A | `WebBotAuthVerifier` | — | No session or credential ingestion API; verification is per request, with the optional replay cache for nonces. |
| §6.1 | Clients SHOULD use TLS; origins SHOULD refuse signature headers over an unsecured channel. | N/A | `WebBotAuthAgentUrls.TryCreate`, `WebBotAuthSigningOptions` | `CoreHelpersTests.AgentUrls_RejectUnsupportedForms` | Directory and `Signature-Agent` URLs require HTTPS. Refusing signatures on an origin's HTTP listener is a host/proxy TLS policy outside the library boundary. |
| §6.3 | Agents SHOULD remove a compromised key and publish a replacement immediately; origins should support rotation and monitor. | N/A | `WebBotAuthDirectoryEndpointOptions.SigningKeys`, `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_ValidDirectoryWithoutKey_ReplacesCacheWithNotFound` | Operational guidance; the library supports multi-key directories and bounded cache refresh, and guide 10 documents revocation latency. |
| §6.4 | Implementations MUST NOT use shared HMAC; clients SHOULD use unique asymmetric keys. | Conformant | `HttpSignatureAlgorithms`, `WebBotAuthSigner`, `WebBotAuthVerifier` | `SigningAndVerifierPolicyTests.SignRequest_RejectsHmacAndInvalidInputs` | `hmac-sha256` is parsed by the core but rejected by the Web Bot Auth signer, verifier and directory resolver. |
| §6.5 | Implementations SHOULD NOT reuse a signing key for different purposes. | N/A | `WebBotAuthDirectoryEndpointOptions.SigningKeys`, `WebBotAuthSigningOptions` | — | Operator key-management guidance; the library allows distinct keys and URLs per agent and does not enforce purpose metadata. |
| §6.6 | Proxies SHOULD NOT strip `Signature`/`Signature-Agent` headers or replay signatures against other proxies. | N/A | `WebBotAuthVerifier` | — | Reverse-proxy deployment guidance outside the library process boundary; see the reverse-proxy guide. |
| §6.6.1 | An intermediary MUST NOT alter the key of a covered `Signature-Agent` member it cannot recompute. | Conformant | `WebBotAuthVerifier`, `HttpSignatureBase` | `SigningAndVerifierPolicyTests.Verify_DetectsAnyTamperingOfCoveredRequestParts` | The member key is part of the signature base; altering it invalidates the signature. |
| §6.7 | Verifiers SHOULD reject responses exceeding a defined byte limit after content decoding. | Conformant | `WebBotAuthDirectoryOptions.MaxResponseBytes`, `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_ResponseSizeLimit_IsEnforcedForDeclaredLengthAndStreamingBodies` | Default is 256 KiB, checked for declared length and while streaming decoded content. |
| §6.7 | Verifiers SHOULD enforce a maximum key count. | Conformant | `WebBotAuthDirectoryOptions.MaxKeys`, `JsonWebKeySet.ParseForDirectory` | `DirectoryKeySetParsingTests.ParseForDirectory_MaxKeysCountsSkippedEntries` | `MaxKeys` bounds the raw `keys` array before any tolerant filtering. |
| §6.7 | Verifiers SHOULD apply a wall-clock timeout to directory fetches. | Conformant | `WebBotAuthDirectoryOptions.RequestTimeout`, `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Options_OutOfRange_AreRejected` | Default is 5 seconds; timeouts fail the fetch. |
| §6.7 | Verifiers SHOULD limit redirect depth. | Conformant | `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_Redirects_AreNotFollowed` | The resolver refuses all redirects, stricter than limiting depth. |
| §6.7 | Verifiers SHOULD prevent directory fetches to private, loopback and link-local address ranges. | Conformant | `WebBotAuthNetworkGuard`, `WebBotAuthDirectoryOptions.AllowPrivateNetwork` | `DirectoryResolverTests.Resolve_BlockedLiteralAddresses_FailWithoutNetworkAccess`, `DirectoryResolverTests.NetworkGuard_BlocksNonPublicRanges` | The guard also validates DNS answers through the connect callback. |
| §6.8 | Test keys MUST NOT be used in production; verifiers SHOULD reject known test keys in directories or out-of-band configuration. | Conformant | `KnownTestKeys`, `WebBotAuthVerificationOptions`, `WebBotAuthDirectoryOptions` | `WebBotAuthDraftVectorTests.E2X_Ed25519Vector_IsRejectedWhenTestKeysAreNotAllowed`, `WebBotAuthDraftVectorTests.E23_SignedDirectoryResponse_MatchesVectorAndResolvesVerifiedKey` | `RejectKnownTestKeys` defaults to `true` in the verifier, directory resolver and directory proofs. |
| §6.9 | Deployments MUST NOT treat a precomputed signature as a long-lived credential; agents SHOULD sign each request with bounded `created`/`expires`. | Conformant | `WebBotAuthSigningOptions.Lifetime`, `WebBotAuthVerificationOptions.MaxSignatureLifetime` | `SigningAndVerifierPolicyTests.Verify_EnforcesRequiredParametersTimestampsAndSkewBoundaries` | Default signing lifetime is 5 minutes; verification enforces maximum lifetime and replay protection. |
| §6.10 | On discovery failure a verifier MUST NOT attribute the request to the URL; it may verify only with a key held by other means under the thumbprint identifier. | Conformant | `WebBotAuthVerifier` | `DirectoryResilienceTests.Verifier_RequestForSkippedKey_IsUnverifiedKeyNotFound` | Failed or not-found resolution yields `Unverified` (`key_resolution_failed` / `key_not_found`). |
| §6.10 | A resolved directory without the key replaces the cached entry; a failed fetch MUST NOT evict the cached entry. | Conformant | `WebBotAuthDirectoryKeyResolver` | `DirectoryResolverTests.Resolve_ValidDirectoryWithoutKey_ReplacesCacheWithNotFound`, `DirectoryResolverTests.Resolve_ServesStaleCacheWhenRefreshFails` | `NotFound` replaces cache; fetch failure keeps stale data and uses negative caching. |
| §6.11 | Unsigned requests are outside the protocol; origins decide how to handle them and may request a signature per §5.3. | Conformant | `WebBotAuthVerifier`, `WebBotAuthMiddlewareOptions.Policy` | `SigningAndVerifierPolicyTests.Verify_EnforcesHeaderSyntaxAndSignatureCountLimits` | Unsigned requests return `NotSigned`; middleware defaults to `PassThrough` and `RequireVerified` returns 403 with `Accept-Signature`. |
| Appendix B.1 | Directory servers are RECOMMENDED to include one HTTP Message Signature per key, with each key providing one signature. | Conformant | `WebBotAuthDirectoryEndpoint`, `WebBotAuthDirectoryEndpointOptions.SigningKeys` | `HttpClientAndAspNetCoreTests.DirectoryEndpoint_ServesSignedWellKnownJwks_VerifiedByDirectoryKeyResolver_AndMiddlewareEndToEnd` | Endpoint emits one `binding` proof per published key. |
| Appendix B.1 | The directory server MUST cover `@authority` with the `req` flag and `content-digest`. | Conformant | `WebBotAuthDirectoryEndpoint`, `WebBotAuthDirectoryKeyResolver` | `HttpClientAndAspNetCoreTests.DirectoryEndpoint_ServesSignedWellKnownJwks_VerifiedByDirectoryKeyResolver_AndMiddlewareEndToEnd` | Publisher emits the strict draft-01 coverage; verifier accepts legacy shapes by default as listed in the tolerance table. |
| Appendix B.1 | The directory server MUST include `created` and `expires` signature parameters. | Conformant | `WebBotAuthDirectoryEndpoint`, `WebBotAuthDirectoryKeyResolver` | `WebBotAuthDraftVectorTests.E23_DirectorySignature_RejectsTamperedBodyAndFutureCreated` | Publisher emits both; verifier rejects future `created` and expired windows. |
| Appendix B.1 | Directory proof `keyid` MUST be a base64url JWK SHA-256 thumbprint. | Tolerant | `WebBotAuthDirectoryKeyResolver` | `LiveCompatibilityTests.Resolver_ShortKidProof_VerifiesByKeyLabelAndStrictModeRejectsLegacyCoverage` | Publisher emits thumbprint; default verifier also matches operator `kid` in proofs; `StrictDraft01` requires thumbprint. |
| Appendix B.1 | Directory proof `tag` MUST be `http-message-signatures-directory`. | Conformant | `WebBotAuthConstants`, `WebBotAuthDirectoryKeyResolver` | `WebBotAuthDraftVectorTests.E23_SignedDirectoryResponse_MatchesVectorAndResolvesVerifiedKey` | Other tags are ignored as non-proof signatures. |
| Appendix B.1 | A verifier using a proof MUST validate it with the directory-provided key and validate `Content-Digest` against the response body; failure invalidates the proof. | Conformant | `WebBotAuthDirectoryKeyResolver`, `ContentDigest.TryValidate` | `WebBotAuthDraftVectorTests.E23_DirectorySignature_RejectsTamperedBodyAndFutureCreated` | Both signature and digest are checked; invalid proof fails the directory fetch. |
| Appendix B.1 | A verifier MAY use a key obtained by resolving the directory itself whether or not it has a valid proof. | Conformant | `WebBotAuthDirectoryOptions.SignaturePolicy`, `WebBotAuthDirectoryKeyResolver` | `WebBotAuthDraftVectorTests.E23_DirectorySignature_RejectedWhenPolicyRequiresProof` | `ValidatePresent` default; `RequireProofForUse` opt-in; `Ignore` is an explicit escape hatch. |
| Appendix B.1 | A verifier MUST reject a directory response signature whose `created` is in the future. | Conformant | `WebBotAuthDirectoryKeyResolver` | `WebBotAuthDraftVectorTests.E23_DirectorySignature_RejectsTamperedBodyAndFutureCreated` | Future `created` fails the proof. |

## Tolerances and deviations

These are the deliberate default tolerances. Each is a candidate to revisit
only when the exit criterion is met: 60 days consecutively without a provider
requiring the tolerance in the compatibility probe (ProviderCheck). The exit
criterion for every entry below is that 60-day confirmation, except
unknown-key skipping, whose exit criterion is recorded separately.

| Tolerance | Code anchor | Providers served | Disabled by | Exit criterion |
| --- | --- | --- | --- | --- |
| Origin-only `Signature-Agent` canonicalization (`https://host` -> `https://host/.well-known/http-message-signatures-directory`) | `WebBotAuthAgentUrls.TryCreate` | Live providers sending origin-only values such as ChatGPT/OpenAI and Google-Agent (see guide 00) | **none** — not disabled by `StrictDraft01` in 1.x (changing it would be a behavior change and is documented, not silently altered) | 60 days consecutively without a provider requiring it in the compatibility probe (ProviderCheck) |
| Legacy bare String `Signature-Agent` (for example `"https://chatgpt.com"`) | `SignatureAgentHeader.TryGetAgent` | Deployed legacy clients and Appendix E.1.2 compatibility (see guide 00) | `WebBotAuthVerificationOptions.AcceptLegacySignatureAgentString = false` (default `true`); not disabled by `StrictDraft01` | 60 days consecutively without a provider requiring it in the compatibility probe (ProviderCheck); the spec keeps this form MAY-acceptable |
| Relaxed directory-proof coverage and base: `@authority` or `@target-uri`, legacy `@authority;req` without `content-digest`, request-style proof base | `WebBotAuthDirectoryKeyResolver` | Legacy directory proofs from live providers such as Meta, DuckDuckGo, Exa, Google, Fossick, Muse, You.com and Browserbase (see guide 00) | `WebBotAuthDirectoryOptions.StrictDraft01 = true` (strict branch requires `@authority;req` + `content-digest`, thumbprint `keyid` and the response base) | 60 days consecutively without a provider requiring legacy proof shapes in the compatibility probe (ProviderCheck) |
| Operator/short `kid` in well-known directories, proof `keyid` matching an operator `kid`, and verifier keyid-vs-`kid` fallback | `WebBotAuthDirectoryKeyResolver`, `WebBotAuthVerifier` | Google-Agent and other operators using short or operator-assigned labels (see guide 00) | `WebBotAuthDirectoryOptions.StrictDraft01 = true` on the directory resolver and/or `WebBotAuthVerificationOptions.StrictDraft01 = true` on the verifier | 60 days consecutively without a provider requiring operator labels in the compatibility probe (ProviderCheck) |
| Unknown JWK `kty`/`crv` and non-signing `use` entries skipped in directories | `JsonWebKeySet.ParseForDirectory`, `WebBotAuthDirectoryKeyResolver` | Hybrid directories that advertise unsupported keys beside signing keys (for example Ed25519 with ML-DSA-44 `AKP` or P-521/X25519); no current live provider in guide 00 requires it, the WG demo advertises Ed25519 + ML-DSA-44 | **none** — always enabled for the directory resolver only; public `JsonWebKeySet.Parse` stays strict, and `oct`, malformed known key types, raw `MaxKeys` overflow, ambiguous accepted `kid` and proofs referencing only skipped keys still fail closed | No planned removal; re-evaluate if the WG forbids unknown entries and the compatibility probe (ProviderCheck) reports no provider needing it for 60 days consecutively |

`StrictDraft01` does **not** restore draft-01-only syntax overall: it does not
disable origin-only canonicalization, and legacy bare String acceptance is
controlled separately by `AcceptLegacySignatureAgentString`. See
[guide 10](guides/10-security-model-and-compatibility.md) for the complete
defaults tables and [guide 00](guides/00-start-here.md#live-provider-compatibility-built-in)
for live-provider details.

## Appendix E test vectors

The draft vectors run with a fixed `ManualTimeProvider(1735689600)`,
`MaxSignatureLifetime = null` and `RejectKnownTestKeys = false`, except for
the explicit test-key rejection fact. E.1.1 also asserts that replaying the
same request is rejected as `ReplayDetected`.

| Vector | Draft section | Test anchor | Notes |
| --- | --- | --- | --- |
| RSASSA-PSS with `Signature-Agent` present | E.1.1 | `WebBotAuthDraftVectorTests.E11_RsaPssDictionarySignatureAgent_Verifies` | Verifies fields, agent identifier and replay rejection. |
| RSASSA-PSS with legacy bare String `Signature-Agent` | E.1.2 | `WebBotAuthDraftVectorTests.E12_RsaPssLegacyStringSignatureAgent_Verifies` | Also verifies rejection when `AcceptLegacySignatureAgentString = false`. |
| Ed25519 with `Signature-Agent` present | E.2.1 | `WebBotAuthDraftVectorTests.E21_Ed25519DictionarySignatureAgent_Verifies` | Includes algorithm and thumbprint `keyid` assertions. |
| Ed25519 with legacy bare String `Signature-Agent` | E.2.2 | `WebBotAuthDraftVectorTests.E22_Ed25519LegacyStringSignatureAgent_Verifies` | Legacy String bound to signature label. |
| Signed directory response | E.2.3 | `WebBotAuthDraftVectorTests.E23_SignedDirectoryResponse_MatchesVectorAndResolvesVerifiedKey`, `WebBotAuthDraftVectorTests.E23_DirectorySignature_RejectsTamperedBodyAndFutureCreated`, `WebBotAuthDraftVectorTests.E23_DirectorySignature_RejectedWhenPolicyRequiresProof` | Digest, proof signature, future `created`, tampered body and policy cases. |
| Test-key rejection | §6.8 | `WebBotAuthDraftVectorTests.E2X_Ed25519Vector_IsRejectedWhenTestKeysAreNotAllowed` | Runs with `RejectKnownTestKeys = true`. |

RFC 9421 Appendix B.2.1–B.2.6 vectors are covered by `Rfc9421VectorTests`
(including `Rfc9421VectorTests.B21_MinimalRsaPssSignature_Verifies`,
`Rfc9421VectorTests.B22_SelectiveCoveredComponents_Verifies`,
`Rfc9421VectorTests.B23_FullCoverageRsaPss_Verifies`,
`Rfc9421VectorTests.B24_ResponseEcdsaP256_Verifies`,
`Rfc9421VectorTests.B25_RequestHmac_VerifiesInCore`,
`Rfc9421VectorTests.B26_RequestEd25519_Verifies`).

## Draft change log

- **`-00` -> `-01`:** made every `Signature-Agent` value a direct JWK Set URI
  and removed the `directory`, `jwks_uri` and `cimd` indirection. This is why
  origin-only canonicalization exists as a documented tolerance: deployed
  clients still send origin-only values instead of the draft-01 full
  well-known URL.
- **`-01`:** published 2026-10-29, expires 2027-05-02. No newer revision
  exists as of the last verification date.
- **`-02`:** not scheduled. Any future revision refreshes expiry or changes
  content; it is not pre-committed here.

## In-flight WG watch list (dated 2026-12-28)

- [PR #175](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/pull/175) /
  [issue #169](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/issues/169):
  greasing — ignore unreferenced `Signature-Agent` members, tolerate
  unverifiable sibling signatures and unrecognized JWK `kty`/`alg` entries.
- [PR #171](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/pull/171) /
  [issue #142](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/issues/142):
  optional RFC 9457 Problem Details (`signature-invalid`, `signature-expired`,
  `signature-key-unknown`, `label`).
- [Issue #150](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/issues/150):
  single-JWK directory instead of a `keys` array.
  [Issue #144](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/issues/144):
  `tag="web-bot-auth"` namespace.
  [Issue #148](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/issues/148):
  origin signals no signature expected.
  [PR #173](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/pull/173):
  privacy/centralization text.
- WG demo server advertises Ed25519 and ML-DSA-44 (RFC 9881). The draft
  Implementations table does not list WebBotAuth.
- Monitoring distinction for future R6 work: "directory contains unsupported
  key types" is distinct from "directory broken". R10 skips structurally valid
  unsupported entries and exposes the internal `skippedEntries` count for
  tests and future observability; malformed known keys and `oct` remain
  "directory broken".

## Adding a draft revision

1. **Watch public sources:** the datatracker document-change feed for
   `draft-ietf-webbotauth-httpsig-protocol`, the draft GitHub repository
   (including issues and PRs), and the Web Bot Auth WG mailing list. Do a
   weekly 15-minute watch; public sources only, no credentials, tokens or
   paid access are requested.
2. **Triage within 14 days:** diff a new revision against the tracked one,
   using datatracker iddiff or the GitHub compare view. Record the decision
   (adopt, tolerate, defer or reject) in the conformance matrix and change
   log.
3. **Accept additive/backward-compatible behaviour in default mode** when it
   is crypto-equivalent (for example ignoring unreferenced members, skipping
   unknown JWK types or optional Problem Details on responses) while keeping
   signature, digest, timestamp, key-binding and SSRF checks identical.
4. **Add a named strict mode only for semantic changes** (wire tag/header
   change, required nonce or coverage, new algorithm requirement). Prefer a
   validated boolean such as `StrictDraft02` (throw if conflicting strict
   flags are both set) over an enum; if `StrictDraft01` is superseded, keep it
   as a documented `[Obsolete]` alias with explicit precedence and removal in
   2.0. Do not freeze speculative public API before a draft exists.
5. **Keep the signer on the draft-01 common denominator** (canonical full
   well-known URL, thumbprint `keyid`, `tag="web-bot-auth"`) by default. Any
   draft-02-only signer output is opt-in so upgrading does not break
   draft-01 verifiers.
6. **Import vectors only with provenance:** record the source URL and commit
   and check license/attribution before copying. Add every vector to the
   Appendix E table, including unsupported ones with the reason.
7. **Add negative crypto tests** (tampered signature/digest still rejected)
   and a test that default signer output still passes `StrictDraft01`
   verification.
8. **Update `CHANGELOG.md`, release notes and SemVer** according to the
   change, and label the tracking issue `spec:draft-02`.

Process note: the repository labels `spec` and `spec:draft-02` are created by
the maintainer with GitHub CLI (`gh label create spec ...` and
`gh label create "spec:draft-02" ...`). They are repository metadata, not
files in this repository; no workflow, secret or paid access is required.
