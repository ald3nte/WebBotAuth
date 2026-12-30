namespace WebBotAuth;

/// <summary>Verification policy for the Web Bot Auth HTTP Message Signatures profile.</summary>
public sealed class WebBotAuthVerificationOptions
{
    /// <summary>WebBotAuth Commercial License ID (for example "WBA-2026-0001") from the license certificate; required configuration step for licensed deployments (not validated or enforced at runtime).</summary>
    public string? LicenseId { get; set; }

    /// <summary>Tolerance applied to created/expires comparisons. Default 60 seconds.</summary>
    public TimeSpan AllowedClockSkew { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Maximum allowed distance between created and expires. Draft-01 recommends at most 24 hours.
    /// Set to null to disable this check (for example when replaying published test vectors).
    /// </summary>
    public TimeSpan? MaxSignatureLifetime { get; set; } = TimeSpan.FromHours(24);

    /// <summary>Reject keys whose JWK SHA-256 thumbprint matches a published RFC 9421 test key.</summary>
    public bool RejectKnownTestKeys { get; set; } = true;

    /// <summary>
    /// Enforce strict draft-01 syntax only: require thumbprint key IDs and reject deployed legacy key-id forms.
    /// Defaults to false so live agents that use operator key labels remain verifiable.
    /// </summary>
    public bool StrictDraft01 { get; set; }

    /// <summary>
    /// Accept the legacy bare String Signature-Agent form in addition to the Dictionary form.
    /// The Dictionary form is required when signing.
    /// </summary>
    public bool AcceptLegacySignatureAgentString { get; set; } = true;

    /// <summary>Fallback algorithm for an RSA key when neither the signature nor the JWK names one.</summary>
    public HttpSignatureAlgorithm DefaultRsaAlgorithm { get; set; } = HttpSignatureAlgorithm.RsaPssSha512;

    /// <summary>Reject signatures that do not carry a nonce string parameter.</summary>
    public bool RequireNonce { get; set; }

    /// <summary>When true, nonces of cryptographically valid signatures are consumed atomically.</summary>
    public bool EnableReplayProtection { get; set; } = true;

    /// <summary>Validate Content-Digest against the message body whenever content-digest is covered.</summary>
    public bool ValidateContentDigest { get; set; } = true;

    /// <summary>Maximum number of signatures accepted in one message (bounded work).</summary>
    public int MaxSignaturesPerMessage { get; set; } = 16;

    /// <summary>
    /// Optional restriction of allowed asymmetric algorithms. When null, all registered asymmetric
    /// algorithms except hmac-sha256 are accepted. HMAC is always rejected by this profile.
    /// </summary>
    public IReadOnlyCollection<HttpSignatureAlgorithm>? AllowedAlgorithms { get; set; }

    /// <summary>
    /// Optional allowlist of trusted Signature-Agent identifier URLs (HTTPS URLs normalized without query).
    /// Checked before any outbound directory fetch. An empty collection denies all agents.
    /// </summary>
    public IReadOnlyCollection<string>? AllowedAgentIdentifiers { get; set; }

    /// <summary>
    /// Optional allowlist of trusted Signature-Agent hostnames. Entries without a leading dot match the exact
    /// host; entries starting with '.' (for example ".openai.com") match any strict subdomain.
    /// Checked before any outbound directory fetch. An empty collection denies all agents.
    /// </summary>
    public IReadOnlyCollection<string>? AllowedAgentHosts { get; set; }

    /// <summary>
    /// Optional custom predicate evaluated on the normalized Signature-Agent URL before any directory fetch.
    /// When combined with <see cref="AllowedAgentIdentifiers"/> or <see cref="AllowedAgentHosts"/>, all configured checks must pass.
    /// </summary>
    public Func<WebBotAuthAgentUrl, bool>? AgentTrustValidator { get; set; }

    internal void Validate()
    {
        if (AllowedClockSkew < TimeSpan.Zero || AllowedClockSkew > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(AllowedClockSkew), "AllowedClockSkew must be between zero and five minutes.");
        }

        if (MaxSignatureLifetime is { } lifetime && (lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromDays(36500)))
        {
            throw new ArgumentOutOfRangeException(nameof(MaxSignatureLifetime), "MaxSignatureLifetime must be positive and at most 100 years.");
        }

        if (MaxSignaturesPerMessage < 1 || MaxSignaturesPerMessage > 256)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxSignaturesPerMessage), "MaxSignaturesPerMessage must be between 1 and 256.");
        }

        if (DefaultRsaAlgorithm is not (HttpSignatureAlgorithm.RsaPssSha512 or HttpSignatureAlgorithm.RsaV15Sha256))
        {
            throw new ArgumentOutOfRangeException(nameof(DefaultRsaAlgorithm), "DefaultRsaAlgorithm must be an RSA algorithm.");
        }

        if (AllowedAlgorithms is not null && AllowedAlgorithms.Any(algorithm => algorithm == HttpSignatureAlgorithm.HmacSha256))
        {
            throw new ArgumentException("hmac-sha256 is forbidden by the Web Bot Auth profile.", nameof(AllowedAlgorithms));
        }

        if (AllowedAgentIdentifiers is not null)
        {
            foreach (var entry in AllowedAgentIdentifiers)
            {
                if (!WebBotAuthAgentUrls.TryCreate(entry, out _, out var error))
                {
                    throw new ArgumentException($"Invalid AllowedAgentIdentifiers entry '{entry}': {error}", nameof(AllowedAgentIdentifiers));
                }
            }
        }

        if (AllowedAgentHosts is not null)
        {
            foreach (var host in AllowedAgentHosts)
            {
                if (string.IsNullOrWhiteSpace(host) || host == ".")
                {
                    throw new ArgumentException("AllowedAgentHosts entries must not be empty.", nameof(AllowedAgentHosts));
                }
            }
        }
    }
}

/// <summary>Aggregate and per-signature verification outcomes, kept distinct for origin policy.</summary>
public enum WebBotAuthOutcome
{
    /// <summary>The message carries neither Signature-Input nor Signature.</summary>
    NotSigned,

    /// <summary>At least one signature verified cryptographically and against profile policy.</summary>
    Verified,

    /// <summary>At least one signature is definitively invalid and none verified.</summary>
    Invalid,

    /// <summary>No signature is invalid, but key material could not be obtained to decide.</summary>
    Unverified,
}

/// <summary>Stable reason codes reported by <see cref="WebBotAuthVerifier"/>.</summary>
public static class WebBotAuthReasonCodes
{
    public const string Verified = "verified";
    public const string NotSigned = "not_signed";
    public const string MalformedHeaders = "malformed_headers";
    public const string TooManySignatures = "too_many_signatures";
    public const string MissingSignatureValue = "missing_signature_value";
    public const string UnmatchedSignatureValue = "unmatched_signature_value";
    public const string UnsupportedMessageKind = "unsupported_message_kind";
    public const string MissingRequiredParameter = "missing_required_parameter";
    public const string InvalidParameter = "invalid_parameter";
    public const string InvalidKeyId = "invalid_keyid";
    public const string InvalidTag = "invalid_tag";
    public const string SignatureCreatedInFuture = "signature_created_in_future";
    public const string SignatureExpired = "signature_expired";
    public const string LifetimeExceeded = "lifetime_exceeded";
    public const string UnsupportedAlgorithm = "unsupported_algorithm";
    public const string AlgorithmNotAllowed = "algorithm_not_allowed";
    public const string InvalidNonce = "invalid_nonce";
    public const string NonceRequired = "nonce_required";
    public const string MissingAuthorityCoverage = "missing_authority_coverage";
    public const string InvalidSignatureAgent = "invalid_signature_agent";
    public const string SignatureAgentNotCovered = "signature_agent_not_covered";
    public const string UntrustedSignatureAgent = "untrusted_signature_agent";
    public const string InvalidSignatureChain = "invalid_signature_chain";
    public const string ContentDigestBodyMissing = "content_digest_body_missing";
    public const string ContentDigestInvalid = "content_digest_invalid";
    public const string ContentDigestUsageInvalid = "content_digest_usage_invalid";
    public const string SignatureBaseError = "signature_base_error";
    public const string KeyResolutionFailed = "key_resolution_failed";
    public const string KeyNotFound = "key_not_found";
    public const string InvalidKey = "invalid_key";
    public const string TestKeyRejected = "test_key_rejected";
    public const string IncompatibleKey = "incompatible_key";
    public const string SignatureMismatch = "signature_mismatch";
    public const string ReplayDetected = "replay_detected";
    public const string ReplayCacheUnavailable = "replay_cache_unavailable";
}

/// <summary>Result for one signature label.</summary>
public sealed class WebBotAuthSignatureResult
{
    public string Label { get; init; } = string.Empty;

    public WebBotAuthOutcome Outcome { get; init; }

    public string Code { get; init; } = string.Empty;

    public string? Detail { get; init; }

    public string? KeyId { get; init; }

    public HttpSignatureAlgorithm? Algorithm { get; init; }

    /// <summary>Signature-Agent identifier URL (query removed) for the member this signature covered.</summary>
    public string? AgentIdentifier { get; init; }

    /// <summary>Signature-Agent fetch URL (including any query).</summary>
    public string? AgentFetchUrl { get; init; }

    public string? Nonce { get; init; }

    public long? Created { get; init; }

    public long? Expires { get; init; }

    /// <summary>Public key material when verification succeeded.</summary>
    public JsonWebKey? Key { get; init; }

    /// <summary>True when the key came from a directory response carrying a valid possession proof for it.</summary>
    public bool DirectoryResponseSigned { get; init; }
}

/// <summary>Result of verifying all signatures in a message.</summary>
public sealed class WebBotAuthVerificationResult
{
    public WebBotAuthOutcome Outcome { get; init; }

    public IReadOnlyList<WebBotAuthSignatureResult> Signatures { get; init; } = Array.Empty<WebBotAuthSignatureResult>();

    public bool IsVerified => Outcome == WebBotAuthOutcome.Verified;

    /// <summary>First successfully verified signature, if any.</summary>
    public WebBotAuthSignatureResult? PrimarySignature =>
        Signatures.FirstOrDefault(signature => signature.Outcome == WebBotAuthOutcome.Verified);
}
