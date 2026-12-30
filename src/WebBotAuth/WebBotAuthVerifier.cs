using System.Diagnostics;
using WebBotAuth.StructuredFields;

namespace WebBotAuth;

/// <summary>Verifies Web Bot Auth request signatures (draft-ietf-webbotauth-httpsig-protocol-01).</summary>
public sealed class WebBotAuthVerifier
{
    private const long MaxUnixSeconds = 253402300799; // 9999-12-31T23:59:59Z

    private readonly WebBotAuthVerificationOptions _options;
    private readonly IWebBotAuthKeyResolver _resolver;
    private readonly IWebBotAuthReplayCache _replayCache;
    private readonly TimeProvider _timeProvider;
    private readonly HashSet<string>? _allowedAgentIdentifiers;
    private readonly string[]? _allowedAgentHosts;
    private readonly string _policyTag;

    public WebBotAuthVerifier(
        WebBotAuthVerificationOptions? options,
        IWebBotAuthKeyResolver resolver,
        IWebBotAuthReplayCache? replayCache = null,
        TimeProvider? timeProvider = null)
        : this(options, resolver, replayCache, timeProvider, WebBotAuthDiagnostics.PolicyDirect)
    {
    }

    internal WebBotAuthVerifier(
        WebBotAuthVerificationOptions? options,
        IWebBotAuthKeyResolver resolver,
        IWebBotAuthReplayCache? replayCache,
        TimeProvider? timeProvider,
        string policyTag)
    {
        _options = options ?? new WebBotAuthVerificationOptions();
        _options.Validate();
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayCache = replayCache ?? new InMemoryWebBotAuthReplayCache(timeProvider: _timeProvider);
        _policyTag = policyTag;
        if (_options.AllowedAgentIdentifiers is not null)
        {
            _allowedAgentIdentifiers = new HashSet<string>(StringComparer.Ordinal);
            foreach (var raw in _options.AllowedAgentIdentifiers)
            {
                if (WebBotAuthAgentUrls.TryCreate(raw, out var parsed, out _))
                {
                    _allowedAgentIdentifiers.Add(parsed!.Identifier);
                }
            }
        }

        if (_options.AllowedAgentHosts is not null)
        {
            _allowedAgentHosts = _options.AllowedAgentHosts
                .Select(host => host.Trim().TrimEnd('.').ToLowerInvariant())
                .ToArray();
        }
    }

    public async ValueTask<WebBotAuthVerificationResult> VerifyAsync(
        HttpSignatureMessage message,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        cancellationToken.ThrowIfCancellationRequested();

        var startTimestamp = WebBotAuthDiagnostics.GetStartTimestamp(WebBotAuthDiagnostics.VerificationDuration);
        using var activity = WebBotAuthDiagnostics.Source.StartActivity(WebBotAuthDiagnostics.VerifyActivityName, ActivityKind.Internal);
        var result = await VerifyCoreAsync(message, cancellationToken).ConfigureAwait(false);
        WebBotAuthDiagnostics.RecordVerification(activity, result, _policyTag, startTimestamp);
        return result;
    }

    private async ValueTask<WebBotAuthVerificationResult> VerifyCoreAsync(
        HttpSignatureMessage message,
        CancellationToken cancellationToken)
    {
        var hasInput = message.Headers.Contains(WebBotAuthConstants.SignatureInputHeader);
        var hasSignature = message.Headers.Contains(WebBotAuthConstants.SignatureHeader);
        if (!hasInput && !hasSignature)
        {
            return new WebBotAuthVerificationResult { Outcome = WebBotAuthOutcome.NotSigned };
        }

        IReadOnlyList<SignatureInput> inputs;
        IReadOnlyList<SignatureValue> signatures;
        try
        {
            inputs = HttpSignatureFields.ParseSignatureInputs(message.Headers);
            signatures = HttpSignatureFields.ParseSignatures(message.Headers);
        }
        catch (FormatException ex)
        {
            return SingleInvalid(WebBotAuthReasonCodes.MalformedHeaders, ex.Message);
        }

        if (inputs.Count > _options.MaxSignaturesPerMessage)
        {
            return SingleInvalid(
                WebBotAuthReasonCodes.TooManySignatures,
                $"The message contains {inputs.Count} signatures; at most {_options.MaxSignaturesPerMessage} are allowed.");
        }

        var signatureByLabel = signatures.ToDictionary(value => value.Label, StringComparer.Ordinal);
        var inputsByLabel = inputs.ToDictionary(input => input.Label, StringComparer.Ordinal);
        var inputLabels = inputsByLabel.Keys.ToHashSet(StringComparer.Ordinal);
        var results = new List<WebBotAuthSignatureResult>(inputs.Count + 1);
        foreach (var input in inputs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!signatureByLabel.TryGetValue(input.Label, out var signatureValue))
            {
                results.Add(new WebBotAuthSignatureResult
                {
                    Label = input.Label,
                    Outcome = WebBotAuthOutcome.Invalid,
                    Code = WebBotAuthReasonCodes.MissingSignatureValue,
                    Detail = $"No Signature member exists for label '{input.Label}'.",
                });
                continue;
            }

            results.Add(await VerifyOneAsync(message, input, inputsByLabel, signatureValue, cancellationToken).ConfigureAwait(false));
        }

        foreach (var signatureValue in signatures)
        {
            if (!inputLabels.Contains(signatureValue.Label))
            {
                results.Add(new WebBotAuthSignatureResult
                {
                    Label = signatureValue.Label,
                    Outcome = WebBotAuthOutcome.Invalid,
                    Code = WebBotAuthReasonCodes.UnmatchedSignatureValue,
                    Detail = $"Signature member '{signatureValue.Label}' has no matching Signature-Input member.",
                });
            }
        }

        var outcome = results.Any(result => result.Outcome == WebBotAuthOutcome.Verified)
            ? WebBotAuthOutcome.Verified
            : results.Any(result => result.Outcome == WebBotAuthOutcome.Invalid)
                ? WebBotAuthOutcome.Invalid
                : WebBotAuthOutcome.Unverified;
        return new WebBotAuthVerificationResult { Outcome = outcome, Signatures = results };
    }

    private async ValueTask<WebBotAuthSignatureResult> VerifyOneAsync(
        HttpSignatureMessage message,
        SignatureInput input,
        IReadOnlyDictionary<string, SignatureInput> inputsByLabel,
        SignatureValue signatureValue,
        CancellationToken cancellationToken)
    {
        string? keyId = null;
        string? nonce = null;
        long? created = null;
        long? expires = null;
        HttpSignatureAlgorithm? algorithm = null;
        string? agentIdentifier = null;
        string? agentFetchUrl = null;

        WebBotAuthSignatureResult Fail(WebBotAuthOutcome outcome, string code, string? detail = null) => new()
        {
            Label = input.Label,
            Outcome = outcome,
            Code = code,
            Detail = detail,
            KeyId = keyId,
            Algorithm = algorithm,
            AgentIdentifier = agentIdentifier,
            AgentFetchUrl = agentFetchUrl,
            Nonce = nonce,
            Created = created,
            Expires = expires,
        };

        if (message.Kind != HttpMessageKind.Request)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.UnsupportedMessageKind, "Web Bot Auth signatures are defined for requests.");
        }

        // Required signature parameters.
        if (!TryReadInteger(input.Parameters, "created", out var createdValue))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.MissingRequiredParameter, "The 'created' parameter is missing or not an integer.");
        }

        created = createdValue;
        if (!TryReadInteger(input.Parameters, "expires", out var expiresValue))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.MissingRequiredParameter, "The 'expires' parameter is missing or not an integer.");
        }

        expires = expiresValue;
        if (!TryReadString(input.Parameters, "keyid", out var keyIdValue))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.MissingRequiredParameter, "The 'keyid' parameter is missing or not a string.");
        }

        keyId = keyIdValue;
        if (!TryReadString(input.Parameters, "tag", out var tagValue))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.MissingRequiredParameter, "The 'tag' parameter is missing or not a string.");
        }

        if (!string.Equals(tagValue, WebBotAuthConstants.Tag, StringComparison.Ordinal))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidTag, "The 'tag' parameter must be 'web-bot-auth'.");
        }

        if (_options.StrictDraft01)
        {
            if (!IsThumbprint(keyIdValue))
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidKeyId, "The 'keyid' parameter must be a base64url JWK SHA-256 thumbprint.");
            }
        }
        else if (keyIdValue.Length is 0 or > 256)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidKeyId, "The 'keyid' parameter must be a non-empty string of at most 256 characters.");
        }

        if (createdValue is < 0 or > MaxUnixSeconds || expiresValue is < 0 or > MaxUnixSeconds)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidParameter, "Signature timestamps are outside the supported range.");
        }

        if (expiresValue <= createdValue)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidParameter, "The 'expires' parameter must be greater than 'created'.");
        }

        if (_options.MaxSignatureLifetime is { } maxLifetime)
        {
            var maxSeconds = (long)Math.Floor(maxLifetime.TotalSeconds);
            if (expiresValue - createdValue > maxSeconds)
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.LifetimeExceeded, "The signature lifetime exceeds the configured maximum.");
            }
        }

        var skew = (long)Math.Ceiling(_options.AllowedClockSkew.TotalSeconds);
        var now = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (createdValue > now + skew)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.SignatureCreatedInFuture, "The 'created' parameter is in the future.");
        }

        if (now > expiresValue + skew)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.SignatureExpired, "The signature has expired.");
        }

        if (input.Parameters.TryGetValue("alg", out var algValue))
        {
            if (algValue is not string algName)
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidParameter, "The 'alg' parameter must be a string.");
            }

            if (!HttpSignatureAlgorithms.TryParseName(algName, out var parsedAlgorithm))
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.UnsupportedAlgorithm, $"Unknown algorithm '{algName}'.");
            }

            if (!IsAlgorithmAllowed(parsedAlgorithm))
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.AlgorithmNotAllowed, $"Algorithm '{algName}' is not allowed by policy.");
            }

            algorithm = parsedAlgorithm;
        }

        if (input.Parameters.TryGetValue("nonce", out var nonceValue))
        {
            if (nonceValue is not string nonceString || nonceString.Length == 0 || nonceString.Length > 1024)
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidNonce, "The 'nonce' parameter must be a non-empty string of at most 1024 characters.");
            }

            nonce = nonceString;
        }
        else if (_options.RequireNonce)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.NonceRequired, "A nonce is required by policy.");
        }

        // Profile coverage: at least @authority or @target-uri, and the labelled Signature-Agent member.
        if (!input.CoveredComponents.Any(component => component.Name is "@authority" or "@target-uri"))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.MissingAuthorityCoverage, "At least @authority or @target-uri must be covered.");
        }

        if (!SignatureAgentHeader.TryGetAgent(
                message.Headers,
                input.Label,
                _options.AcceptLegacySignatureAgentString,
                out var agentUrl,
                out var legacyAgent,
                out var agentError))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidSignatureAgent, agentError);
        }

        agentIdentifier = agentUrl!.Identifier;
        agentFetchUrl = agentUrl.FetchUri.AbsoluteUri;
        var coversAgent = input.CoveredComponents.Any(component => IsAgentCoverage(component, input.Label, legacyAgent));
        if (!coversAgent)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.SignatureAgentNotCovered, "The signature must cover its own Signature-Agent member.");
        }

        if (!TryValidateSignatureChain(input, inputsByLabel, out var chainError))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.InvalidSignatureChain, chainError);
        }

        if (!IsAgentTrusted(agentUrl))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.UntrustedSignatureAgent, "The Signature-Agent URL is not trusted by policy.");
        }

        var digestComponents = input.CoveredComponents.Where(component =>
            string.Equals(component.Name, WebBotAuthConstants.ContentDigestHeader, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (digestComponents.Any(component => component.Parameters.ContainsKey("tr") || component.Parameters.ContainsKey("req")))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.ContentDigestUsageInvalid, "Content-Digest must be covered from the request header fields.");
        }

        if (digestComponents.Length > 0 && _options.ValidateContentDigest)
        {
            if (message.Body is null)
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.ContentDigestBodyMissing, "The request body is required to validate the covered Content-Digest.");
            }

            if (!ContentDigest.TryValidate(message.Headers, message.Body, out var digestError))
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.ContentDigestInvalid, digestError);
            }
        }

        string signatureBase;
        try
        {
            signatureBase = HttpSignatureBase.Create(message, input);
        }
        catch (SignatureBaseException ex)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.SignatureBaseError, ex.Message);
        }

        // Resolve key material only after the signature base and all profile metadata validated.
        WebBotAuthKeyResolution resolution;
        try
        {
            resolution = await _resolver.ResolveAsync(agentUrl.FetchUri, keyIdValue, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Fail(WebBotAuthOutcome.Unverified, WebBotAuthReasonCodes.KeyResolutionFailed, ex.Message);
        }

        if (resolution.Status == WebBotAuthKeyResolutionStatus.Failed)
        {
            return Fail(WebBotAuthOutcome.Unverified, WebBotAuthReasonCodes.KeyResolutionFailed, resolution.Error);
        }

        if (resolution.Status == WebBotAuthKeyResolutionStatus.NotFound || resolution.Key is null)
        {
            return Fail(WebBotAuthOutcome.Unverified, WebBotAuthReasonCodes.KeyNotFound, resolution.Error ?? "No key is available for this Signature-Agent URL and key id.");
        }

        var key = resolution.Key;
        string actualThumbprint;
        try
        {
            key.ValidateStructure();
            actualThumbprint = key.ComputeThumbprint();
        }
        catch (Exception ex)
        {
            return Fail(WebBotAuthOutcome.Unverified, WebBotAuthReasonCodes.InvalidKey, ex.Message);
        }

        if (!string.Equals(actualThumbprint, keyIdValue, StringComparison.Ordinal)
            && (_options.StrictDraft01 || !string.Equals(key.Kid, keyIdValue, StringComparison.Ordinal)))
        {
            return Fail(WebBotAuthOutcome.Unverified, WebBotAuthReasonCodes.InvalidKey, "The resolved key does not match the keyid parameter.");
        }

        if (_options.RejectKnownTestKeys && KnownTestKeys.IsKnownTestKey(key))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.TestKeyRejected, "Published test keys are rejected by policy.");
        }

        if (!algorithm.HasValue)
        {
            if (!HttpSignatureCrypto.TryResolveAlgorithm(null, key, _options.DefaultRsaAlgorithm, out var resolvedAlgorithm))
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.UnsupportedAlgorithm, "No algorithm is specified and none can be inferred from the key.");
            }

            if (!IsAlgorithmAllowed(resolvedAlgorithm))
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.AlgorithmNotAllowed, "The resolved algorithm is not allowed by policy.");
            }

            algorithm = resolvedAlgorithm;
        }

        if (!HttpSignatureCrypto.IsCompatible(key, algorithm.Value))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.IncompatibleKey, "The key type or curve does not match the signature algorithm.");
        }

        if (!HttpSignatureCrypto.VerifySignatureBase(signatureBase, key, algorithm.Value, signatureValue.Value))
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.SignatureMismatch, "The signature does not verify over the signature base.");
        }

        if (nonce is not null && _options.EnableReplayProtection)
        {
            var skewOffset = TimeSpan.FromSeconds(skew);
            var expiresAt = DateTimeOffset.FromUnixTimeSeconds(expiresValue);
            expiresAt = expiresAt > DateTimeOffset.MaxValue - skewOffset - TimeSpan.FromSeconds(1)
                ? DateTimeOffset.MaxValue
                : expiresAt + skewOffset + TimeSpan.FromSeconds(1);
            var replayKey = "webbotauth:nonce:" + keyIdValue + "\n" + nonce;
            bool accepted;
            try
            {
                accepted = await _replayCache.TryUseAsync(replayKey, expiresAt, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                WebBotAuthDiagnostics.RecordReplay(WebBotAuthDiagnostics.ReplayUnavailable);
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.ReplayCacheUnavailable, ex.Message);
            }

            WebBotAuthDiagnostics.RecordReplay(accepted ? WebBotAuthDiagnostics.ReplayAccepted : WebBotAuthDiagnostics.ReplayReplayed);
            if (!accepted)
            {
                return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.ReplayDetected, "The nonce has already been used with this key.");
            }
        }

        JsonWebKey publicKey;
        try
        {
            publicKey = key.ToPublic();
        }
        catch (Exception ex)
        {
            return Fail(WebBotAuthOutcome.Invalid, WebBotAuthReasonCodes.IncompatibleKey, ex.Message);
        }

        return new WebBotAuthSignatureResult
        {
            Label = input.Label,
            Outcome = WebBotAuthOutcome.Verified,
            Code = WebBotAuthReasonCodes.Verified,
            Detail = null,
            KeyId = keyId,
            Algorithm = algorithm,
            AgentIdentifier = agentIdentifier,
            AgentFetchUrl = agentFetchUrl,
            Nonce = nonce,
            Created = created,
            Expires = expires,
            Key = publicKey,
            DirectoryResponseSigned = resolution.ResponseSignatureVerified,
        };
    }

    private bool IsAlgorithmAllowed(HttpSignatureAlgorithm algorithm)
    {
        if (!HttpSignatureAlgorithms.IsAllowedInWebBotAuth(algorithm))
        {
            return false;
        }

        return _options.AllowedAlgorithms is null || _options.AllowedAlgorithms.Contains(algorithm);
    }

    private bool IsAgentTrusted(WebBotAuthAgentUrl agentUrl)
    {
        if (_allowedAgentIdentifiers is not null && !_allowedAgentIdentifiers.Contains(agentUrl.Identifier))
        {
            return false;
        }

        if (_allowedAgentHosts is not null)
        {
            var host = agentUrl.FetchUri.Host.TrimEnd('.').ToLowerInvariant();
            var matched = false;
            foreach (var pattern in _allowedAgentHosts)
            {
                if (pattern.StartsWith('.'))
                {
                    if (host.Length > pattern.Length && host.EndsWith(pattern, StringComparison.Ordinal))
                    {
                        matched = true;
                        break;
                    }
                }
                else if (string.Equals(host, pattern, StringComparison.Ordinal))
                {
                    matched = true;
                    break;
                }
            }

            if (!matched)
            {
                return false;
            }
        }

        if (_options.AgentTrustValidator is not null && !_options.AgentTrustValidator(agentUrl))
        {
            return false;
        }

        return true;
    }

    private static bool TryValidateSignatureChain(
        SignatureInput input,
        IReadOnlyDictionary<string, SignatureInput> inputsByLabel,
        out string error)
    {
        foreach (var component in input.CoveredComponents)
        {
            if (!string.Equals(component.Name, WebBotAuthConstants.SignatureHeaderComponentName, StringComparison.Ordinal))
            {
                continue;
            }

            if (!component.Parameters.TryGetValue("key", out var keyValue) || keyValue is not string innerLabel)
            {
                continue;
            }

            if (!inputsByLabel.TryGetValue(innerLabel, out var innerInput))
            {
                error = $"The signature covers 'signature';key=\"{innerLabel}\" but no Signature-Input member with that label exists.";
                return false;
            }

            var coversInnerInput = input.CoveredComponents.Any(candidate =>
                string.Equals(candidate.Name, WebBotAuthConstants.SignatureInputHeaderComponentName, StringComparison.Ordinal)
                && candidate.Parameters.Count == 1
                && candidate.Parameters.TryGetValue("key", out var candidateKey)
                && candidateKey is string label
                && string.Equals(label, innerLabel, StringComparison.Ordinal));
            if (!coversInnerInput)
            {
                error = $"A signature covering 'signature';key=\"{innerLabel}\" must also cover 'signature-input';key=\"{innerLabel}\".";
                return false;
            }

            foreach (var innerComponent in innerInput.CoveredComponents)
            {
                if (!input.CoveredComponents.Any(candidate => candidate.IsEquivalentTo(innerComponent)))
                {
                    error = $"A signature covering 'signature';key=\"{innerLabel}\" must also cover inner component {innerComponent.Serialize()}.";
                    return false;
                }
            }
        }

        error = string.Empty;
        return true;
    }

    private static bool IsAgentCoverage(ComponentIdentifier component, string label, bool legacy)
    {
        if (!string.Equals(component.Name, WebBotAuthConstants.SignatureAgentHeader, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (legacy)
        {
            return component.Parameters.Count == 0;
        }

        return component.Parameters.Count == 1
            && component.Parameters.TryGetValue("key", out var keyValue)
            && keyValue is string keyString
            && string.Equals(keyString, label, StringComparison.Ordinal);
    }

    private static bool IsThumbprint(string value)
    {
        if (value.Length != 43)
        {
            return false;
        }

        try
        {
            return Base64Url.Decode(value).Length == 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool TryReadInteger(SfParameters parameters, string name, out long value)
    {
        if (parameters.TryGetValue(name, out var raw) && raw is long integer)
        {
            value = integer;
            return true;
        }

        value = 0;
        return false;
    }

    private static bool TryReadString(SfParameters parameters, string name, out string value)
    {
        if (parameters.TryGetValue(name, out var raw) && raw is string text)
        {
            value = text;
            return true;
        }

        value = string.Empty;
        return false;
    }

    private static WebBotAuthVerificationResult SingleInvalid(string code, string detail) => new()
    {
        Outcome = WebBotAuthOutcome.Invalid,
        Signatures = new[]
        {
            new WebBotAuthSignatureResult
            {
                Outcome = WebBotAuthOutcome.Invalid,
                Code = code,
                Detail = detail,
            },
        },
    };
}
