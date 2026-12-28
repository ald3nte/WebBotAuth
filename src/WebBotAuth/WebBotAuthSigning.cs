using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using WebBotAuth.StructuredFields;

namespace WebBotAuth;

/// <summary>Options for producing a Web Bot Auth signature.</summary>
public sealed class WebBotAuthSigningOptions
{
    /// <summary>
    /// Optional WebBotAuth Commercial License ID (for example "WBA-2026-0001") for customer records and audit.
    /// Informational only: the library does not validate it, contact any server, or block Community use.
    /// </summary>
    public string? LicenseId { get; set; }

    /// <summary>Signature label used in the Signature-Agent Dictionary and in Signature-Input / Signature.</summary>
    public string Label { get; set; } = "sig1";

    /// <summary>Key identifier. Defaults to the base64url JWK SHA-256 thumbprint of the signing key.</summary>
    public string? KeyId { get; set; }

    /// <summary>Explicit algorithm name. When null the key type (or JWK alg) selects one.</summary>
    public string? Algorithm { get; set; }

    /// <summary>Include the alg parameter. Defaults to true.</summary>
    public bool IncludeAlgorithm { get; set; } = true;

    /// <summary>Validity window. The draft recommends at most 24 hours; the default is 5 minutes.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Fixed creation instant. When null the current UTC time is used.</summary>
    public DateTimeOffset? Created { get; set; }

    /// <summary>Explicit nonce. When set it takes precedence over <see cref="GenerateNonce"/>.</summary>
    public string? Nonce { get; set; }

    /// <summary>Generate a 128-bit random base64url nonce. Defaults to true.</summary>
    public bool GenerateNonce { get; set; } = true;

    /// <summary>Cover @query-param for each query parameter name that occurs exactly once. Defaults to true.</summary>
    public bool CoverQueryParameters { get; set; } = true;

    /// <summary>Also cover @target-uri.</summary>
    public bool CoverTargetUri { get; set; }

    /// <summary>Additional component identifiers to cover (for example a custom header or "signature";key="other").</summary>
    public IList<ComponentIdentifier> AdditionalComponents { get; } = new List<ComponentIdentifier>();

    /// <summary>Validates the options, throwing when a value is outside the supported range.</summary>
    public void Validate()
    {
        SignatureInput.ValidateLabel(Label);
        if (Lifetime <= TimeSpan.Zero || Lifetime > TimeSpan.FromDays(365))
        {
            throw new ArgumentOutOfRangeException(nameof(Lifetime), "Lifetime must be positive and at most 365 days.");
        }

        if (KeyId is not null)
        {
            var valid = KeyId.Length == 43;
            if (valid)
            {
                try
                {
                    valid = Base64Url.Decode(KeyId).Length == 32;
                }
                catch (FormatException)
                {
                    valid = false;
                }
            }

            if (!valid)
            {
                throw new ArgumentException("KeyId must be a base64url JWK SHA-256 thumbprint (43 characters).", nameof(KeyId));
            }
        }

        if (Nonce is not null && (Nonce.Length == 0 || Nonce.Length > 1024))
        {
            throw new ArgumentOutOfRangeException(nameof(Nonce), "Nonce must be a non-empty string of at most 1024 characters.");
        }
    }
}

/// <summary>Headers produced by <see cref="WebBotAuthSigner"/>.</summary>
public sealed class WebBotAuthSignedRequest
{
    public required string Label { get; init; }

    public required string SignatureInput { get; init; }

    public required string Signature { get; init; }

    public required string SignatureAgent { get; init; }

    public string? ContentDigest { get; init; }

    public required HttpSignatureAlgorithm Algorithm { get; init; }

    public required JsonWebKey Key { get; init; }
}

/// <summary>
/// Asynchronous signing abstraction for external key stores (Azure Key Vault, AWS KMS, GCP KMS, PKCS#11 HSM)
/// where the private key never leaves hardware or vault boundaries.
/// </summary>
public interface IWebBotAuthAsyncSigner
{
    /// <summary>HTTP Message Signature algorithm produced by this signer.</summary>
    HttpSignatureAlgorithm Algorithm { get; }

    /// <summary>Optional key identifier override. When null, <see cref="PublicKey"/> thumbprint is used.</summary>
    string? KeyId { get; }

    /// <summary>Public JWK corresponding to the signing key (without private parameters).</summary>
    JsonWebKey PublicKey { get; }

    /// <summary>Signs the UTF-8 encoded RFC 9421 signature base bytes.</summary>
    ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default);
}

/// <summary>Adapts an in-memory private <see cref="JsonWebKey"/> to <see cref="IWebBotAuthAsyncSigner"/>.</summary>
public sealed class JwkWebBotAuthSigner : IWebBotAuthAsyncSigner
{
    private readonly JsonWebKey _privateKey;

    public JwkWebBotAuthSigner(JsonWebKey privateKey, HttpSignatureAlgorithm? algorithm = null)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        privateKey.ValidateStructure();
        if (!privateKey.HasPrivateMaterial || privateKey.Kty == "oct")
        {
            throw new ArgumentException("An asymmetric private JWK is required.", nameof(privateKey));
        }

        HttpSignatureAlgorithm resolved;
        if (algorithm is { } explicitAlg)
        {
            resolved = explicitAlg;
        }
        else if (!HttpSignatureCrypto.TryResolveAlgorithm(null, privateKey, HttpSignatureAlgorithm.RsaPssSha512, out resolved))
        {
            throw new ArgumentException("Could not determine a Web Bot Auth signature algorithm for the key.", nameof(privateKey));
        }

        if (!HttpSignatureAlgorithms.IsAllowedInWebBotAuth(resolved) || !HttpSignatureCrypto.IsCompatible(privateKey, resolved))
        {
            throw new ArgumentException("The key and algorithm are not valid for Web Bot Auth.", nameof(algorithm));
        }

        _privateKey = privateKey;
        Algorithm = resolved;
        PublicKey = privateKey.ToPublic();
        KeyId = PublicKey.ComputeThumbprint();
    }

    public HttpSignatureAlgorithm Algorithm { get; }

    public string? KeyId { get; }

    public JsonWebKey PublicKey { get; }

    public ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var signatureBase = Encoding.UTF8.GetString(signatureBaseUtf8.Span);
        return ValueTask.FromResult(HttpSignatureCrypto.SignSignatureBase(signatureBase, _privateKey, Algorithm));
    }
}

/// <summary>Creates Web Bot Auth signatures for requests.</summary>
public static class WebBotAuthSigner
{
    public static WebBotAuthSignedRequest SignRequest(
        HttpSignatureMessage message,
        JsonWebKey privateKey,
        WebBotAuthSigningOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(privateKey);
        options ??= new WebBotAuthSigningOptions();
        options.Validate();
        if (!privateKey.HasPrivateMaterial || privateKey.Kty == "oct")
        {
            throw new ArgumentException("An asymmetric private JWK is required for signing.", nameof(privateKey));
        }

        var keyThumbprint = privateKey.ComputeThumbprint();
        if (options.KeyId is not null && !string.Equals(options.KeyId, keyThumbprint, StringComparison.Ordinal))
        {
            throw new ArgumentException("KeyId must equal the base64url JWK SHA-256 thumbprint of the signing key.", nameof(options));
        }

        var keyId = keyThumbprint;
        if (!HttpSignatureCrypto.TryResolveAlgorithm(options.Algorithm, privateKey, HttpSignatureAlgorithm.RsaPssSha512, out var algorithm))
        {
            throw new InvalidOperationException("The signature algorithm could not be resolved from the key or options.");
        }

        var (input, contentDigest) = PrepareSignatureInput(message, options, keyId, algorithm, timeProvider);
        var signatureBytes = HttpSignatureCrypto.Sign(message, input, privateKey, algorithm);
        return FinalizeSignedRequest(message, options.Label, input, signatureBytes, contentDigest, algorithm, privateKey.ToPublic());
    }

    public static async ValueTask<WebBotAuthSignedRequest> SignRequestAsync(
        HttpSignatureMessage message,
        IWebBotAuthAsyncSigner signer,
        WebBotAuthSigningOptions? options = null,
        TimeProvider? timeProvider = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(signer);
        cancellationToken.ThrowIfCancellationRequested();
        options ??= new WebBotAuthSigningOptions();
        options.Validate();

        var publicKey = signer.PublicKey ?? throw new InvalidOperationException("The async signer must expose its PublicKey.");
        var algorithm = signer.Algorithm;
        if (!HttpSignatureAlgorithms.IsAllowedInWebBotAuth(algorithm))
        {
            throw new InvalidOperationException($"Algorithm '{HttpSignatureAlgorithms.GetName(algorithm)}' is not allowed by the Web Bot Auth profile.");
        }

        try
        {
            publicKey.ValidateStructure();
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException("The async signer PublicKey is invalid: " + ex.Message, ex);
        }

        if (!HttpSignatureCrypto.IsCompatible(publicKey, algorithm))
        {
            throw new InvalidOperationException("The async signer PublicKey is incompatible with its declared algorithm.");
        }

        if (options.Algorithm is not null)
        {
            if (!HttpSignatureAlgorithms.TryParseName(options.Algorithm, out var requested) || requested != algorithm)
            {
                throw new InvalidOperationException("The signing options algorithm does not match the async signer algorithm.");
            }
        }

        var publicThumbprint = publicKey.ComputeThumbprint();
        if (signer.KeyId is not null && !string.Equals(signer.KeyId, publicThumbprint, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The async signer KeyId must match its PublicKey thumbprint.");
        }

        if (options.KeyId is not null && !string.Equals(options.KeyId, publicThumbprint, StringComparison.Ordinal))
        {
            throw new ArgumentException("KeyId must equal the base64url JWK SHA-256 thumbprint of the async signer PublicKey.", nameof(options));
        }

        var keyId = publicThumbprint;
        var (input, contentDigest) = PrepareSignatureInput(message, options, keyId, algorithm, timeProvider);
        var signatureBaseUtf8 = Encoding.UTF8.GetBytes(HttpSignatureBase.Create(message, input));
        var signatureBytes = await signer.SignAsync(signatureBaseUtf8, cancellationToken).ConfigureAwait(false);
        if (signatureBytes is null || signatureBytes.Length == 0)
        {
            throw new InvalidOperationException("The async signer returned an empty signature.");
        }

        return FinalizeSignedRequest(message, options.Label, input, signatureBytes, contentDigest, algorithm, publicKey.ToPublic());
    }

    private static (SignatureInput Input, string? ContentDigest) PrepareSignatureInput(
        HttpSignatureMessage message,
        WebBotAuthSigningOptions options,
        string keyId,
        HttpSignatureAlgorithm algorithm,
        TimeProvider? timeProvider)
    {
        if (message.Kind != HttpMessageKind.Request)
        {
            throw new ArgumentException("Web Bot Auth signatures are produced for requests.", nameof(message));
        }

        if (!HttpSignatureAlgorithms.IsAllowedInWebBotAuth(algorithm))
        {
            throw new InvalidOperationException($"Algorithm '{HttpSignatureAlgorithms.GetName(algorithm)}' is not allowed by the Web Bot Auth profile.");
        }

        var now = options.Created ?? (timeProvider ?? TimeProvider.System).GetUtcNow();
        var created = now.ToUnixTimeSeconds();
        var expires = created + (long)Math.Floor(options.Lifetime.TotalSeconds);
        if (expires <= created)
        {
            throw new InvalidOperationException("The signature lifetime is shorter than one second.");
        }

        if (!message.Headers.TryGetValues(WebBotAuthConstants.SignatureAgentHeader, out var agentValues) || agentValues.Count == 0)
        {
            throw new InvalidOperationException("Set the Signature-Agent header to the agent directory URL before signing.");
        }

        string? contentDigest = null;
        if (message.Body is { } body && !message.Headers.Contains(WebBotAuthConstants.ContentDigestHeader))
        {
            contentDigest = ContentDigest.ComputeSha256(body);
            message.Headers.Add(WebBotAuthConstants.ContentDigestHeader, contentDigest);
        }
        else if (message.Headers.TryGetValues(WebBotAuthConstants.ContentDigestHeader, out var digestValues) && digestValues.Count > 0)
        {
            contentDigest = string.Join(", ", digestValues);
        }

        var components = new List<ComponentIdentifier>
        {
            new("@authority"),
            new("@method"),
            new("@path"),
        };

        if (options.CoverTargetUri)
        {
            components.Add(new("@target-uri"));
        }

        if (options.CoverQueryParameters)
        {
            foreach (var name in HttpSignatureBase.GetUniqueQueryParameterNames(message.Uri))
            {
                var parameters = new SfParameters();
                parameters["name"] = name;
                components.Add(new ComponentIdentifier("@query-param", parameters));
            }
        }

        var keyParam = new SfParameters();
        keyParam["key"] = options.Label;
        components.Add(new ComponentIdentifier(WebBotAuthConstants.SignatureAgentComponentName, keyParam));

        if (contentDigest is not null)
        {
            components.Add(new(WebBotAuthConstants.ContentDigestComponentName));
        }

        foreach (var additional in options.AdditionalComponents)
        {
            if (additional is null)
            {
                continue;
            }

            AddComponentWithChain(message, components, additional, new HashSet<string>(StringComparer.Ordinal));
        }

        var sigParams = new SfParameters();
        sigParams["created"] = created;
        sigParams["keyid"] = keyId;
        if (options.IncludeAlgorithm)
        {
            sigParams["alg"] = HttpSignatureAlgorithms.GetName(algorithm);
        }

        sigParams["expires"] = expires;
        var nonce = options.Nonce;
        if (nonce is null && options.GenerateNonce)
        {
            var nonceBytes = RandomNumberGenerator.GetBytes(16);
            nonce = Base64Url.Encode(nonceBytes);
        }

        if (nonce is not null)
        {
            sigParams["nonce"] = nonce;
        }

        sigParams["tag"] = WebBotAuthConstants.Tag;

        return (SignatureInput.Create(options.Label, components, sigParams), contentDigest);
    }

    /// <summary>
    /// Adds a component to the covered list. When the component is <c>"signature";key="X"</c>, draft-01 Section 5.2.2
    /// requires the outer signature to also cover <c>"signature-input";key="X"</c> and every component identifier
    /// listed by the inner signature, so those are added automatically from the request's Signature-Input field.
    /// </summary>
    private static void AddComponentWithChain(
        HttpSignatureMessage message,
        List<ComponentIdentifier> components,
        ComponentIdentifier component,
        HashSet<string> activeLabels)
    {
        if (components.Any(existing => existing.IsEquivalentTo(component)))
        {
            return;
        }

        components.Add(component);
        if (!string.Equals(component.Name, WebBotAuthConstants.SignatureHeaderComponentName, StringComparison.Ordinal)
            || !component.Parameters.TryGetValue("key", out var keyValue)
            || keyValue is not string innerLabel)
        {
            return;
        }

        if (!activeLabels.Add(innerLabel))
        {
            throw new InvalidOperationException($"Cyclic signature chain detected while covering 'signature';key=\"{innerLabel}\".");
        }

        try
        {
            SignatureInput inner;
            try
            {
                var inputs = HttpSignatureFields.ParseSignatureInputs(message.Headers);
                inner = inputs.FirstOrDefault(input => string.Equals(input.Label, innerLabel, StringComparison.Ordinal))
                    ?? throw new InvalidOperationException($"Cannot cover 'signature';key=\"{innerLabel}\" because no Signature-Input member with that label exists.");
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException($"Cannot cover 'signature';key=\"{innerLabel}\" because Signature-Input is malformed: {ex.Message}", ex);
            }

            var inputParameters = new SfParameters();
            inputParameters["key"] = innerLabel;
            AddComponentWithChain(
                message,
                components,
                new ComponentIdentifier(WebBotAuthConstants.SignatureInputHeaderComponentName, inputParameters),
                activeLabels);

            foreach (var innerComponent in inner.CoveredComponents)
            {
                AddComponentWithChain(message, components, innerComponent, activeLabels);
            }
        }
        finally
        {
            activeLabels.Remove(innerLabel);
        }
    }

    private static WebBotAuthSignedRequest FinalizeSignedRequest(
        HttpSignatureMessage message,
        string label,
        SignatureInput input,
        byte[] signatureBytes,
        string? contentDigest,
        HttpSignatureAlgorithm algorithm,
        JsonWebKey publicKey)
    {
        var inputMember = input.SerializeMember();
        var signatureMember = label + "=" + SfSerializer.SerializeBareItem(signatureBytes);
        message.Headers.Add(WebBotAuthConstants.SignatureInputHeader, inputMember);
        message.Headers.Add(WebBotAuthConstants.SignatureHeader, signatureMember);

        return new WebBotAuthSignedRequest
        {
            Label = label,
            SignatureInput = inputMember,
            Signature = signatureMember,
            SignatureAgent = message.GetFieldValue(WebBotAuthConstants.SignatureAgentHeader),
            ContentDigest = contentDigest,
            Algorithm = algorithm,
            Key = publicKey,
        };
    }

    /// <summary>Builds the Dictionary member value <c>label="url"</c> for Signature-Agent.</summary>
    public static string FormatSignatureAgentMember(string label, Uri agentUri)
    {
        SignatureInput.ValidateLabel(label);
        ArgumentNullException.ThrowIfNull(agentUri);
        return label + "=" + SfSerializer.SerializeBareItem(agentUri.AbsoluteUri);
    }
}

/// <summary>Generates signing keys as private JWKs suitable for publishing the public part in a directory.</summary>
public static class WebBotAuthKeyGenerator
{
    public static JsonWebKey GenerateEd25519()
    {
        var privateKey = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
        var publicKey = privateKey.GeneratePublicKey();
        var key = new JsonWebKey
        {
            Kty = "OKP",
            Crv = "Ed25519",
            X = Base64Url.Encode(publicKey.GetEncoded()),
            D = Base64Url.Encode(privateKey.GetEncoded()),
            Use = "sig",
        };
        key.Kid = key.ComputeThumbprint();
        return key;
    }

    public static JsonWebKey GenerateRsa(int keySizeInBits = 2048)
    {
        if (keySizeInBits is < 2048 or > 16384 || keySizeInBits % 8 != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(keySizeInBits), "RSA key size must be between 2048 and 16384 bits.");
        }

        using var rsa = RSA.Create(keySizeInBits);
        var p = rsa.ExportParameters(true);
        var key = new JsonWebKey
        {
            Kty = "RSA",
            N = Base64Url.Encode(p.Modulus!),
            E = Base64Url.Encode(p.Exponent!),
            D = Base64Url.Encode(p.D!),
            P = Base64Url.Encode(p.P!),
            Q = Base64Url.Encode(p.Q!),
            Dp = Base64Url.Encode(p.DP!),
            Dq = Base64Url.Encode(p.DQ!),
            Qi = Base64Url.Encode(p.InverseQ!),
            Use = "sig",
        };
        key.Kid = key.ComputeThumbprint();
        return key;
    }

    public static JsonWebKey GenerateEc(string curve = "P-256")
    {
        var eccurve = curve switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            _ => throw new ArgumentOutOfRangeException(nameof(curve), "Supported curves are P-256 and P-384."),
        };
        using var ecdsa = ECDsa.Create(eccurve);
        var p = ecdsa.ExportParameters(true);
        var key = new JsonWebKey
        {
            Kty = "EC",
            Crv = curve,
            X = Base64Url.Encode(p.Q.X!),
            Y = Base64Url.Encode(p.Q.Y!),
            D = Base64Url.Encode(p.D!),
            Use = "sig",
        };
        key.Kid = key.ComputeThumbprint();
        return key;
    }
}
