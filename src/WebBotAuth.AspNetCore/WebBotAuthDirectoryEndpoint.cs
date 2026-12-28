using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using WebBotAuth;
using WebBotAuth.StructuredFields;

namespace WebBotAuth.AspNetCore;

/// <summary>Options for serving the signed Web Bot Auth key directory at the well-known URI.</summary>
public sealed class WebBotAuthDirectoryEndpointOptions
{
    /// <summary>
    /// Optional WebBotAuth Commercial License ID (for example "WBA-2026-0001") for customer records and audit.
    /// Informational only: the library does not validate it, contact any server, or block Community use.
    /// </summary>
    public string? LicenseId { get; set; }

    /// <summary>Private keys whose public halves are published and which sign the directory response.</summary>
    public required IReadOnlyList<JsonWebKey> SigningKeys { get; init; }

    /// <summary>Lifetime of the possession-proof signatures placed on each directory response.</summary>
    public TimeSpan ProofLifetime { get; set; } = TimeSpan.FromHours(24);

    /// <summary>max-age used in the Cache-Control header; zero disables caching.</summary>
    public TimeSpan CacheMaxAge { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Optional Last-Modified value sent with the directory.</summary>
    public DateTimeOffset? LastModified { get; set; }

    /// <summary>Access-Control-Allow-Origin value. The default "*" carries no credentials, as the draft requires for directory fetches.</summary>
    public string AllowOrigin { get; set; } = "*";

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(SigningKeys);
        if (SigningKeys.Count == 0 || SigningKeys.Count > 100)
        {
            throw new ArgumentException("At least one and at most 100 signing keys are required.", nameof(SigningKeys));
        }

        foreach (var key in SigningKeys)
        {
            if (key is null)
            {
                throw new ArgumentException("Signing keys must not be null.", nameof(SigningKeys));
            }

            if (key.Kty == "oct" || string.IsNullOrEmpty(key.D))
            {
                throw new ArgumentException("Every directory signing key must be an asymmetric private JWK.", nameof(SigningKeys));
            }
        }

        if (ProofLifetime <= TimeSpan.Zero || ProofLifetime > TimeSpan.FromDays(365))
        {
            throw new ArgumentOutOfRangeException(nameof(ProofLifetime));
        }

        if (CacheMaxAge < TimeSpan.Zero || CacheMaxAge > TimeSpan.FromDays(30))
        {
            throw new ArgumentOutOfRangeException(nameof(CacheMaxAge));
        }
    }
}

/// <summary>Produces the well-known JWKS directory with per-key HTTP Message Signature possession proofs.</summary>
public static class WebBotAuthDirectoryEndpoint
{
    public static async Task HandleAsync(HttpContext context, WebBotAuthDirectoryEndpointOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        var time = timeProvider ?? TimeProvider.System;

        var response = context.Response;
        var request = context.Request;
        response.Headers["Access-Control-Allow-Origin"] = options.AllowOrigin;
        response.Headers["Access-Control-Allow-Methods"] = "GET, HEAD, OPTIONS";
        response.Headers["Access-Control-Allow-Headers"] = "If-None-Match, If-Modified-Since";
        response.Headers["Access-Control-Expose-Headers"] = "Signature, Signature-Input, Content-Digest, ETag, Cache-Control, Last-Modified";

        if (HttpMethods.IsOptions(request.Method))
        {
            response.StatusCode = StatusCodes.Status204NoContent;
            response.Headers["Access-Control-Max-Age"] = "600";
            return;
        }

        if (!HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method))
        {
            response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            response.Headers.Allow = "GET, HEAD, OPTIONS";
            return;
        }

        var (_, body) = BuildKeySet(options);
        var etag = "\"" + Convert.ToHexString(SHA256.HashData(body)) + "\"";
        var cacheControl = options.CacheMaxAge == TimeSpan.Zero
            ? "no-store"
            : "public, max-age=" + ((long)Math.Floor(options.CacheMaxAge.TotalSeconds)).ToString(CultureInfo.InvariantCulture);

        response.Headers.ETag = etag;
        response.Headers.CacheControl = cacheControl;
        if (options.LastModified is { } lastModified)
        {
            response.Headers.LastModified = lastModified.ToUniversalTime().ToString("R", CultureInfo.InvariantCulture);
        }

        if (IsNotModified(request, etag))
        {
            response.StatusCode = StatusCodes.Status304NotModified;
            return;
        }

        var uri = BuildRequestUri(context);
        var headers = new HttpHeaderCollection();
        var digest = ContentDigest.ComputeSha256(body);
        headers.Set(WebBotAuthConstants.ContentDigestHeader, digest);
        headers.Set("Content-Type", WebBotAuthConstants.DirectoryMediaType);
        headers.Set("Cache-Control", cacheControl);
        headers.Set("ETag", etag);
        headers.Set("Access-Control-Allow-Origin", options.AllowOrigin);

        var message = HttpSignatureMessage.CreateResponse(200, uri, headers, body);
        message.RelatedRequest = HttpSignatureMessage.CreateRequest(request.Method, uri);

        var now = time.GetUtcNow();
        var created = now.ToUnixTimeSeconds();
        var expires = created + (long)Math.Floor(options.ProofLifetime.TotalSeconds);
        if (expires <= created)
        {
            throw new InvalidOperationException("ProofLifetime must be at least one second.");
        }

        var signatureInputs = new List<string>();
        var signatures = new List<string>();
        for (var i = 0; i < options.SigningKeys.Count; i++)
        {
            var key = options.SigningKeys[i];
            var label = i == 0 ? "binding" : "binding" + (i + 1).ToString(CultureInfo.InvariantCulture);
            var keyId = key.Kid is { Length: 43 } kid && string.Equals(kid, key.ComputeThumbprint(), StringComparison.Ordinal)
                ? kid
                : key.ComputeThumbprint();

            var keyParams = new SfParameters { ["req"] = true };
            var digestParams = new SfParameters();
            var parameters = new SfParameters
            {
                ["created"] = created,
                ["expires"] = expires,
                ["keyid"] = keyId,
                ["tag"] = WebBotAuthConstants.DirectoryTag,
            };
            var input = SignatureInput.Create(
                label,
                new[] { new ComponentIdentifier("@authority", keyParams), new ComponentIdentifier(WebBotAuthConstants.ContentDigestComponentName, digestParams) },
                parameters);

            if (!HttpSignatureCrypto.TryResolveAlgorithm(null, key, HttpSignatureAlgorithm.RsaPssSha512, out var algorithm)
                || !HttpSignatureAlgorithms.IsAllowedInWebBotAuth(algorithm)
                || !HttpSignatureCrypto.IsCompatible(key, algorithm))
            {
                throw new InvalidOperationException($"Directory signing key '{keyId}' cannot be used with Web Bot Auth algorithms.");
            }

            var signatureBase = HttpSignatureBase.Create(message, input);
            var signatureBytes = HttpSignatureCrypto.SignSignatureBase(signatureBase, key, algorithm);
            signatureInputs.Add(input.SerializeMember());
            signatures.Add(label + "=" + SfSerializer.SerializeBareItem(signatureBytes));
        }

        response.StatusCode = StatusCodes.Status200OK;
        response.ContentType = WebBotAuthConstants.DirectoryMediaType;
        response.ContentLength = body.Length;
        response.Headers["Content-Digest"] = digest;
        response.Headers["Signature-Input"] = string.Join(", ", signatureInputs);
        response.Headers["Signature"] = string.Join(", ", signatures);

        if (HttpMethods.IsHead(request.Method))
        {
            return;
        }

        await response.Body.WriteAsync(body, context.RequestAborted).ConfigureAwait(false);
    }

    private static (JsonWebKeySet KeySet, byte[] Body) BuildKeySet(WebBotAuthDirectoryEndpointOptions options)
    {
        var publicKeys = new List<JsonWebKey>(options.SigningKeys.Count);
        foreach (var key in options.SigningKeys)
        {
            var publicKey = key.ToPublic();
            publicKey.Kid = key.ComputeThumbprint();
            publicKey.Use = "sig";
            publicKeys.Add(publicKey);
        }

        var set = new JsonWebKeySet(publicKeys);
        var body = Encoding.UTF8.GetBytes(set.ToJson());
        return (set, body);
    }

    private static bool IsNotModified(HttpRequest request, string etag)
    {
        if (!request.Headers.TryGetValue("If-None-Match", out var values) || values.Count == 0)
        {
            return false;
        }

        foreach (var raw in values)
        {
            if (string.IsNullOrEmpty(raw))
            {
                continue;
            }

            foreach (var candidate in raw.Split(','))
            {
                var trimmed = candidate.Trim();
                if (trimmed == "*")
                {
                    return true;
                }

                if (trimmed.StartsWith("W/", StringComparison.Ordinal))
                {
                    trimmed = trimmed[2..];
                }

                if (string.Equals(trimmed, etag, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static Uri BuildRequestUri(HttpContext context)
    {
        var request = context.Request;
        var uriText = request.Scheme + "://" + request.Host.Value
            + request.PathBase.ToUriComponent() + request.Path.ToUriComponent() + request.QueryString.ToUriComponent();
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException("The request URI could not be constructed from the request.");
        }

        return uri;
    }
}

/// <summary>Pipeline helpers for the well-known directory endpoint.</summary>
public static class WebBotAuthDirectoryApplicationBuilderExtensions
{
    /// <summary>Serves the signed JWKS directory at /.well-known/http-message-signatures-directory.</summary>
    public static IApplicationBuilder UseWebBotAuthDirectory(this IApplicationBuilder app, WebBotAuthDirectoryEndpointOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        return app.Use(async (context, next) =>
        {
            if (!string.Equals(context.Request.Path.Value, WebBotAuthConstants.WellKnownDirectoryPath, StringComparison.Ordinal))
            {
                await next(context).ConfigureAwait(false);
                return;
            }

            await WebBotAuthDirectoryEndpoint.HandleAsync(context, options, timeProvider).ConfigureAwait(false);
        });
    }
}
