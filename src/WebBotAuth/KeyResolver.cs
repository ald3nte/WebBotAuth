using System.Collections.Concurrent;

namespace WebBotAuth;

public enum WebBotAuthKeyResolutionStatus
{
    /// <summary>The key was found for the (agent URL identifier, key id) pair.</summary>
    Found,

    /// <summary>The directory was consulted successfully but contains no matching key.</summary>
    NotFound,

    /// <summary>The directory could not be fetched or was rejected by policy.</summary>
    Failed,
}

/// <summary>Outcome of resolving a verification key for an agent URL and key identifier.</summary>
public sealed class WebBotAuthKeyResolution
{
    private WebBotAuthKeyResolution(WebBotAuthKeyResolutionStatus status, JsonWebKey? key, string? error, bool verified)
    {
        Status = status;
        Key = key;
        Error = error;
        ResponseSignatureVerified = verified;
    }

    public WebBotAuthKeyResolutionStatus Status { get; }

    public JsonWebKey? Key { get; }

    public string? Error { get; }

    /// <summary>True when the key was obtained from a directory response carrying a valid possession proof for it.</summary>
    public bool ResponseSignatureVerified { get; }

    public static WebBotAuthKeyResolution Found(JsonWebKey key, bool responseSignatureVerified = false) =>
        new(WebBotAuthKeyResolutionStatus.Found, key ?? throw new ArgumentNullException(nameof(key)), null, responseSignatureVerified);

    public static WebBotAuthKeyResolution NotFound(string? error = null) =>
        new(WebBotAuthKeyResolutionStatus.NotFound, null, error, false);

    public static WebBotAuthKeyResolution Failed(string error) =>
        new(WebBotAuthKeyResolutionStatus.Failed, null, error ?? throw new ArgumentNullException(nameof(error)), false);
}

/// <summary>Resolves key material keyed by the pair (Signature-Agent URL identifier, key id).</summary>
public interface IWebBotAuthKeyResolver
{
    ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default);
}

/// <summary>Static out-of-band keys bound to a Signature-Agent URL identifier and a key thumbprint.</summary>
public sealed class InMemoryWebBotAuthKeyResolver : IWebBotAuthKeyResolver
{
    private readonly ConcurrentDictionary<KeyPair, JsonWebKey> _keys = new();

    public InMemoryWebBotAuthKeyResolver Add(Uri agentUrl, string keyId, JsonWebKey key)
    {
        ArgumentNullException.ThrowIfNull(agentUrl);
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(key);
        if (!WebBotAuthAgentUrls.TryCreate(agentUrl, out var normalized, out var error))
        {
            throw new ArgumentException(error, nameof(agentUrl));
        }

        _keys[new KeyPair(normalized!.Identifier, keyId)] = key;
        return this;
    }

    public InMemoryWebBotAuthKeyResolver Add(Uri agentUrl, JsonWebKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Add(agentUrl, key.ComputeThumbprint(), key);
    }

    public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (agentUrl is null || string.IsNullOrEmpty(keyId) || !WebBotAuthAgentUrls.TryCreate(agentUrl, out var normalized, out _))
        {
            return ValueTask.FromResult(WebBotAuthKeyResolution.Failed("Invalid agent URL or key id."));
        }

        return ValueTask.FromResult(
            _keys.TryGetValue(new KeyPair(normalized!.Identifier, keyId), out var key)
                ? WebBotAuthKeyResolution.Found(key)
                : WebBotAuthKeyResolution.NotFound());
    }

    private readonly record struct KeyPair(string Identifier, string KeyId);
}

/// <summary>Tries resolvers in order and returns the first hit. Any failure prevents a NotFound result.</summary>
public sealed class CompositeWebBotAuthKeyResolver : IWebBotAuthKeyResolver
{
    private readonly IReadOnlyList<IWebBotAuthKeyResolver> _resolvers;

    public CompositeWebBotAuthKeyResolver(params IWebBotAuthKeyResolver[] resolvers)
    {
        ArgumentNullException.ThrowIfNull(resolvers);
        if (resolvers.Any(resolver => resolver is null))
        {
            throw new ArgumentException("Resolvers must not be null.", nameof(resolvers));
        }

        _resolvers = resolvers;
    }

    public async ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default)
    {
        WebBotAuthKeyResolution? lastFailure = null;
        foreach (var resolver in _resolvers)
        {
            var result = await resolver.ResolveAsync(agentUrl, keyId, cancellationToken).ConfigureAwait(false);
            if (result.Status == WebBotAuthKeyResolutionStatus.Found)
            {
                return result;
            }

            if (result.Status == WebBotAuthKeyResolutionStatus.Failed)
            {
                lastFailure = result;
            }
        }

        return lastFailure ?? WebBotAuthKeyResolution.NotFound();
    }
}
