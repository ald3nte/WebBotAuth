using System.Net.Http.Headers;
using WebBotAuth;

namespace WebBotAuth.ProviderCheck;

public enum ProviderCheckFailureKind
{
    None,
    HttpError,
    EmptyDirectory,
    FetchError,
}

public sealed record ProviderCheckFailure(ProviderCheckFailureKind Kind, string Message);

public sealed record ResolverViewResult(
    WebBotAuthKeyResolutionStatus Status,
    bool ResponseSignatureVerified,
    string? Error);

public sealed record ProviderCheckResult(
    ProviderDefinition Provider,
    string? KeyId,
    ResolverViewResult? Default,
    ResolverViewResult? RequireProof,
    ResolverViewResult? Origin,
    ProviderCheckFailure? DirectoryError)
{
    public bool IsSuccess =>
        DirectoryError is null
        && Default is { Status: WebBotAuthKeyResolutionStatus.Found }
        && Origin is { Status: WebBotAuthKeyResolutionStatus.Found };
}

public static class DirectoryProof
{
    public static string? TryGetProofKeyId(HttpResponseMessage response)
    {
        ArgumentNullException.ThrowIfNull(response);

        var headers = new HttpHeaderCollection();
        foreach (var (name, values) in response.Headers)
        {
            headers.Set(name, values.ToArray());
        }

        if (response.Content is { } content)
        {
            foreach (var (name, values) in content.Headers)
            {
                if (headers.Contains(name))
                {
                    foreach (var value in values)
                    {
                        headers.Add(name, value);
                    }
                }
                else
                {
                    headers.Set(name, values.ToArray());
                }
            }
        }

        IReadOnlyList<SignatureInput> inputs;
        try
        {
            inputs = HttpSignatureFields.ParseSignatureInputs(headers);
        }
        catch (FormatException)
        {
            return null;
        }

        foreach (var input in inputs)
        {
            if (!input.Parameters.TryGetValue("tag", out var tagValue)
                || tagValue is not string tag
                || !string.Equals(tag, WebBotAuthConstants.DirectoryTag, StringComparison.Ordinal))
            {
                continue;
            }

            if (input.Parameters.TryGetValue("keyid", out var keyIdValue)
                && keyIdValue is string keyId
                && !string.IsNullOrEmpty(keyId))
            {
                return keyId;
            }
        }

        return null;
    }
}

public sealed class ProviderCheckRunner : IDisposable
{
    private const string UserAgent = "WebBotAuth.Net/1.0";
    private static readonly TimeSpan DirectTimeout = TimeSpan.FromSeconds(20);

    private readonly System.Net.Http.HttpClient _directHttp;
    private readonly HttpMessageHandler? _resolverHandler;
    private readonly TimeProvider _timeProvider;

    public ProviderCheckRunner(
        HttpMessageHandler? directHandler = null,
        HttpMessageHandler? resolverHandler = null,
        TimeProvider? timeProvider = null)
    {
        var handler = directHandler ?? new SocketsHttpHandler { AllowAutoRedirect = false };
        _directHttp = new System.Net.Http.HttpClient(handler, disposeHandler: directHandler is null)
        {
            Timeout = DirectTimeout,
        };
        _directHttp.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        _directHttp.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue(WebBotAuthConstants.DirectoryMediaType));
        _directHttp.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        _resolverHandler = resolverHandler;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<IReadOnlyList<ProviderCheckResult>> RunAsync(ProviderCatalog catalog, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        var results = new List<ProviderCheckResult>(catalog.Providers.Count);
        foreach (var provider in catalog.Providers)
        {
            results.Add(await CheckProviderAsync(provider, cancellationToken).ConfigureAwait(false));
        }

        return results;
    }

    public void Dispose()
    {
        _directHttp.Dispose();
    }

    private async Task<ProviderCheckResult> CheckProviderAsync(ProviderDefinition provider, CancellationToken cancellationToken)
    {
        Uri directoryUrl;
        try
        {
            directoryUrl = new Uri(provider.DirectoryUrl, UriKind.Absolute);
        }
        catch (UriFormatException ex)
        {
            return DirectoryFailure(provider, ProviderCheckFailureKind.FetchError, "directory fetch error: " + ex.Message);
        }

        string keyId;
        try
        {
            using var response = await _directHttp.GetAsync(directoryUrl, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return DirectoryFailure(
                    provider,
                    ProviderCheckFailureKind.HttpError,
                    $"HTTP {(int)response.StatusCode} while reading directory");
            }

            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var keys = JsonWebKeySet.Parse(json);
            if (keys.Keys.Count == 0)
            {
                return DirectoryFailure(provider, ProviderCheckFailureKind.EmptyDirectory, "directory has no keys");
            }

            // Prefer the key that signed the directory response (it always has a possession proof);
            // otherwise use the first published key.
            keyId = DirectoryProof.TryGetProofKeyId(response) ?? keys.Keys[0].Kid ?? keys.Keys[0].ComputeThumbprint();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return DirectoryFailure(provider, ProviderCheckFailureKind.FetchError, "directory fetch error: " + ex.Message);
        }

        var defaultView = await ResolveViewAsync(
            directoryUrl,
            keyId,
            WebBotAuthDirectorySignaturePolicy.ValidatePresent,
            cancellationToken).ConfigureAwait(false);
        var proofView = await ResolveViewAsync(
            directoryUrl,
            keyId,
            WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
            cancellationToken).ConfigureAwait(false);
        var originView = await ResolveViewAsync(
            new Uri($"https://{provider.Host}"),
            keyId,
            WebBotAuthDirectorySignaturePolicy.ValidatePresent,
            cancellationToken).ConfigureAwait(false);

        return new ProviderCheckResult(provider, keyId, defaultView, proofView, originView, DirectoryError: null);
    }

    private async Task<ResolverViewResult> ResolveViewAsync(
        Uri url,
        string keyId,
        WebBotAuthDirectorySignaturePolicy policy,
        CancellationToken cancellationToken)
    {
        var options = new WebBotAuthDirectoryOptions
        {
            SignaturePolicy = policy,
            StrictDraft01 = false,
        };

        // In production no handler is supplied so the library's default SSRF-protected handler,
        // redirect policy and response bounds stay in force for every resolver.
        using var resolver = _resolverHandler is null
            ? new WebBotAuthDirectoryKeyResolver(options, handler: null, timeProvider: _timeProvider)
            : new WebBotAuthDirectoryKeyResolver(options, _resolverHandler, _timeProvider);
        var resolution = await resolver.ResolveAsync(url, keyId, cancellationToken).ConfigureAwait(false);
        return new ResolverViewResult(resolution.Status, resolution.ResponseSignatureVerified, resolution.Error);
    }

    private static ProviderCheckResult DirectoryFailure(
        ProviderDefinition provider,
        ProviderCheckFailureKind kind,
        string message)
    {
        return new ProviderCheckResult(
            provider,
            KeyId: null,
            Default: null,
            RequireProof: null,
            Origin: null,
            DirectoryError: new ProviderCheckFailure(kind, message));
    }
}
