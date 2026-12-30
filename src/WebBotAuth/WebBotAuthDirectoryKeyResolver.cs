using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using WebBotAuth.StructuredFields;

namespace WebBotAuth;

/// <summary>How directory response possession proofs (draft Appendix B) are handled.</summary>
public enum WebBotAuthDirectorySignaturePolicy
{
    /// <summary>Do not inspect directory response signatures.</summary>
    Ignore,

    /// <summary>Validate signatures tagged http-message-signatures-directory when present; keys without a proof stay usable.</summary>
    ValidatePresent,

    /// <summary>Validate present signatures and only use keys that carry a valid proof.</summary>
    RequireProofForUse,
}

/// <summary>Bounds and policy for fetching JWKS key directories named by untrusted Signature-Agent values.</summary>
public sealed class WebBotAuthDirectoryOptions
{
    /// <summary>WebBotAuth Commercial License ID (for example "WBA-2026-0001") from the license certificate; required configuration step for licensed deployments (not validated or enforced at runtime).</summary>
    public string? LicenseId { get; set; }

    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Maximum response body size in bytes, enforced after content decompression.</summary>
    public int MaxResponseBytes { get; set; } = 256 * 1024;

    public int MaxKeys { get; set; } = 100;

    public int MaxConcurrentFetches { get; set; } = 8;

    public int MaxConnectionsPerServer { get; set; } = 4;

    public TimeSpan DefaultCacheDuration { get; set; } = TimeSpan.FromMinutes(5);

    public TimeSpan MaxCacheDuration { get; set; } = TimeSpan.FromHours(24);

    /// <summary>Upper bound for negative caching of failed fetches. The effective value is never more than five minutes.</summary>
    public TimeSpan NegativeCacheDuration { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>Allow loopback/private addresses. Only for tests or trusted private deployments; never enable with untrusted input.</summary>
    public bool AllowPrivateNetwork { get; set; }

    public WebBotAuthDirectorySignaturePolicy SignaturePolicy { get; set; } = WebBotAuthDirectorySignaturePolicy.ValidatePresent;

    /// <summary>Reject published RFC 9421 test keys, including keys published in directories.</summary>
    public bool RejectKnownTestKeys { get; set; } = true;

    /// <summary>
    /// Enforce strict draft-01 directory rules only: well-known key IDs must be thumbprints and directory
    /// proofs must use the strict draft-01 coverage/profile. Defaults to false for live interoperability.
    /// </summary>
    public bool StrictDraft01 { get; set; }

    internal void Validate()
    {
        if (RequestTimeout < TimeSpan.FromMilliseconds(100) || RequestTimeout > TimeSpan.FromMinutes(2))
        {
            throw new ArgumentOutOfRangeException(nameof(RequestTimeout));
        }

        if (MaxResponseBytes < 1 || MaxResponseBytes > 16 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxResponseBytes));
        }

        if (MaxKeys < 1 || MaxKeys > 10_000)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxKeys));
        }

        if (MaxConcurrentFetches < 1 || MaxConcurrentFetches > 256)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFetches));
        }

        if (MaxConnectionsPerServer < 1 || MaxConnectionsPerServer > 256)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConnectionsPerServer));
        }

        if (MaxCacheDuration < TimeSpan.Zero || MaxCacheDuration > TimeSpan.FromDays(30))
        {
            throw new ArgumentOutOfRangeException(nameof(MaxCacheDuration));
        }

        if (DefaultCacheDuration < TimeSpan.Zero || DefaultCacheDuration > MaxCacheDuration)
        {
            throw new ArgumentOutOfRangeException(nameof(DefaultCacheDuration));
        }

        if (NegativeCacheDuration < TimeSpan.Zero || NegativeCacheDuration > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(NegativeCacheDuration));
        }
    }
}

/// <summary>
/// Resolves keys by fetching the HTTPS directory named in Signature-Agent, with caching, conditional requests,
/// bounded responses, and SSRF address filtering.
/// </summary>
public sealed class WebBotAuthDirectoryKeyResolver : IWebBotAuthKeyResolver, IDisposable
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly TimeSpan FiveMinutes = TimeSpan.FromMinutes(5);

    private readonly WebBotAuthDirectoryOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly HttpClient _httpClient;
    private readonly SemaphoreSlim _fetchSemaphore;
    private readonly ConcurrentDictionary<string, Lazy<Task<FetchOutcome>>> _inflight = new(StringComparer.Ordinal);
    private readonly object _cacheGate = new();
    private readonly Dictionary<string, CachedDirectory> _cache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, NegativeEntry> _negative = new(StringComparer.Ordinal);

    public WebBotAuthDirectoryKeyResolver(
        WebBotAuthDirectoryOptions? options = null,
        HttpMessageHandler? handler = null,
        TimeProvider? timeProvider = null)
    {
        _options = options ?? new WebBotAuthDirectoryOptions();
        _options.Validate();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _fetchSemaphore = new SemaphoreSlim(_options.MaxConcurrentFetches, _options.MaxConcurrentFetches);

        if (handler is not null)
        {
            _httpClient = new HttpClient(handler, disposeHandler: false);
        }
        else
        {
            var sockets = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                AutomaticDecompression = DecompressionMethods.All,
                MaxConnectionsPerServer = _options.MaxConnectionsPerServer,
                ConnectTimeout = _options.RequestTimeout,
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            };
            var allowPrivate = _options.AllowPrivateNetwork;
            sockets.ConnectCallback = (context, token) => WebBotAuthNetworkGuard.ConnectAsync(context, allowPrivate, token);
            _httpClient = new HttpClient(sockets, disposeHandler: true);
        }

        _httpClient.Timeout = Timeout.InfiniteTimeSpan;
    }

    public async ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string? urlError = null;
        if (agentUrl is null || !WebBotAuthAgentUrls.TryCreate(agentUrl, out var normalized, out urlError))
        {
            return WebBotAuthKeyResolution.Failed(urlError ?? "The Signature-Agent URL is invalid.");
        }

        if (string.IsNullOrEmpty(keyId) || keyId.Length > 256)
        {
            return WebBotAuthKeyResolution.Failed("The key id is invalid.");
        }

        var identifier = normalized!.Identifier;
        var fetchUri = normalized.FetchUri;
        var now = _timeProvider.GetUtcNow();

        CachedDirectory? cached;
        lock (_cacheGate)
        {
            _cache.TryGetValue(identifier, out cached);
            if (cached is not null && cached.FreshUntil > now)
            {
                WebBotAuthDiagnostics.RecordDirectoryCache(WebBotAuthDiagnostics.CacheHit);
                return Lookup(cached, keyId, now);
            }

            if (_negative.TryGetValue(fetchUri.AbsoluteUri, out var negative) && negative.Until > now)
            {
                WebBotAuthDiagnostics.RecordDirectoryCache(WebBotAuthDiagnostics.CacheNegative);
                if (cached is not null)
                {
                    var stale = Lookup(cached, keyId, now);
                    if (stale.Status == WebBotAuthKeyResolutionStatus.Found)
                    {
                        WebBotAuthDiagnostics.RecordDirectoryCache(WebBotAuthDiagnostics.CacheStaleOnError);
                        return stale;
                    }
                }

                return WebBotAuthKeyResolution.Failed(negative.Error);
            }
        }

        WebBotAuthDiagnostics.RecordDirectoryCache(WebBotAuthDiagnostics.CacheMiss);

        if (!_options.AllowPrivateNetwork
            && IPAddress.TryParse(fetchUri.Host.Trim('[', ']'), out var literal)
            && WebBotAuthNetworkGuard.IsBlockedAddress(literal))
        {
            WebBotAuthDiagnostics.RecordFetchFailureOnly(WebBotAuthDiagnostics.FailureBlockedAddress);
            return Fail(fetchUri, identifier, keyId, cached, "The Signature-Agent host is a non-public IP address.", null, now);
        }

        FetchOutcome outcome;
        try
        {
            outcome = await FetchCoalescedAsync(fetchUri, identifier, cached, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            outcome = FetchOutcome.Failed("Directory fetch failed: " + ex.Message, WebBotAuthDiagnostics.FailureOther);
            WebBotAuthDiagnostics.RecordFetchFailureOnly(WebBotAuthDiagnostics.FailureOther);
        }

        var completedAt = _timeProvider.GetUtcNow();
        switch (outcome.Status)
        {
            case FetchStatus.Ok:
            {
                var directory = new CachedDirectory(
                    outcome.Keys!,
                    outcome.VerifiedThumbprints!,
                    outcome.FreshUntil,
                    outcome.ETag,
                    outcome.LastModified,
                    normalized.IsWellKnown,
                    identifier)
                {
                    FreshUntil = outcome.FreshUntil,
                };
                if (outcome.Cacheable)
                {
                    lock (_cacheGate)
                    {
                        _cache[identifier] = directory;
                        _negative.Remove(fetchUri.AbsoluteUri);
                    }
                }
                else
                {
                    lock (_cacheGate)
                    {
                        _cache.Remove(identifier);
                        _negative.Remove(fetchUri.AbsoluteUri);
                    }
                }

                return Lookup(directory, keyId, completedAt);
            }

            case FetchStatus.NotModified:
            {
                if (cached is null)
                {
                    return Fail(fetchUri, identifier, keyId, null, "Directory returned 304 without a cached entry.", null, completedAt);
                }

                lock (_cacheGate)
                {
                    cached.FreshUntil = outcome.FreshUntil;
                    if (outcome.ETag is not null)
                    {
                        cached.ETag = outcome.ETag;
                    }

                    if (outcome.LastModified is not null)
                    {
                        cached.LastModified = outcome.LastModified;
                    }

                    _cache[identifier] = cached;
                    _negative.Remove(fetchUri.AbsoluteUri);
                }

                return Lookup(cached, keyId, completedAt);
            }

            default:
                return Fail(fetchUri, identifier, keyId, cached, outcome.Error ?? "Directory fetch failed.", outcome.RetryAfter, completedAt);
        }
    }

    public void Dispose()
    {
        _httpClient.Dispose();
        _fetchSemaphore.Dispose();
    }

    private WebBotAuthKeyResolution Fail(
        Uri fetchUri,
        string identifier,
        string keyId,
        CachedDirectory? cached,
        string error,
        TimeSpan? retryAfter,
        DateTimeOffset now)
    {
        var duration = retryAfter ?? _options.NegativeCacheDuration;
        if (duration < TimeSpan.Zero)
        {
            duration = TimeSpan.Zero;
        }

        if (duration > FiveMinutes)
        {
            duration = FiveMinutes;
        }

        lock (_cacheGate)
        {
            if (duration > TimeSpan.Zero)
            {
                if (_negative.Count > 4096)
                {
                    foreach (var key in _negative.Where(pair => pair.Value.Until <= now).Select(pair => pair.Key).ToArray())
                    {
                        _negative.Remove(key);
                    }
                }

                _negative[fetchUri.AbsoluteUri] = new NegativeEntry(now + duration, error);
            }

            if (cached is null)
            {
                _cache.TryGetValue(identifier, out cached);
            }
        }

        if (cached is not null)
        {
            // Cached state survives fetch failures; expired keys are filtered by Lookup.
            var stale = Lookup(cached, keyId, now);
            if (stale.Status == WebBotAuthKeyResolutionStatus.Found)
            {
                WebBotAuthDiagnostics.RecordDirectoryCache(WebBotAuthDiagnostics.CacheStaleOnError);
                return stale;
            }
        }

        return WebBotAuthKeyResolution.Failed(error);
    }

    private async Task<FetchOutcome> FetchCoalescedAsync(Uri fetchUri, string identifier, CachedDirectory? cached, CancellationToken cancellationToken)
    {
        var key = fetchUri.AbsoluteUri;
        var etag = cached?.ETag;
        var lastModified = cached?.LastModified;
        var lazy = _inflight.GetOrAdd(
            key,
            _ => new Lazy<Task<FetchOutcome>>(() => FetchAsync(fetchUri, identifier, etag, lastModified), LazyThreadSafetyMode.ExecutionAndPublication));
        try
        {
            // The shared task runs with its own wall-clock timeout so one caller's cancellation cannot poison other waiters.
            return await lazy.Value.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (lazy.IsValueCreated && lazy.Value.IsCompleted)
            {
                _inflight.TryRemove(new KeyValuePair<string, Lazy<Task<FetchOutcome>>>(key, lazy));
            }
        }
    }

    private async Task<FetchOutcome> FetchAsync(Uri fetchUri, string identifier, string? etag, string? lastModified)
    {
        using var activity = WebBotAuthDiagnostics.Source.StartActivity(WebBotAuthDiagnostics.DirectoryFetchActivityName, ActivityKind.Internal);
        var startTimestamp = WebBotAuthDiagnostics.GetStartTimestamp(WebBotAuthDiagnostics.DirectoryFetchDuration);
        var outcome = await FetchCoreAsync(fetchUri, identifier, etag, lastModified).ConfigureAwait(false);
        switch (outcome.Status)
        {
            case FetchStatus.Ok:
                WebBotAuthDiagnostics.RecordDirectoryFetch(
                    activity,
                    WebBotAuthDiagnostics.DirectoryResultOk,
                    outcome.Conditional,
                    outcome.StatusCode,
                    outcome.Keys?.Keys.Count ?? 0,
                    null,
                    startTimestamp);
                break;
            case FetchStatus.NotModified:
                WebBotAuthDiagnostics.RecordDirectoryFetch(
                    activity,
                    WebBotAuthDiagnostics.DirectoryResultNotModified,
                    outcome.Conditional,
                    outcome.StatusCode,
                    null,
                    null,
                    startTimestamp);
                break;
            default:
                WebBotAuthDiagnostics.RecordDirectoryFetch(
                    activity,
                    WebBotAuthDiagnostics.DirectoryResultFailed,
                    outcome.Conditional,
                    outcome.StatusCode,
                    null,
                    outcome.Failure ?? WebBotAuthDiagnostics.FailureOther,
                    startTimestamp);
                break;
        }

        return outcome;
    }

    private async Task<FetchOutcome> FetchCoreAsync(Uri fetchUri, string identifier, string? etag, string? lastModified)
    {
        using var timeoutCts = new CancellationTokenSource(_options.RequestTimeout);
        var conditional = false;
        int? statusCode = null;
        try
        {
            await _fetchSemaphore.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return FetchOutcome.Failed("Timed out waiting for a directory fetch slot.", WebBotAuthDiagnostics.FailureSlotTimeout);
        }

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, fetchUri);
            request.Headers.Accept.ParseAdd(WebBotAuthConstants.DirectoryMediaType);
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.TryAddWithoutValidation("User-Agent", "WebBotAuth.Net/1.0");
            if (etag is not null && EntityTagHeaderValue.TryParse(etag, out var parsedEtag))
            {
                request.Headers.IfNoneMatch.Add(parsedEtag);
                conditional = true;
            }

            if (lastModified is not null && DateTimeOffset.TryParse(lastModified, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsedLastModified))
            {
                request.Headers.IfModifiedSince = parsedLastModified;
                conditional = true;
            }

            using var response = await _httpClient
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                .ConfigureAwait(false);

            statusCode = (int)response.StatusCode;
            var now = _timeProvider.GetUtcNow();
            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                if (!conditional)
                {
                    return FetchOutcome.Failed(
                        "Directory returned HTTP 304 to an unconditional request.",
                        WebBotAuthDiagnostics.FailureOther,
                        statusCode,
                        conditional);
                }

                var freshUntil = ComputeFreshness(response, now, out _);
                return FetchOutcome.NotModifiedOutcome(
                    freshUntil,
                    response.Headers.ETag?.ToString(),
                    response.Content.Headers.LastModified?.ToString("R", CultureInfo.InvariantCulture)
                        ?? (response.Headers.TryGetValues("Last-Modified", out var lm) ? lm.FirstOrDefault() : null),
                    conditional,
                    statusCode);
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                return FetchOutcome.Failed(
                    $"Directory returned HTTP {(int)response.StatusCode}.",
                    WebBotAuthDiagnostics.FailureHttpStatus,
                    statusCode,
                    conditional,
                    GetRetryAfter(response, now));
            }

            var mediaType = response.Content.Headers.ContentType?.MediaType;
            var acceptableMediaType = identifierWellKnown(fetchUri)
                ? string.Equals(mediaType, WebBotAuthConstants.DirectoryMediaType, StringComparison.OrdinalIgnoreCase)
                : IsJsonMediaType(mediaType);
            if (!acceptableMediaType)
            {
                return FetchOutcome.Failed(
                    $"Directory response has an unacceptable Content-Type '{mediaType ?? "(missing)"}'.",
                    WebBotAuthDiagnostics.FailureContentType,
                    statusCode,
                    conditional);
            }

            var body = await ReadBoundedAsync(response.Content, timeoutCts.Token).ConfigureAwait(false);
            if (body is null)
            {
                return FetchOutcome.Failed(
                    $"Directory response exceeds the {_options.MaxResponseBytes} byte limit.",
                    WebBotAuthDiagnostics.FailureTooLarge,
                    statusCode,
                    conditional);
            }

            string json;
            try
            {
                json = StrictUtf8.GetString(body);
            }
            catch (DecoderFallbackException)
            {
                return FetchOutcome.Failed(
                    "Directory response body is not valid UTF-8.",
                    WebBotAuthDiagnostics.FailureInvalidJson,
                    statusCode,
                    conditional);
            }

            JsonWebKeySet keys;
            try
            {
                keys = JsonWebKeySet.ParseForDirectory(json, _options.MaxKeys, out _);
            }
            catch (FormatException ex) when (ex.Message == "Key directories must not publish symmetric keys.")
            {
                return FetchOutcome.Failed(
                    "Malformed key directory: " + ex.Message,
                    WebBotAuthDiagnostics.FailureInvalidKey,
                    statusCode,
                    conditional);
            }
            catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException)
            {
                return FetchOutcome.Failed(
                    "Malformed key directory: " + ex.Message,
                    WebBotAuthDiagnostics.FailureInvalidJson,
                    statusCode,
                    conditional);
            }

            var wellKnown = identifierWellKnown(fetchUri);
            foreach (var key in keys.Keys)
            {
                if (key.Kty == "oct")
                {
                    return FetchOutcome.Failed(
                        "Key directories must not publish symmetric keys.",
                        WebBotAuthDiagnostics.FailureInvalidKey,
                        statusCode,
                        conditional);
                }

                if (_options.StrictDraft01 && wellKnown && key.Kid is not null && !string.Equals(key.Kid, key.ComputeThumbprint(), StringComparison.Ordinal))
                {
                    return FetchOutcome.Failed(
                        "A key in a well-known directory has a kid that is not its JWK SHA-256 thumbprint.",
                        WebBotAuthDiagnostics.FailureInvalidKey,
                        statusCode,
                        conditional);
                }
            }

            var headers = new HttpHeaderCollection();
            foreach (var (name, values) in response.Headers)
            {
                headers.Set(name, values.ToArray());
            }

            foreach (var (name, values) in response.Content.Headers)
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

            var verified = new HashSet<string>(StringComparer.Ordinal);
            if (_options.SignaturePolicy != WebBotAuthDirectorySignaturePolicy.Ignore)
            {
                if (!TryVerifyDirectorySignatures(headers, body, fetchUri, keys, now, out verified, out var proofError))
                {
                    return FetchOutcome.Failed(
                        "Directory response signature is invalid: " + proofError,
                        WebBotAuthDiagnostics.FailureProofInvalid,
                        statusCode,
                        conditional);
                }
            }

            var freshUntilAt = ComputeFreshness(response, now, out var cacheable);
            return FetchOutcome.Ok(
                keys,
                verified,
                freshUntilAt,
                response.Headers.ETag?.ToString(),
                response.Content.Headers.LastModified?.ToString("R", CultureInfo.InvariantCulture)
                    ?? (response.Headers.TryGetValues("Last-Modified", out var lastModifiedValues) ? lastModifiedValues.FirstOrDefault() : null),
                cacheable,
                conditional,
                statusCode);
        }
        catch (OperationCanceledException)
        {
            return FetchOutcome.Failed("Directory fetch timed out.", WebBotAuthDiagnostics.FailureTimeout, statusCode, conditional);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException)
        {
            var failure = ex is InvalidOperationException ? WebBotAuthDiagnostics.FailureOther : WebBotAuthDiagnostics.FailureNetwork;
            return FetchOutcome.Failed("Directory fetch failed: " + ex.Message, failure, statusCode, conditional);
        }
        finally
        {
            _fetchSemaphore.Release();
        }

        static bool identifierWellKnown(Uri uri)
        {
            var path = uri.AbsolutePath;
            return string.Equals(path, WebBotAuthConstants.WellKnownDirectoryPath, StringComparison.Ordinal);
        }
    }

    private static bool IsJsonMediaType(string? mediaType)
    {
        if (string.IsNullOrEmpty(mediaType))
        {
            return false;
        }

        return string.Equals(mediaType, WebBotAuthConstants.DirectoryMediaType, StringComparison.OrdinalIgnoreCase)
            || string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase)
            || mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<byte[]?> ReadBoundedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is { } declared && declared > _options.MaxResponseBytes)
        {
            return null;
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > _options.MaxResponseBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private DateTimeOffset ComputeFreshness(HttpResponseMessage response, DateTimeOffset now, out bool cacheable)
    {
        cacheable = true;
        var cacheControl = response.Headers.CacheControl;
        if (cacheControl is not null && cacheControl.NoStore)
        {
            cacheable = false;
            return now;
        }

        if (cacheControl is not null && (cacheControl.NoCache || cacheControl.MustRevalidate))
        {
            return now;
        }

        TimeSpan duration;
        DateTimeOffset? expiresAt = response.Content.Headers.Expires;
        if (cacheControl?.MaxAge is { } maxAge)
        {
            duration = maxAge;
        }
        else if (expiresAt is { } expires)
        {
            var reference = response.Headers.Date ?? response.Content.Headers.LastModified ?? now;
            duration = expires - reference;
        }
        else
        {
            duration = _options.DefaultCacheDuration;
        }

        if (duration < TimeSpan.Zero)
        {
            duration = TimeSpan.Zero;
        }

        if (duration > _options.MaxCacheDuration)
        {
            duration = _options.MaxCacheDuration;
        }

        return now + duration;
    }

    private static TimeSpan? GetRetryAfter(HttpResponseMessage response, DateTimeOffset now)
    {
        var retryAfter = response.Headers.RetryAfter;
        if (retryAfter is null)
        {
            return null;
        }

        if (retryAfter.Delta is { } delta)
        {
            return delta;
        }

        if (retryAfter.Date is { } date)
        {
            var wait = date - now;
            return wait > TimeSpan.Zero ? wait : TimeSpan.Zero;
        }

        return null;
    }

    private WebBotAuthKeyResolution Lookup(CachedDirectory cached, string keyId, DateTimeOffset now)
    {
        var nowSeconds = now.ToUnixTimeSeconds();
        var kidMatches = new List<(JsonWebKey Key, string Thumbprint, bool Verified)>();
        foreach (var key in cached.Keys.Keys)
        {
            if (key.Kty == "oct")
            {
                continue;
            }

            if (!string.IsNullOrEmpty(key.Use) && !string.Equals(key.Use, "sig", StringComparison.Ordinal))
            {
                continue;
            }

            if (key.Nbf is { } notBefore && nowSeconds < notBefore)
            {
                continue;
            }

            if (key.Exp is { } expires && nowSeconds >= expires)
            {
                continue;
            }

            string thumbprint;
            try
            {
                thumbprint = key.ComputeThumbprint();
            }
            catch (Exception)
            {
                continue;
            }

            var verified = cached.VerifiedThumbprints.Contains(thumbprint);
            if (_options.SignaturePolicy == WebBotAuthDirectorySignaturePolicy.RequireProofForUse && !verified)
            {
                continue;
            }

            if (_options.RejectKnownTestKeys && KnownTestKeys.IsKnownTestKey(key))
            {
                continue;
            }

            if (string.Equals(thumbprint, keyId, StringComparison.Ordinal))
            {
                return WebBotAuthKeyResolution.Found(key, verified);
            }

            var kidMatch = cached.WellKnown
                ? !_options.StrictDraft01 && string.Equals(key.Kid, keyId, StringComparison.Ordinal)
                : string.Equals(key.Kid, keyId, StringComparison.Ordinal);
            if (kidMatch)
            {
                kidMatches.Add((key, thumbprint, verified));
            }
        }

        if (kidMatches.Count == 1)
        {
            return WebBotAuthKeyResolution.Found(kidMatches[0].Key, kidMatches[0].Verified);
        }

        if (kidMatches.Count > 1)
        {
            return WebBotAuthKeyResolution.NotFound($"The key id '{keyId}' is ambiguous in the directory for '{cached.Identifier}'.");
        }

        return WebBotAuthKeyResolution.NotFound($"No key with id '{keyId}' is available in the directory for '{cached.Identifier}'.");
    }

    private bool TryVerifyDirectorySignatures(
        HttpHeaderCollection headers,
        byte[] body,
        Uri fetchUri,
        JsonWebKeySet keys,
        DateTimeOffset now,
        out HashSet<string> verified,
        out string? error)
    {
        verified = new HashSet<string>(StringComparer.Ordinal);
        error = null;

        var hasInput = headers.Contains(WebBotAuthConstants.SignatureInputHeader);
        var hasSignature = headers.Contains(WebBotAuthConstants.SignatureHeader);
        if (!hasInput && !hasSignature)
        {
            return true;
        }

        if (hasInput != hasSignature)
        {
            error = "Signature-Input and Signature must both be present.";
            return false;
        }

        IReadOnlyList<SignatureInput> inputs;
        IReadOnlyList<SignatureValue> signatures;
        try
        {
            inputs = HttpSignatureFields.ParseSignatureInputs(headers);
            signatures = HttpSignatureFields.ParseSignatures(headers);
        }
        catch (FormatException ex)
        {
            error = ex.Message;
            return false;
        }

        var signatureByLabel = signatures.ToDictionary(value => value.Label, StringComparer.Ordinal);
        var inputLabels = inputs.Select(input => input.Label).ToHashSet(StringComparer.Ordinal);
        if (signatures.Any(signature => !inputLabels.Contains(signature.Label)))
        {
            error = "Signature contains a label without a matching Signature-Input member.";
            return false;
        }

        var response = HttpSignatureMessage.CreateResponse(200, fetchUri, headers, body);
        response.RelatedRequest = HttpSignatureMessage.CreateRequest("GET", fetchUri);
        var nowSeconds = now.ToUnixTimeSeconds();

        foreach (var input in inputs)
        {
            if (!input.Parameters.TryGetValue("tag", out var tagValue))
            {
                continue;
            }

            if (tagValue is not string tag || !string.Equals(tag, WebBotAuthConstants.DirectoryTag, StringComparison.Ordinal))
            {
                continue;
            }

            if (!signatureByLabel.TryGetValue(input.Label, out var signature))
            {
                error = $"No Signature member exists for label '{input.Label}'.";
                return false;
            }

            if (!input.Parameters.TryGetValue("keyid", out var kidValue) || kidValue is not string keyId
                || !input.Parameters.TryGetValue("created", out var createdValue) || createdValue is not long created
                || !input.Parameters.TryGetValue("expires", out var expiresValue) || expiresValue is not long expires)
            {
                error = "Directory signature must carry string keyid and integer created/expires parameters.";
                return false;
            }

            if (created > nowSeconds)
            {
                error = "Directory signature created timestamp is in the future.";
                return false;
            }

            if (expires <= created || nowSeconds > expires)
            {
                error = "Directory signature is expired or has an invalid validity window.";
                return false;
            }

            if (_options.StrictDraft01)
            {
                var coversAuthority = input.CoveredComponents.Any(component =>
                    component.Name == "@authority" && component.Parameters.Count == 1
                    && component.Parameters.TryGetValue("req", out var req) && req is true);
                if (!coversAuthority)
                {
                    error = "Directory signature must cover @authority;req.";
                    return false;
                }

                var coversDigest = input.CoveredComponents.Any(component =>
                    string.Equals(component.Name, WebBotAuthConstants.ContentDigestHeader, StringComparison.OrdinalIgnoreCase)
                    && component.Parameters.Count == 0);
                if (!coversDigest)
                {
                    error = "Directory signature must cover content-digest.";
                    return false;
                }

                if (!ContentDigest.TryValidate(headers, body, out var digestError))
                {
                    error = digestError;
                    return false;
                }
            }
            else
            {
                var coversBinding = input.CoveredComponents.Any(component =>
                    component.Name is "@authority" or "@target-uri");
                if (!coversBinding)
                {
                    error = "Directory signature must cover @authority or @target-uri.";
                    return false;
                }

                var coversDigest = input.CoveredComponents.Any(component =>
                    string.Equals(component.Name, WebBotAuthConstants.ContentDigestHeader, StringComparison.OrdinalIgnoreCase));
                if (coversDigest && !ContentDigest.TryValidate(headers, body, out var digestError))
                {
                    error = digestError;
                    return false;
                }
            }

            var keyMatches = new List<(JsonWebKey Key, string Thumbprint)>();
            foreach (var candidate in keys.Keys)
            {
                if (candidate.Kty == "oct")
                {
                    continue;
                }

                string candidateThumbprint;
                try
                {
                    candidateThumbprint = candidate.ComputeThumbprint();
                }
                catch (Exception)
                {
                    continue;
                }

                var keyIdMatches = string.Equals(candidateThumbprint, keyId, StringComparison.Ordinal)
                    || (!_options.StrictDraft01 && string.Equals(candidate.Kid, keyId, StringComparison.Ordinal));
                if (keyIdMatches)
                {
                    keyMatches.Add((candidate, candidateThumbprint));
                }
            }

            if (keyMatches.Count == 0)
            {
                error = $"Directory signature references keyid '{keyId}' which is not published in the directory.";
                return false;
            }

            var chosen = keyMatches.FirstOrDefault(match => string.Equals(match.Thumbprint, keyId, StringComparison.Ordinal));
            if (chosen.Key is null)
            {
                if (keyMatches.Count > 1)
                {
                    error = $"Directory signature keyid '{keyId}' is ambiguous.";
                    return false;
                }

                chosen = keyMatches[0];
            }

            var key = chosen.Key;
            var keyThumbprint = chosen.Thumbprint;

            if (_options.RejectKnownTestKeys && KnownTestKeys.IsKnownTestKey(key))
            {
                error = "Directory signature uses a published test key.";
                return false;
            }

            HttpSignatureAlgorithm algorithm;
            if (input.Parameters.TryGetValue("alg", out var algValue))
            {
                if (algValue is not string algName
                    || !HttpSignatureAlgorithms.TryParseName(algName, out algorithm)
                    || !HttpSignatureAlgorithms.IsAllowedInWebBotAuth(algorithm))
                {
                    error = "Directory signature uses an unsupported or forbidden alg parameter.";
                    return false;
                }
            }
            else if (!HttpSignatureCrypto.TryResolveAlgorithm(null, key, HttpSignatureAlgorithm.RsaPssSha512, out algorithm))
            {
                error = "The algorithm for the directory signature key could not be resolved.";
                return false;
            }

            if (!HttpSignatureCrypto.IsCompatible(key, algorithm))
            {
                error = "The directory signature key is incompatible with the algorithm.";
                return false;
            }

            string signatureBase;
            if (_options.StrictDraft01)
            {
                try
                {
                    signatureBase = HttpSignatureBase.Create(response, input);
                }
                catch (SignatureBaseException ex)
                {
                    error = ex.Message;
                    return false;
                }
            }
            else
            {
                try
                {
                    signatureBase = HttpSignatureBase.Create(response, input);
                }
                catch (SignatureBaseException responseError)
                {
                    try
                    {
                        var requestMessage = HttpSignatureMessage.CreateRequest("GET", fetchUri, headers, body);
                        signatureBase = HttpSignatureBase.Create(requestMessage, input);
                    }
                    catch (SignatureBaseException requestError)
                    {
                        error = responseError.Message + " / " + requestError.Message;
                        return false;
                    }
                }
            }

            if (!HttpSignatureCrypto.VerifySignatureBase(signatureBase, key, algorithm, signature.Value))
            {
                error = "The directory response signature does not verify.";
                return false;
            }

            verified.Add(keyThumbprint);
        }

        return true;
    }

    private enum FetchStatus
    {
        Ok,
        NotModified,
        Failed,
    }

    private sealed record FetchOutcome(
        FetchStatus Status,
        JsonWebKeySet? Keys,
        HashSet<string>? VerifiedThumbprints,
        DateTimeOffset FreshUntil,
        string? ETag,
        string? LastModified,
        bool Cacheable,
        string? Error,
        string? Failure,
        int? StatusCode,
        bool Conditional,
        TimeSpan? RetryAfter)
    {
        public static FetchOutcome Ok(
            JsonWebKeySet keys,
            HashSet<string> verified,
            DateTimeOffset freshUntil,
            string? etag,
            string? lastModified,
            bool cacheable,
            bool conditional,
            int? statusCode) =>
            new(FetchStatus.Ok, keys, verified, freshUntil, etag, lastModified, cacheable, null, null, statusCode, conditional, null);

        public static FetchOutcome NotModifiedOutcome(
            DateTimeOffset freshUntil,
            string? etag,
            string? lastModified,
            bool conditional,
            int? statusCode) =>
            new(FetchStatus.NotModified, null, null, freshUntil, etag, lastModified, true, null, null, statusCode, conditional, null);

        public static FetchOutcome Failed(
            string error,
            string failure,
            int? statusCode = null,
            bool conditional = false,
            TimeSpan? retryAfter = null) =>
            new(FetchStatus.Failed, null, null, default, null, null, false, error, failure, statusCode, conditional, retryAfter);
    }

    private sealed class CachedDirectory
    {
        public CachedDirectory(
            JsonWebKeySet keys,
            HashSet<string> verifiedThumbprints,
            DateTimeOffset freshUntil,
            string? etag,
            string? lastModified,
            bool wellKnown,
            string identifier)
        {
            Keys = keys;
            VerifiedThumbprints = verifiedThumbprints;
            FreshUntil = freshUntil;
            ETag = etag;
            LastModified = lastModified;
            WellKnown = wellKnown;
            Identifier = identifier;
        }

        public JsonWebKeySet Keys { get; }

        public HashSet<string> VerifiedThumbprints { get; }

        public DateTimeOffset FreshUntil { get; set; }

        public string? ETag { get; set; }

        public string? LastModified { get; set; }

        public bool WellKnown { get; }

        public string Identifier { get; }
    }

    private readonly record struct NegativeEntry(DateTimeOffset Until, string Error);
}
