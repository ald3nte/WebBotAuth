using System.Net;
using System.Net.Http.Headers;
using System.Text;
using WebBotAuth;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class DirectoryResolverTests
{
    private const string AgentUrl = "https://agent.example/directory";
    private const string WellKnownUrl = "https://agent.example/.well-known/http-message-signatures-directory";

    private static readonly Lazy<JsonWebKey> Key1 = new(WebBotAuthKeyGenerator.GenerateEd25519);
    private static readonly Lazy<JsonWebKey> Key2 = new(WebBotAuthKeyGenerator.GenerateEd25519);

    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Resolve_CachesUntilMaxAge_ThenRevalidatesWithIfNoneMatch()
    {
        var time = new ManualTimeProvider(T0);
        var respondNotModified = false;
        var handler = new StubHttpMessageHandler(request =>
        {
            if (respondNotModified && request.Headers.IfNoneMatch.Count > 0)
            {
                return NotModified("\"v1\"", "max-age=120");
            }

            var response = Ok(Jwks(Key1.Value), configure: response =>
            {
                response.Headers.ETag = new EntityTagHeaderValue("\"v1\"");
                response.Headers.CacheControl = CacheControlHeaderValue.Parse("public, max-age=60");
            });
            return response;
        });
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        var first = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.True(first.Status == WebBotAuthKeyResolutionStatus.Found, first.Error);
        Assert.Equal(1, handler.Calls);

        // Fresh cache hit; no network traffic and no If-None-Match was sent initially.
        var second = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, second.Status);
        Assert.Equal(1, handler.Calls);
        Assert.Equal(string.Empty, handler.ObservedIfNoneMatch[0]);

        // After max-age the resolver revalidates conditionally and the 304 extends freshness.
        respondNotModified = true;
        time.Advance(TimeSpan.FromSeconds(61));
        var third = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, third.Status);
        Assert.Equal(2, handler.Calls);
        Assert.Contains("\"v1\"", handler.ObservedIfNoneMatch[1], StringComparison.Ordinal);

        // 304 with max-age=120 keeps the entry fresh for another two minutes.
        time.Advance(TimeSpan.FromSeconds(61));
        var fourth = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, fourth.Status);
        Assert.Equal(2, handler.Calls);

        time.Advance(TimeSpan.FromSeconds(61));
        var fifth = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, fifth.Status);
        Assert.Equal(3, handler.Calls);
    }

    [Fact]
    public async Task Resolve_CacheControlNoStore_IsNotCached()
    {
        var time = new ManualTimeProvider(T0);
        var handler = new StubHttpMessageHandler(_ => Ok(Jwks(Key1.Value), configure: response =>
            response.Headers.CacheControl = CacheControlHeaderValue.Parse("no-store")));
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        for (var i = 1; i <= 3; i++)
        {
            var result = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Status);
            Assert.Equal(i, handler.Calls);
        }
    }

    [Fact]
    public async Task Resolve_ServesStaleCacheWhenRefreshFails()
    {
        var time = new ManualTimeProvider(T0);
        var fail = false;
        var handler = new StubHttpMessageHandler(_ =>
        {
            if (fail)
            {
                throw new HttpRequestException("network down");
            }

            return Ok(Jwks(Key1.Value), configure: response =>
                response.Headers.CacheControl = CacheControlHeaderValue.Parse("max-age=60"));
        });
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        var initial = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, initial.Status);
        Assert.Equal(1, handler.Calls);

        // Refresh fails: a failed fetch must not evict the cached directory.
        fail = true;
        time.Advance(TimeSpan.FromSeconds(61));
        var stale = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, stale.Status);
        Assert.Equal(2, handler.Calls);

        // While the negative cache is active, the stale key is served without any network call.
        var whileNegative = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, whileNegative.Status);
        Assert.Equal(2, handler.Calls);

        // After the negative cache expires the resolver retries and keeps serving the stale key on failure.
        time.Advance(TimeSpan.FromSeconds(61));
        var retried = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, retried.Status);
        Assert.Equal(3, handler.Calls);
    }

    [Fact]
    public async Task Resolve_FailedFirstFetch_IsNegativeCached_AndHonorsRetryAfterWithinFiveMinuteCap()
    {
        var time = new ManualTimeProvider(T0);
        var failWithRetryAfter = true;
        var handler = new StubHttpMessageHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromHours(1));
            return response;
        });
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        var first = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, first.Status);
        Assert.Contains("503", first.Error, StringComparison.Ordinal);
        Assert.Equal(1, handler.Calls);

        // Negative cache hit: no network call.
        time.Advance(TimeSpan.FromSeconds(10));
        var second = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, second.Status);
        Assert.Equal(1, handler.Calls);

        // Retry-After of one hour extends negative caching past the 60s default, capped at five minutes (300s).
        time.Advance(TimeSpan.FromSeconds(289));
        var third = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, third.Status);
        Assert.Equal(1, handler.Calls);

        _ = failWithRetryAfter;
        time.Advance(TimeSpan.FromSeconds(1));
        var fourth = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, fourth.Status);
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task Resolve_DefaultNegativeCache_Expires()
    {
        var time = new ManualTimeProvider(T0);
        var fail = true;
        var handler = new StubHttpMessageHandler(_ => fail
            ? new HttpResponseMessage(HttpStatusCode.BadGateway)
            : Ok(Jwks(Key1.Value)));
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint())).Status);
        time.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint())).Status);
        Assert.Equal(1, handler.Calls);

        fail = false;
        time.Advance(TimeSpan.FromSeconds(31));
        var recovered = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.True(recovered.Status == WebBotAuthKeyResolutionStatus.Found, recovered.Error);
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task Resolve_ValidDirectoryWithoutKey_ReplacesCacheWithNotFound()
    {
        var time = new ManualTimeProvider(T0);
        var current = DirectoryVersion.Key1Only;
        var handler = new StubHttpMessageHandler(_ => current switch
        {
            DirectoryVersion.Key1Only => Ok(Jwks(Key1.Value), configure: r => r.Headers.CacheControl = CacheControlHeaderValue.Parse("max-age=30")),
            DirectoryVersion.Key2Only => Ok(Jwks(Key2.Value), configure: r => r.Headers.CacheControl = CacheControlHeaderValue.Parse("max-age=30")),
            _ => Ok(Jwks(Key1.Value, Key2.Value), configure: r => r.Headers.CacheControl = CacheControlHeaderValue.Parse("no-store")),
        });
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, (await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint())).Status);
        Assert.Equal(1, handler.Calls);

        // The refreshed directory no longer contains key 1: the answer is NotFound and the old cache entry is replaced.
        current = DirectoryVersion.Key2Only;
        time.Advance(TimeSpan.FromSeconds(31));
        var removed = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, removed.Status);
        Assert.Equal(2, handler.Calls);

        // The new directory is now cached: key 2 is found without another fetch, and the removed key stays NotFound.
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, (await resolver.ResolveAsync(new Uri(AgentUrl), Key2.Value.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, (await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint())).Status);
        Assert.Equal(2, handler.Calls);

        // A no-store directory is consulted on every request: re-published keys become visible again and removals are immediate.
        current = DirectoryVersion.Both;
        time.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, (await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint())).Status);
        Assert.Equal(3, handler.Calls);

        current = DirectoryVersion.Key2Only;
        var removedAgain = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, removedAgain.Status);
        Assert.Equal(4, handler.Calls);
    }

    [Fact]
    public async Task Resolve_MediaTypeRules_DependOnWellKnownUri()
    {
        var time = new ManualTimeProvider(T0);

        // Well-known directory requires application/http-message-signatures-directory+json.
        using (var handler = new StubHttpMessageHandler(_ => Ok(Jwks(Key1.Value), "application/json")))
        using (var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time))
        {
            var result = await resolver.ResolveAsync(new Uri(WellKnownUrl), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("Content-Type", result.Error, StringComparison.Ordinal);
        }

        // Other identifiers accept any JSON media type.
        foreach (var mediaType in new[] { "application/json", WebBotAuthConstants.DirectoryMediaType })
        {
            using var handler = new StubHttpMessageHandler(_ => Ok(Jwks(Key1.Value), mediaType));
            using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);
            var result = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Status);
        }

        using (var handler = new StubHttpMessageHandler(_ => Ok(Jwks(Key1.Value), "text/plain")))
        using (var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time))
        {
            var result = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("Content-Type", result.Error, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Resolve_Redirects_AreNotFollowed()
    {
        var time = new ManualTimeProvider(T0);
        var handler = new StubHttpMessageHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.Found);
            response.Headers.Location = new Uri("https://other.example/directory");
            return response;
        });
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        var result = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        Assert.Contains("302", result.Error, StringComparison.Ordinal);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Resolve_ResponseSizeLimit_IsEnforcedForDeclaredLengthAndStreamingBodies()
    {
        var time = new ManualTimeProvider(T0);

        // Declared Content-Length above the limit.
        var huge = Jwks(Key1.Value) + new string(' ', 4096);
        using (var handler = new StubHttpMessageHandler(_ => Ok(huge)))
        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            Options(handler: handler, time: time, configure: options => options.MaxResponseBytes = 512),
            handler,
            time))
        {
            var result = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("limit", result.Error, StringComparison.OrdinalIgnoreCase);
        }

        // Unknown length (chunked-style stream): the reader aborts once bytes on the wire exceed the limit.
        using (var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new UnknownLengthContent(Encoding.UTF8.GetBytes(huge), WebBotAuthConstants.DirectoryMediaType),
        }))
        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            Options(handler: handler, time: time, configure: options => options.MaxResponseBytes = 512),
            handler,
            time))
        {
            var result = await resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("limit", result.Error, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Resolve_RejectsMalformedDirectories()
    {
        var time = new ManualTimeProvider(T0);

        async Task<WebBotAuthKeyResolution> ResolveWith(Func<HttpResponseMessage> response, Action<WebBotAuthDirectoryOptions>? configure = null, string url = AgentUrl, string? keyId = null)
        {
            using var handler = new StubHttpMessageHandler(_ => response());
            using var resolver = new WebBotAuthDirectoryKeyResolver(
                Options(handler: handler, time: time, configure: configure),
                handler,
                time);
            return await resolver.ResolveAsync(new Uri(url), keyId ?? Key1.Value.ComputeThumbprint());
        }

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await ResolveWith(() => Ok("{not json"))).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, (await ResolveWith(() => Ok("{\"keys\":[]}"))).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await ResolveWith(() => Ok("{\"nope\":[]}"))).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await ResolveWith(() => Ok(Jwks(Key1.Value, Key2.Value)), configure: options => options.MaxKeys = 1)).Status);

        // Non-UTF-8 bytes are rejected.
        var invalidUtf8 = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[] { 0xff, 0xfe, 0xfd }) };
        invalidUtf8.Content.Headers.ContentType = new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await ResolveWith(() => invalidUtf8)).Status);

        // Symmetric keys must never appear in a directory.
        var oct = new JsonWebKey { Kty = "oct", K = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Kid = "symmetric" };
        var octResult = await ResolveWith(() => Ok(Jwks(oct)));
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, octResult.Status);
        Assert.Contains("symmetric", octResult.Error, StringComparison.OrdinalIgnoreCase);

        // A key with malformed key material fails JWKS parsing.
        var bad = new JsonWebKey { Kty = "OKP", Crv = "Ed25519", X = "not-base64!", Kid = "bad" };
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await ResolveWith(() => Ok(Jwks(bad)))).Status);
    }

    [Fact]
    public async Task Resolve_WellKnownDirectory_AcceptsOperatorKidLabels_AndStrictModeRequiresThumbprint()
    {
        var time = new ManualTimeProvider(T0);

        // A published key whose operator label is not its thumbprint is accepted in the default
        // interoperable mode; strict draft-01 mode rejects the directory.
        var wrongKid = Key1.Value.ToPublic();
        wrongKid.Kid = "operator-label";
        using (var handler = new StubHttpMessageHandler(_ => Ok(Jwks(wrongKid))))
        using (var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time))
        {
            var result = await resolver.ResolveAsync(new Uri(WellKnownUrl), wrongKid.ComputeThumbprint());
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
            var byOperatorLabel = await resolver.ResolveAsync(new Uri(WellKnownUrl), "operator-label");
            Assert.True(byOperatorLabel.Status == WebBotAuthKeyResolutionStatus.Found, byOperatorLabel.Error);
        }

        using (var handler = new StubHttpMessageHandler(_ => Ok(Jwks(wrongKid))))
        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            Options(handler: handler, time: time, configure: options => options.StrictDraft01 = true),
            handler,
            time))
        {
            var result = await resolver.ResolveAsync(new Uri(WellKnownUrl), wrongKid.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("thumbprint", result.Error, StringComparison.OrdinalIgnoreCase);
        }

        // A well-known key without kid is addressed by its thumbprint and accepted.
        var noKid = Key1.Value.ToPublic();
        noKid.Kid = null;
        using (var handler = new StubHttpMessageHandler(_ => Ok(Jwks(noKid))))
        using (var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time))
        {
            var result = await resolver.ResolveAsync(new Uri(WellKnownUrl), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Status);

            var byUnknown = await resolver.ResolveAsync(new Uri(WellKnownUrl), "some-kid");
            Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, byUnknown.Status);
        }
    }

    [Fact]
    public async Task Resolve_NonWellKnownDirectory_MatchesKidOrThumbprint()
    {
        var time = new ManualTimeProvider(T0);
        var key = Key1.Value.ToPublic();
        key.Kid = "my-key";
        var handler = new StubHttpMessageHandler(_ => Ok(Jwks(key)));
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, (await resolver.ResolveAsync(new Uri(AgentUrl), "my-key")).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, (await resolver.ResolveAsync(new Uri(AgentUrl), key.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, (await resolver.ResolveAsync(new Uri(AgentUrl), "other")).Status);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Resolve_FiltersKeysByUseNbfAndExp()
    {
        var time = new ManualTimeProvider(T0);
        var nowSeconds = T0.ToUnixTimeSeconds();
        var enc = Key1.Value.ToPublic();
        enc.Use = "enc";
        var future = Key2.Value.ToPublic();
        future.Nbf = nowSeconds + 60;
        var expired = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        expired.Exp = nowSeconds;
        var valid = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        valid.Nbf = nowSeconds - 10;
        valid.Exp = nowSeconds + 3600;

        var handler = new StubHttpMessageHandler(_ => Ok(Jwks(enc, future, expired, valid)));
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, (await resolver.ResolveAsync(new Uri(AgentUrl), enc.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, (await resolver.ResolveAsync(new Uri(AgentUrl), future.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, (await resolver.ResolveAsync(new Uri(AgentUrl), expired.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, (await resolver.ResolveAsync(new Uri(AgentUrl), valid.ComputeThumbprint())).Status);
        Assert.Equal(1, handler.Calls);

        // Once nbf has passed, the future key becomes usable from the cached directory.
        time.Advance(TimeSpan.FromSeconds(60));
        var futureResult = await resolver.ResolveAsync(new Uri(AgentUrl), future.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, futureResult.Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, (await resolver.ResolveAsync(new Uri(AgentUrl), expired.ComputeThumbprint())).Status);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Resolve_BlockedLiteralAddresses_FailWithoutNetworkAccess()
    {
        var time = new ManualTimeProvider(T0);
        var handler = new StubHttpMessageHandler(_ => Ok(Jwks(Key1.Value)));
        using var resolver = new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions(), handler, time);

        foreach (var url in new[]
                 {
                     "https://127.0.0.1/.well-known/http-message-signatures-directory",
                     "https://10.0.0.5/agent",
                     "https://172.16.5.4/agent",
                     "https://192.168.1.10/agent",
                     "https://169.254.169.254/latest/meta-data",
                     "https://[::1]/agent",
                     "https://[fe80::1]/agent",
                     "https://[fc00::1]/agent",
                     "https://[::ffff:127.0.0.1]/agent",
                 })
        {
            var result = await resolver.ResolveAsync(new Uri(url), Key1.Value.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("non-public", result.Error, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(0, handler.Calls);

        // A public literal address is allowed.
        var publicResult = await resolver.ResolveAsync(new Uri("https://93.184.216.34/agent"), Key1.Value.ComputeThumbprint());
        Assert.True(publicResult.Status == WebBotAuthKeyResolutionStatus.Found, publicResult.Error);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Resolve_InvalidAgentUrlOrKeyId_FailsWithoutNetworkAccess()
    {
        var time = new ManualTimeProvider(T0);
        var handler = new StubHttpMessageHandler(_ => Ok(Jwks(Key1.Value)));
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await resolver.ResolveAsync(new Uri("http://agent.example/directory"), Key1.Value.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await resolver.ResolveAsync(new Uri("https://user:pass@agent.example/directory"), Key1.Value.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await resolver.ResolveAsync(new Uri("https://agent.example/directory#fragment"), Key1.Value.ComputeThumbprint())).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await resolver.ResolveAsync(new Uri(AgentUrl), string.Empty)).Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, (await resolver.ResolveAsync(new Uri(AgentUrl), new string('a', 300))).Status);
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public async Task Resolve_QueryIsPartOfFetchButNotIdentifierOrCacheKey()
    {
        var time = new ManualTimeProvider(T0);
        var observedUris = new List<Uri>();
        var handler = new StubHttpMessageHandler(request =>
        {
            observedUris.Add(request.RequestUri!);
            return Ok(Jwks(Key1.Value), configure: r => r.Headers.CacheControl = CacheControlHeaderValue.Parse("max-age=60"));
        });
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        var first = await resolver.ResolveAsync(new Uri("https://agent.example/directory?v=1"), Key1.Value.ComputeThumbprint());
        var second = await resolver.ResolveAsync(new Uri("https://agent.example/directory?v=2"), Key1.Value.ComputeThumbprint());
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, first.Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, second.Status);
        Assert.Equal(1, handler.Calls);
        Assert.Equal("https://agent.example/directory?v=1", observedUris[0].AbsoluteUri);
    }

    [Fact]
    public async Task Resolve_ConcurrentCallers_ShareOneFetch_AndCancellationDoesNotPoisonWaiters()
    {
        var time = new ManualTimeProvider(T0);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        var handler = new StubHttpMessageHandler(async (_, _) =>
        {
            Interlocked.Increment(ref calls);
            entered.TrySetResult();
            await release.Task.ConfigureAwait(false);
            return Ok(Jwks(Key1.Value, Key2.Value));
        });
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);

        var owner = resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint()).AsTask();
        await entered.Task;

        using var cts = new CancellationTokenSource();
        var cancelledWaiter = resolver.ResolveAsync(new Uri(AgentUrl), Key2.Value.ComputeThumbprint(), cts.Token).AsTask();
        var extraWaiters = Enumerable.Range(0, 4)
            .Select(_ => resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint()).AsTask())
            .ToArray();

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelledWaiter);

        release.TrySetResult();
        var results = await Task.WhenAll(extraWaiters.Append(owner));
        Assert.All(results, result =>
        {
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        });
        Assert.Equal(1, Volatile.Read(ref calls));
    }

    [Fact]
    public async Task Resolve_PreCancelledToken_Throws()
    {
        var time = new ManualTimeProvider(T0);
        var handler = new StubHttpMessageHandler(_ => Ok(Jwks(Key1.Value)));
        using var resolver = new WebBotAuthDirectoryKeyResolver(Options(handler: handler, time: time), handler, time);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            resolver.ResolveAsync(new Uri(AgentUrl), Key1.Value.ComputeThumbprint(), cts.Token).AsTask());
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public void Options_OutOfRange_AreRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions { MaxResponseBytes = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions { MaxKeys = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions { MaxConcurrentFetches = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions { NegativeCacheDuration = TimeSpan.FromMinutes(6) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions { RequestTimeout = TimeSpan.Zero }));
    }

    [Theory]
    [InlineData("0.0.0.0", true)]
    [InlineData("10.1.2.3", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("100.127.255.254", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.255.255.254", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.254", true)]
    [InlineData("192.0.0.1", true)]
    [InlineData("192.0.2.1", true)]
    [InlineData("192.168.0.1", true)]
    [InlineData("198.18.0.1", true)]
    [InlineData("198.51.100.1", true)]
    [InlineData("203.0.113.1", true)]
    [InlineData("224.0.0.1", true)]
    [InlineData("255.255.255.255", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("93.184.216.34", false)]
    [InlineData("100.63.255.255", false)]
    [InlineData("172.15.255.255", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("::", true)]
    [InlineData("::1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fd12:3456::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fec0::1", true)]
    [InlineData("ff02::1", true)]
    [InlineData("2001:db8::1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("::ffff:8.8.8.8", false)]
    [InlineData("64:ff9b::7f00:1", true)]
    [InlineData("64:ff9b::808:808", false)]
    [InlineData("2002:7f00:1::", true)]
    [InlineData("2002:0808:0808::", false)]
    [InlineData("2606:4700:4700::1111", false)]
    [InlineData("2001:4860:4860::8888", false)]
    public void NetworkGuard_BlocksNonPublicRanges(string address, bool blocked)
    {
        Assert.Equal(blocked, WebBotAuthNetworkGuard.IsBlockedAddress(IPAddress.Parse(address)));
    }

    private enum DirectoryVersion
    {
        Key1Only,
        Key2Only,
        Both,
    }

    private static WebBotAuthDirectoryOptions Options(
        StubHttpMessageHandler handler,
        ManualTimeProvider time,
        Action<WebBotAuthDirectoryOptions>? configure = null)
    {
        _ = handler;
        _ = time;
        var options = new WebBotAuthDirectoryOptions
        {
            AllowPrivateNetwork = true,
        };
        configure?.Invoke(options);
        return options;
    }

    private static string Jwks(params JsonWebKey[] keys) =>
        new JsonWebKeySet(keys.Select(key => key.ToPublic())).ToJson();

    private static HttpResponseMessage Ok(
        string json,
        string mediaType = WebBotAuthConstants.DirectoryMediaType,
        Action<HttpResponseMessage>? configure = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8),
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType) { CharSet = "utf-8" };
        configure?.Invoke(response);
        return response;
    }

    private static HttpResponseMessage NotModified(string etag, string cacheControl)
    {
        var response = new HttpResponseMessage(HttpStatusCode.NotModified);
        response.Headers.ETag = new EntityTagHeaderValue(etag);
        response.Headers.CacheControl = CacheControlHeaderValue.Parse(cacheControl);
        return response;
    }

    private sealed class UnknownLengthContent : HttpContent
    {
        private readonly byte[] _data;

        public UnknownLengthContent(byte[] data, string mediaType)
        {
            _data = data;
            Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(_data, 0, _data.Length).ConfigureAwait(false);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
