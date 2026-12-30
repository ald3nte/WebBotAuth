using System.Net;
using System.Net.Http.Headers;
using System.Text;
using WebBotAuth;
using Xunit;

namespace WebBotAuth.Tests;

[Collection("WebBotAuth diagnostics")]
public sealed class DiagnosticsDirectoryTests
{
    private static readonly Uri AgentUri = new("https://agent.example/directory");
    private static readonly Uri WellKnownAgentUri = new("https://agent.example/.well-known/http-message-signatures-directory");

    [Fact]
    public async Task NegativeCacheWithStaleEntry_EmitsNegativeAndStaleOnError()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();
        var json = DiagnosticsRequests.DirectoryJson(key);
        var calls = 0;
        var handler = new StubHttpMessageHandler(_ =>
        {
            calls++;
            if (calls == 1)
            {
                var ok = DiagnosticsRequests.DirectoryResponse(json);
                ok.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.Zero };
                return ok;
            }

            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        });
        using var resolver = CreateResolver(handler);
        using var capture = new DiagnosticsCapture();

        var first = await resolver.ResolveAsync(AgentUri, thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, first.Status);
        var firstFetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Equal("ok", firstFetch.Tags["result"]);
        Assert.False(firstFetch.Tags.ContainsKey("failure"));
        Assert.False(firstFetch.Tags.ContainsKey("http_status_code"));
        var firstSpan = capture.SingleActivity("WebBotAuth.DirectoryFetch");
        Assert.Equal("ok", firstSpan.Tags["webbotauth.directory.result"]);
        Assert.Equal(false, firstSpan.Tags["webbotauth.directory.conditional"]);
        Assert.Equal(200, firstSpan.Tags["webbotauth.directory.http_status_code"]);
        Assert.Equal(1, firstSpan.Tags["webbotauth.directory.key_count"]);
        Assert.False(firstSpan.Tags.ContainsKey("webbotauth.directory.failure"));
        Assert.Equal(System.Diagnostics.ActivityStatusCode.Unset, firstSpan.Status);
        capture.Clear();

        var second = await resolver.ResolveAsync(AgentUri, thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, second.Status);
        Assert.Equal(
            new[] { "miss", "stale_on_error" },
            capture.MeasurementsFor("webbotauth.directory.cache").Select(measurement => (string)measurement.Tags["state"]!).ToArray());
        var failedFetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Equal("failed", failedFetch.Tags["result"]);
        Assert.Equal("http_status", failedFetch.Tags["failure"]);
        Assert.Equal(500, failedFetch.Tags["http_status_code"]);
        capture.Clear();

        var third = await resolver.ResolveAsync(AgentUri, thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, third.Status);
        Assert.Equal(
            new[] { "negative", "stale_on_error" },
            capture.MeasurementsFor("webbotauth.directory.cache").Select(measurement => (string)measurement.Tags["state"]!).ToArray());
        Assert.Equal(2, calls);
        Assert.Empty(capture.FetchActivities);
        Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
    }

    [Fact]
    public async Task FreshCacheHit_EmitsHitAndNoFetch()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();
        var handler = new StubHttpMessageHandler(_ => DiagnosticsRequests.DirectoryResponse(DiagnosticsRequests.DirectoryJson(key)));
        using var resolver = CreateResolver(handler);
        using var capture = new DiagnosticsCapture();

        var first = await resolver.ResolveAsync(AgentUri, thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, first.Status);
        capture.Clear();

        var second = await resolver.ResolveAsync(AgentUri, thumbprint);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, second.Status);
        Assert.Equal(1, handler.Calls);
        var hit = Assert.Single(capture.MeasurementsFor("webbotauth.directory.cache"));
        Assert.Equal("hit", hit.Tags["state"]);
        Assert.Empty(capture.FetchActivities);
        Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
    }

    [Fact]
    public async Task StaleOnError_OnFailedFetch_EmitsMissAndStaleOnError()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();
        var calls = 0;
        var handler = new StubHttpMessageHandler(_ =>
        {
            calls++;
            if (calls == 1)
            {
                var ok = DiagnosticsRequests.DirectoryResponse(DiagnosticsRequests.DirectoryJson(key));
                ok.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.Zero };
                return ok;
            }

            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        });
        using var resolver = CreateResolver(handler);
        using var capture = new DiagnosticsCapture();
        var first = await resolver.ResolveAsync(AgentUri, thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, first.Status);
        capture.Clear();

        var second = await resolver.ResolveAsync(AgentUri, thumbprint);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, second.Status);
        var states = capture.MeasurementsFor("webbotauth.directory.cache").Select(measurement => (string)measurement.Tags["state"]!).ToArray();
        Assert.Equal(new[] { "miss", "stale_on_error" }, states);
        var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Equal("failed", fetch.Tags["result"]);
        Assert.Equal("http_status", fetch.Tags["failure"]);
        Assert.Equal(500, fetch.Tags["http_status_code"]);
    }

    [Fact]
    public async Task NegativeCacheHit_EmitsNegativeWithoutFetch()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadGateway));
        using var resolver = CreateResolver(handler);
        using var capture = new DiagnosticsCapture();

        var first = await resolver.ResolveAsync(AgentUri, thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, first.Status);
        Assert.Equal("Directory returned HTTP 502.", first.Error);
        capture.Clear();

        var second = await resolver.ResolveAsync(AgentUri, thumbprint);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, second.Status);
        Assert.Equal(1, handler.Calls);
        var state = Assert.Single(capture.MeasurementsFor("webbotauth.directory.cache"));
        Assert.Equal("negative", state.Tags["state"]);
        Assert.Empty(capture.FetchActivities);
        Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
    }

    [Fact]
    public async Task ConditionalNotModified_EmitsNotModified304WithoutKeyCount()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();
        var json = DiagnosticsRequests.DirectoryJson(key);
        var calls = 0;
        var handler = new StubHttpMessageHandler(request =>
        {
            calls++;
            if (calls == 1)
            {
                var ok = DiagnosticsRequests.DirectoryResponse(json);
                ok.Headers.ETag = new EntityTagHeaderValue("\"v1\"");
                ok.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.Zero };
                return ok;
            }

            Assert.Contains("\"v1\"", request.Headers.IfNoneMatch.ToString());
            var notModified = new HttpResponseMessage(HttpStatusCode.NotModified);
            notModified.Headers.ETag = new EntityTagHeaderValue("\"v1\"");
            notModified.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = TimeSpan.FromMinutes(1) };
            return notModified;
        });
        using var resolver = CreateResolver(handler);
        using var capture = new DiagnosticsCapture();
        var first = await resolver.ResolveAsync(AgentUri, thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, first.Status);
        capture.Clear();

        var second = await resolver.ResolveAsync(AgentUri, thumbprint);

        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, second.Status);
        var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Equal("not_modified", fetch.Tags["result"]);
        Assert.False(fetch.Tags.ContainsKey("failure"));
        Assert.False(fetch.Tags.ContainsKey("http_status_code"));
        var span = capture.SingleActivity("WebBotAuth.DirectoryFetch");
        Assert.Equal("not_modified", span.Tags["webbotauth.directory.result"]);
        Assert.Equal(true, span.Tags["webbotauth.directory.conditional"]);
        Assert.Equal(304, span.Tags["webbotauth.directory.http_status_code"]);
        Assert.False(span.Tags.ContainsKey("webbotauth.directory.key_count"));
        Assert.False(span.Tags.ContainsKey("webbotauth.directory.failure"));
        Assert.Equal(System.Diagnostics.ActivityStatusCode.Unset, span.Status);
        var duration = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
        Assert.Equal("not_modified", duration.Tags["result"]);
        Assert.True(duration.Value >= 0);
        var cacheState = Assert.Single(capture.MeasurementsFor("webbotauth.directory.cache"));
        Assert.Equal("miss", cacheState.Tags["state"]);
    }

    [Fact]
    public async Task FetchFailure_HttpStatus_EmitsStatusReasonAndCode()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        using var resolver = CreateResolver(handler);
        using var capture = new DiagnosticsCapture();

        var result = await resolver.ResolveAsync(AgentUri, key.ComputeThumbprint());

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        Assert.Equal("Directory returned HTTP 404.", result.Error);
        var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Equal("failed", fetch.Tags["result"]);
        Assert.Equal("http_status", fetch.Tags["failure"]);
        Assert.Equal(404, fetch.Tags["http_status_code"]);
        var span = capture.SingleActivity("WebBotAuth.DirectoryFetch");
        Assert.Equal("failed", span.Tags["webbotauth.directory.result"]);
        Assert.Equal("http_status", span.Tags["webbotauth.directory.failure"]);
        Assert.Equal(404, span.Tags["webbotauth.directory.http_status_code"]);
        Assert.Equal(false, span.Tags["webbotauth.directory.conditional"]);
        Assert.Equal(System.Diagnostics.ActivityStatusCode.Error, span.Status);
        Assert.Equal("directory fetch failed", span.StatusDescription);
        var duration = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
        Assert.Equal("failed", duration.Tags["result"]);
        Assert.True(duration.Value >= 0);
    }

    [Fact]
    public async Task FetchFailure_EachClassificationIsPinned()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();
        var json = DiagnosticsRequests.DirectoryJson(key);

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ => DiagnosticsRequests.DirectoryResponse(json, "text/plain")),
            "content_type",
            200,
            statusInMetric: false,
            "Directory response has an unacceptable Content-Type 'text/plain'.");

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ => DiagnosticsRequests.DirectoryResponse(json)),
            "too_large",
            200,
            statusInMetric: false,
            "Directory response exceeds the 8 byte limit.",
            options => options.MaxResponseBytes = 8);

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ => DiagnosticsRequests.DirectoryResponse("not-json")),
            "invalid_json",
            200,
            statusInMetric: false,
            null);

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ =>
            {
                var response = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(new byte[] { 0xFF, 0xFE, 0xFD }),
                };
                response.Content.Headers.ContentType = new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType);
                return response;
            }),
            "invalid_json",
            200,
            statusInMetric: false,
            "Directory response body is not valid UTF-8.");

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ => DiagnosticsRequests.DirectoryResponse("{\"keys\":[{\"kty\":\"oct\",\"kid\":\"sym\",\"k\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}")),
            "invalid_key",
            200,
            statusInMetric: false,
            "Malformed key directory: Key directories must not publish symmetric keys.");

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ =>
            {
                var response = DiagnosticsRequests.DirectoryResponse(json);
                response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:");
                return response;
            }),
            "proof_invalid",
            200,
            statusInMetric: false,
            "Directory response signature is invalid: Signature-Input and Signature must both be present.");

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ => throw new HttpRequestException("connection refused")),
            "network",
            expectedStatusCode: null,
            statusInMetric: false,
            "Directory fetch failed: connection refused");

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.NotModified)),
            "other",
            304,
            statusInMetric: false,
            "Directory returned HTTP 304 to an unconditional request.");

        await AssertFailureAsync(
            new StubHttpMessageHandler(_ => throw new InvalidOperationException("handler broke")),
            "other",
            expectedStatusCode: null,
            statusInMetric: false,
            "Directory fetch failed: handler broke");

        using (var capture = new DiagnosticsCapture())
        {
            var handler = new StubHttpMessageHandler(_ => throw new ArgumentException("unexpected"));
            using var resolver = CreateResolver(handler);
            var result = await resolver.ResolveAsync(AgentUri, thumbprint);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Equal("Directory fetch failed: unexpected", result.Error);
            var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
            Assert.Equal("failed", fetch.Tags["result"]);
            Assert.Equal("other", fetch.Tags["failure"]);
            Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
        }

        using (var capture = new DiagnosticsCapture())
        {
            var strictKey = key.ToPublic();
            strictKey.Kid = "short-kid";
            var handler = new StubHttpMessageHandler(_ => DiagnosticsRequests.DirectoryResponse(
                DiagnosticsRequests.DirectoryJson(strictKey)));
            using var resolver = CreateResolver(handler, options => options.StrictDraft01 = true);
            var result = await resolver.ResolveAsync(WellKnownAgentUri, strictKey.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
            Assert.Equal("failed", fetch.Tags["result"]);
            Assert.Equal("invalid_key", fetch.Tags["failure"]);
            var span = capture.SingleActivity("WebBotAuth.DirectoryFetch");
            Assert.Equal("invalid_key", span.Tags["webbotauth.directory.failure"]);
        }
    }

    [Fact]
    public async Task FetchFailure_SlotTimeoutAndTimeout_AreClassifiedWithDuration()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();

        using (var capture = new DiagnosticsCapture())
        {
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var handler = new StubHttpMessageHandler(async (request, _) =>
            {
                if (request.RequestUri == AgentUri)
                {
                    started.TrySetResult();
                    await release.Task;
                }

                return DiagnosticsRequests.DirectoryResponse(DiagnosticsRequests.DirectoryJson(key));
            });
            using var resolver = CreateResolver(
                handler,
                options =>
                {
                    options.MaxConcurrentFetches = 1;
                    options.RequestTimeout = TimeSpan.FromMilliseconds(100);
                });
            var firstTask = resolver.ResolveAsync(AgentUri, thumbprint).AsTask();
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            capture.Clear();

            var second = await resolver.ResolveAsync(new Uri("https://other.example/directory"), thumbprint);

            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, second.Status);
            Assert.Equal("Timed out waiting for a directory fetch slot.", second.Error);
            var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
            Assert.Equal("failed", fetch.Tags["result"]);
            Assert.Equal("slot_timeout", fetch.Tags["failure"]);
            Assert.False(fetch.Tags.ContainsKey("http_status_code"));
            var span = capture.SingleActivity("WebBotAuth.DirectoryFetch");
            Assert.Equal("slot_timeout", span.Tags["webbotauth.directory.failure"]);
            Assert.Equal(false, span.Tags["webbotauth.directory.conditional"]);
            Assert.False(span.Tags.ContainsKey("webbotauth.directory.http_status_code"));
            Assert.Equal(System.Diagnostics.ActivityStatusCode.Error, span.Status);
            Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
            release.SetResult();
            _ = await firstTask;
        }

        using (var capture = new DiagnosticsCapture())
        {
            var handler = new StubHttpMessageHandler(async (_, cancellationToken) =>
            {
                await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken);
                throw new InvalidOperationException("unreachable");
            });
            using var resolver = CreateResolver(handler, options => options.RequestTimeout = TimeSpan.FromMilliseconds(100));

            var result = await resolver.ResolveAsync(AgentUri, thumbprint);

            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Equal("Directory fetch timed out.", result.Error);
            var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
            Assert.Equal("failed", fetch.Tags["result"]);
            Assert.Equal("timeout", fetch.Tags["failure"]);
            Assert.False(fetch.Tags.ContainsKey("http_status_code"));
            var span = capture.SingleActivity("WebBotAuth.DirectoryFetch");
            Assert.Equal("timeout", span.Tags["webbotauth.directory.failure"]);
            Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
        }
    }

    [Fact]
    public async Task BlockedLiteralIp_EmitsNoSpanOrHistogramAndNeverCallsHandler()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var handler = new StubHttpMessageHandler(_ => throw new InvalidOperationException("must not be called"));
        using var resolver = CreateResolver(handler, options => options.AllowPrivateNetwork = false);
        using var capture = new DiagnosticsCapture();

        var result = await resolver.ResolveAsync(new Uri("https://127.0.0.1/directory"), key.ComputeThumbprint());

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        Assert.Equal("The Signature-Agent host is a non-public IP address.", result.Error);
        Assert.Equal(0, handler.Calls);
        Assert.Equal(new[] { "miss" }, capture.MeasurementsFor("webbotauth.directory.cache").Select(m => (string)m.Tags["state"]!).ToArray());
        var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Equal("failed", fetch.Tags["result"]);
        Assert.Equal("blocked_address", fetch.Tags["failure"]);
        Assert.Empty(capture.FetchActivities);
        Assert.Empty(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
    }

    [Fact]
    public async Task FetchDuration_IsPositiveWithSmallDelay()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var handler = new StubHttpMessageHandler(async (_, _) =>
        {
            await Task.Delay(20);
            return DiagnosticsRequests.DirectoryResponse(DiagnosticsRequests.DirectoryJson(key));
        });
        using var resolver = CreateResolver(handler);
        using var capture = new DiagnosticsCapture();

        var result = await resolver.ResolveAsync(AgentUri, key.ComputeThumbprint());

        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Status);
        var duration = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
        Assert.True(duration.Value > 0);
        Assert.Equal("ok", duration.Tags["result"]);
    }

    [Fact]
    public async Task EarlyInvalidUrlOrKeyId_EmitsNoDiagnostics()
    {
        using var capture = new DiagnosticsCapture();
        var handler = new StubHttpMessageHandler(_ => throw new InvalidOperationException("must not be called"));
        using var resolver = CreateResolver(handler);

        var invalidUrl = await resolver.ResolveAsync(new Uri("http://insecure.example/directory"), "key");
        var emptyKeyId = await resolver.ResolveAsync(AgentUri, string.Empty);
        var longKeyId = await resolver.ResolveAsync(AgentUri, new string('k', 257));

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, invalidUrl.Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, emptyKeyId.Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, longKeyId.Status);
        Assert.Empty(capture.Activities);
        Assert.Empty(capture.Measurements);
    }

    [Fact]
    public async Task CoalescedWaiters_EmitNMissesAndOneFetchUnderOneVerifySpan()
    {
        const int waiters = 4;
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var publicKey = key;
        var json = DiagnosticsRequests.DirectoryJson(publicKey);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new StubHttpMessageHandler(async (_, _) =>
        {
            started.TrySetResult();
            await release.Task;
            return DiagnosticsRequests.DirectoryResponse(json);
        });
        var options = new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true };
        using var resolver = new WebBotAuthDirectoryKeyResolver(options, handler, new ManualTimeProvider(DiagnosticsRequests.T0));
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);
        var messages = Enumerable.Range(0, waiters)
            .Select(_ => DiagnosticsRequests.CreateSignedRequest(privateKey, AgentUri))
            .ToArray();
        using var capture = new DiagnosticsCapture();

        var tasks = messages.Select(message => verifier.VerifyAsync(message).AsTask()).ToArray();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(200);
        release.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.All(results, result => Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail));
        Assert.Equal(1, handler.Calls);
        var verifyActivities = capture.VerifyActivities;
        Assert.Equal(waiters, verifyActivities.Count);
        var cacheStates = capture.MeasurementsFor("webbotauth.directory.cache")
            .Where(measurement => measurement.Tags["state"] is "miss")
            .ToArray();
        Assert.Equal(waiters, cacheStates.Length);
        Assert.Single(capture.FetchActivities);
        var fetchSpan = capture.FetchActivities[0];
        Assert.Contains(verifyActivities, verify => verify.SpanId == fetchSpan.ParentSpanId);
        Assert.Equal(verifyActivities.Single(verify => verify.SpanId == fetchSpan.ParentSpanId).TraceId, fetchSpan.TraceId);
        Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
        Assert.Equal("ok", capture.MeasurementsFor("webbotauth.directory.fetches")[0].Tags["result"]);
    }

    private static async Task AssertFailureAsync(
        StubHttpMessageHandler handler,
        string expectedFailure,
        int? expectedStatusCode,
        bool statusInMetric,
        string? expectedError,
        Action<WebBotAuthDirectoryOptions>? configure = null)
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        using var capture = new DiagnosticsCapture();
        using var resolver = CreateResolver(handler, configure);

        var result = await resolver.ResolveAsync(AgentUri, key.ComputeThumbprint());

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        if (expectedError is not null)
        {
            Assert.Equal(expectedError, result.Error);
        }

        var fetch = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetches"));
        Assert.Equal("failed", fetch.Tags["result"]);
        Assert.Equal(expectedFailure, fetch.Tags["failure"]);
        if (statusInMetric && expectedStatusCode is { } metricCode)
        {
            Assert.Equal(metricCode, fetch.Tags["http_status_code"]);
        }
        else
        {
            Assert.False(fetch.Tags.ContainsKey("http_status_code"));
        }

        var span = capture.SingleActivity("WebBotAuth.DirectoryFetch");
        Assert.Equal("failed", span.Tags["webbotauth.directory.result"]);
        Assert.Equal(expectedFailure, span.Tags["webbotauth.directory.failure"]);
        if (expectedStatusCode is { } code)
        {
            Assert.Equal(code, span.Tags["webbotauth.directory.http_status_code"]);
        }
        else
        {
            Assert.False(span.Tags.ContainsKey("webbotauth.directory.http_status_code"));
        }

        Assert.Equal(System.Diagnostics.ActivityStatusCode.Error, span.Status);
        Assert.Equal("directory fetch failed", span.StatusDescription);
        var duration = Assert.Single(capture.MeasurementsFor("webbotauth.directory.fetch.duration"));
        Assert.Equal("failed", duration.Tags["result"]);
    }

    private static WebBotAuthDirectoryKeyResolver CreateResolver(
        StubHttpMessageHandler handler,
        Action<WebBotAuthDirectoryOptions>? configure = null)
    {
        var options = new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true };
        configure?.Invoke(options);
        return new WebBotAuthDirectoryKeyResolver(options, handler, new ManualTimeProvider(DiagnosticsRequests.T0));
    }
}
