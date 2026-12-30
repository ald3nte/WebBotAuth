using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using WebBotAuth;
using WebBotAuth.AspNetCore;
using Xunit;

namespace WebBotAuth.Tests;

[Collection("WebBotAuth diagnostics")]
public sealed class DiagnosticsRedactionTests
{
    private const string Marker = DiagnosticsCanary.Marker;

    [Fact]
    public async Task VerifiedRequest_WithCanaryEverywhere_RedactsAndPinsNormalizedAgent()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var publicKey = key;
        publicKey.Kid = Marker;
        var agentUri = new Uri($"https://agent.example/directory?probe={Marker}");
        var resolver = new InMemoryWebBotAuthKeyResolver()
            .Add(agentUri, publicKey)
            .Add(agentUri, Marker, publicKey);
        var time = new ManualTimeProvider(DiagnosticsRequests.T0);
        using var capture = new DiagnosticsCapture();
        using var provider = new CapturingLoggerProvider();
        using var factory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Debug);
            builder.AddProvider(provider);
        });
        var middleware = new WebBotAuthMiddleware(
            _ => Task.CompletedTask,
            resolver,
            new WebBotAuthMiddlewareOptions
            {
                Policy = WebBotAuthRequestPolicy.RequireVerified,
                Verification = new WebBotAuthVerificationOptions { EnableReplayProtection = true },
            },
            replayCache: null,
            timeProvider: time,
            logger: factory.CreateLogger<WebBotAuthMiddleware>());
        var target = new Uri($"https://origin.example/ingest?secret={Marker}");
        var body = Encoding.UTF8.GetBytes($"{{\"probe\":\"{Marker}\"}}");
        var message = DiagnosticsRequests.CreateSignedRequest(
            privateKey,
            agentUri,
            label: $"sig-{Marker}",
            nonce: $"nonce-{Marker}",
            generateNonce: false,
            created: DiagnosticsRequests.T0,
            lifetime: TimeSpan.FromMinutes(5),
            method: "POST",
            target: target,
            body: body,
            extraHeaders: new Dictionary<string, string>
            {
                ["Authorization"] = "Bearer " + Marker,
                ["X-Canary"] = Marker,
            });

        await middleware.InvokeAsync(CreateContext(message));

        var result = capture.SingleActivity("WebBotAuth.Verify");
        Assert.Equal("verified", result.Tags["webbotauth.outcome"]);
        Assert.Equal("https://agent.example/directory", result.Tags["webbotauth.agent.identifier"]);
        Assert.DoesNotContain("keyid", string.Join("|", result.Tags.Keys), StringComparison.OrdinalIgnoreCase);
        AssertNoMarker(capture, provider, Marker);
        AssertClosedMeterTags(capture);
        var logs = Assert.Single(provider.Entries);
        Assert.Equal(
            new[] { "AgentIdentifier", "Code", "Outcome", "Policy", "SignatureCount" },
            logs.StateValues.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
        Assert.Equal("verified", logs.StateValues["Outcome"]);
        Assert.Equal("https://agent.example/directory", logs.StateValues["AgentIdentifier"]);
        Assert.DoesNotContain("keyid", logs.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("nonce", logs.Message, StringComparison.OrdinalIgnoreCase);

        // Verify the keyid canary path separately (still verified, still never emitted).
        using var capture2 = new DiagnosticsCapture();
        var keyIdMessage = DiagnosticsRequests.CreateEd25519RequestWithKeyId(
            privateKey,
            agentUri,
            Marker,
            $"sig-{Marker}",
            nonce: $"nonce-{Marker}");
        var verifier = DiagnosticsRequests.CreateVerifier(
            resolver,
            time: time,
            options: new WebBotAuthVerificationOptions { EnableReplayProtection = false });
        var keyIdResult = await verifier.VerifyAsync(keyIdMessage);
        Assert.True(keyIdResult.IsVerified, keyIdResult.Signatures.FirstOrDefault()?.Detail);
        Assert.Equal(Marker, keyIdResult.Signatures.Single().KeyId);
        AssertNoMarker(capture2, null, Marker);
        AssertClosedMeterTags(capture2);
        var keyIdActivity = capture2.SingleActivity("WebBotAuth.Verify");
        Assert.DoesNotContain("keyid", string.Join("|", keyIdActivity.Tags.Keys), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("https://agent.example/directory", keyIdActivity.Tags["webbotauth.agent.identifier"]);
    }

    [Fact]
    public async Task FailedAndUnverifiedRequests_NeverLeakMarkerOrUnverifiedAgent()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);

        using (var capture = new DiagnosticsCapture())
        {
            var message = DiagnosticsRequests.CreateSignedRequest(
                privateKey,
                new Uri($"https://agent.example/directory?probe={Marker}"),
                label: $"sig-{Marker}",
                nonce: $"nonce-{Marker}",
                generateNonce: false,
                method: "POST",
                target: new Uri($"https://origin.example/ingest?secret={Marker}"),
                body: Encoding.UTF8.GetBytes($"{{\"probe\":\"{Marker}\"}}"),
                extraHeaders: new Dictionary<string, string>
                {
                    ["Authorization"] = "Bearer " + Marker,
                    ["X-Canary"] = Marker,
                });
            DiagnosticsEmissionTests.TamperSignature(message, $"sig-{Marker}");
            var verifier = DiagnosticsRequests.CreateVerifier(resolver);
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("invalid", activity.Tags["webbotauth.outcome"]);
            Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
            AssertNoMarker(capture, null, Marker);
            AssertClosedMeterTags(capture);
        }

        using (var capture = new DiagnosticsCapture())
        {
            var message = DiagnosticsRequests.CreateSignedRequest(
                privateKey,
                new Uri($"https://agent.example/directory?probe={Marker}"),
                nonce: $"nonce-{Marker}",
                generateNonce: false);
            var verifier = DiagnosticsRequests.CreateVerifier(
                new ThrowingResolver(new InvalidOperationException("resolver " + Marker)));
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Unverified, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.KeyResolutionFailed, result.Signatures.Single().Code);
            Assert.Contains(Marker, result.Signatures.Single().Detail ?? string.Empty, StringComparison.Ordinal);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("unverified", activity.Tags["webbotauth.outcome"]);
            Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
            AssertNoMarker(capture, null, Marker);
            AssertClosedMeterTags(capture);
        }
    }

    [Fact]
    public async Task DirectoryFailurePaths_NeverLeakMarkerFromBodyProofOrException()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var thumbprint = key.ComputeThumbprint();

        // Malformed directory body containing the canary.
        using (var capture = new DiagnosticsCapture())
        {
            var handler = new StubHttpMessageHandler(_ =>
                DiagnosticsRequests.DirectoryResponse("{\"keys\":[\"" + Marker + "\"]}"));
            using var resolver = CreateResolver(handler);
            var result = await resolver.ResolveAsync(DiagnosticsRequests.AgentUri, thumbprint);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.NotEmpty(capture.FetchActivities);
            AssertNoMarker(capture, null, Marker);
        }

        // Failing directory proof whose keyid/error carries the canary.
        using (var capture = new DiagnosticsCapture())
        {
            var now = DiagnosticsRequests.T0.ToUnixTimeSeconds();
            var input = $"sig1=(\"@authority\");created={now};expires={now + 300};"
                + $"keyid=\"{Marker}\";alg=\"ed25519\";tag=\"{WebBotAuthConstants.DirectoryTag}\"";
            var handler = new StubHttpMessageHandler(_ =>
            {
                var response = DiagnosticsRequests.DirectoryResponse(DiagnosticsRequests.DirectoryJson(key));
                response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureInputHeader, input);
                response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:");
                return response;
            });
            using var resolver = CreateResolver(handler);
            var result = await resolver.ResolveAsync(DiagnosticsRequests.AgentUri, thumbprint);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains(Marker, result.Error ?? string.Empty, StringComparison.Ordinal);
            AssertNoMarker(capture, null, Marker);
        }

        // Exception message escaping the fetch path carries the canary.
        using (var capture = new DiagnosticsCapture())
        {
            var handler = new StubHttpMessageHandler(_ => throw new InvalidOperationException("directory " + Marker));
            using var resolver = CreateResolver(handler);
            var result = await resolver.ResolveAsync(DiagnosticsRequests.AgentUri, thumbprint);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains(Marker, result.Error ?? string.Empty, StringComparison.Ordinal);
            AssertNoMarker(capture, null, Marker);
        }
    }

    [Fact]
    public async Task MeterTagKeysAndValues_AreClosedSets()
    {
        using var capture = new DiagnosticsCapture();
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var agentUri = new Uri("https://agent.example/directory");
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, key);
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);

        var verified = await verifier.VerifyAsync(DiagnosticsRequests.CreateSignedRequest(privateKey, agentUri, nonce: "n1", generateNonce: false));
        Assert.True(verified.IsVerified);
        var replayed = await verifier.VerifyAsync(DiagnosticsRequests.CreateSignedRequest(privateKey, agentUri, nonce: "n1", generateNonce: false));
        Assert.Equal(WebBotAuthReasonCodes.ReplayDetected, replayed.Signatures.Single().Code);
        var invalid = DiagnosticsRequests.CreateSignedRequest(privateKey, agentUri);
        DiagnosticsEmissionTests.TamperSignature(invalid, "sig1");
        await verifier.VerifyAsync(invalid);

        var dirKey = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var calls = 0;
        var handler = new StubHttpMessageHandler(_ =>
        {
            calls++;
            return calls == 2
                ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : DiagnosticsRequests.DirectoryResponse(DiagnosticsRequests.DirectoryJson(dirKey));
        });
        using var directoryResolver = CreateResolver(handler);
        await directoryResolver.ResolveAsync(DiagnosticsRequests.AgentUri, dirKey.ComputeThumbprint());
        await directoryResolver.ResolveAsync(DiagnosticsRequests.AgentUri, dirKey.ComputeThumbprint());
        await directoryResolver.ResolveAsync(new Uri("https://other.example/directory"), dirKey.ComputeThumbprint());
        await resolver.ResolveAsync(agentUri, key.ComputeThumbprint());

        AssertClosedMeterTags(capture);
    }

    private static void AssertNoMarker(DiagnosticsCapture capture, CapturingLoggerProvider? provider, string marker)
    {
        foreach (var activity in capture.Activities)
        {
            Assert.DoesNotContain(marker, activity.Name, StringComparison.Ordinal);
            Assert.DoesNotContain(marker, activity.StatusDescription ?? string.Empty, StringComparison.Ordinal);
            foreach (var pair in activity.Tags)
            {
                Assert.DoesNotContain(marker, pair.Key, StringComparison.Ordinal);
                Assert.DoesNotContain(marker, Stringify(pair.Value), StringComparison.Ordinal);
            }
        }

        foreach (var measurement in capture.Measurements)
        {
            Assert.DoesNotContain(marker, measurement.InstrumentName, StringComparison.Ordinal);
            foreach (var pair in measurement.Tags)
            {
                Assert.DoesNotContain(marker, pair.Key, StringComparison.Ordinal);
                Assert.DoesNotContain(marker, Stringify(pair.Value), StringComparison.Ordinal);
            }
        }

        if (provider is not null)
        {
            foreach (var entry in provider.Entries)
            {
                Assert.DoesNotContain(marker, entry.Message, StringComparison.Ordinal);
                Assert.DoesNotContain(marker, entry.Category, StringComparison.Ordinal);
                Assert.Null(entry.Exception);
                foreach (var pair in entry.StateValues)
                {
                    Assert.DoesNotContain(marker, pair.Key, StringComparison.Ordinal);
                    Assert.DoesNotContain(marker, Stringify(pair.Value), StringComparison.Ordinal);
                }
            }
        }
    }

    private static string Stringify(object? value) =>
        value is null ? string.Empty : Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;

    private static void AssertClosedMeterTags(DiagnosticsCapture capture)
    {
        var reasonCodes = typeof(WebBotAuthReasonCodes)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral && field.FieldType == typeof(string))
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToHashSet(StringComparer.Ordinal);
        var outcomes = new HashSet<string>(StringComparer.Ordinal) { "not_signed", "verified", "invalid", "unverified" };
        var policies = new HashSet<string>(StringComparer.Ordinal) { "direct", "pass_through", "require_verified" };
        var replayResults = new HashSet<string>(StringComparer.Ordinal) { "accepted", "replayed", "unavailable" };
        var cacheStates = new HashSet<string>(StringComparer.Ordinal) { "hit", "negative", "stale_on_error", "miss" };
        var directoryResults = new HashSet<string>(StringComparer.Ordinal) { "ok", "not_modified", "failed" };
        var failures = new HashSet<string>(StringComparer.Ordinal)
        {
            "http_status", "timeout", "slot_timeout", "content_type", "too_large",
            "invalid_json", "invalid_key", "proof_invalid", "blocked_address", "network", "other",
        };
        var bannedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "agent", "agent_identifier", "host", "keyid", "key_id", "label", "url", "nonce", "detail", "exception",
        };

        foreach (var measurement in capture.Measurements)
        {
            foreach (var key in measurement.Tags.Keys)
            {
                Assert.DoesNotContain(key, bannedKeys);
                Assert.DoesNotContain("host", key, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("keyid", key, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("url", key, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("agent", key, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("nonce", key, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("detail", key, StringComparison.OrdinalIgnoreCase);
            }

            switch (measurement.InstrumentName)
            {
                case "webbotauth.verification.outcomes":
                    Assert.Equal(
                        new[] { "code", "outcome", "policy" },
                        measurement.Tags.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());
                    Assert.Contains((string)measurement.Tags["outcome"]!, outcomes);
                    Assert.Contains((string)measurement.Tags["code"]!, reasonCodes);
                    Assert.Contains((string)measurement.Tags["policy"]!, policies);
                    Assert.Equal(1, measurement.Value);
                    break;
                case "webbotauth.verification.duration":
                    Assert.Equal(new[] { "outcome" }, measurement.Tags.Keys.ToArray());
                    Assert.Contains((string)measurement.Tags["outcome"]!, outcomes);
                    Assert.True(measurement.Value >= 0);
                    break;
                case "webbotauth.replay":
                    Assert.Equal(new[] { "result" }, measurement.Tags.Keys.ToArray());
                    Assert.Contains((string)measurement.Tags["result"]!, replayResults);
                    Assert.Equal(1, measurement.Value);
                    break;
                case "webbotauth.directory.cache":
                    Assert.Equal(new[] { "state" }, measurement.Tags.Keys.ToArray());
                    Assert.Contains((string)measurement.Tags["state"]!, cacheStates);
                    Assert.Equal(1, measurement.Value);
                    break;
                case "webbotauth.directory.fetches":
                {
                    var result = (string)measurement.Tags["result"]!;
                    Assert.Contains(result, directoryResults);
                    Assert.Equal(1, measurement.Value);
                    if (result == "failed")
                    {
                        var failure = (string)measurement.Tags["failure"]!;
                        Assert.Contains(failure, failures);
                        if (failure == "http_status")
                        {
                            Assert.IsType<int>(measurement.Tags["http_status_code"]);
                        }
                        else
                        {
                            Assert.False(measurement.Tags.ContainsKey("http_status_code"));
                        }
                    }
                    else
                    {
                        Assert.Equal(new[] { "result" }, measurement.Tags.Keys.ToArray());
                    }

                    break;
                }
                case "webbotauth.directory.fetch.duration":
                    Assert.Equal(new[] { "result" }, measurement.Tags.Keys.ToArray());
                    Assert.Contains((string)measurement.Tags["result"]!, directoryResults);
                    Assert.True(measurement.Value >= 0);
                    break;
                default:
                    Assert.Fail($"Unexpected instrument '{measurement.InstrumentName}'.");
                    break;
            }
        }
    }

    private static WebBotAuthDirectoryKeyResolver CreateResolver(StubHttpMessageHandler handler)
    {
        var options = new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true };
        return new WebBotAuthDirectoryKeyResolver(options, handler, new ManualTimeProvider(DiagnosticsRequests.T0));
    }

    private static DefaultHttpContext CreateContext(HttpSignatureMessage message)
    {
        var context = new DefaultHttpContext();
        var uri = message.Uri;
        context.Request.Method = message.Method;
        context.Request.Scheme = uri.Scheme;
        context.Request.Host = uri.IsDefaultPort ? new HostString(uri.Host) : new HostString(uri.Host, uri.Port);
        context.Request.Path = uri.AbsolutePath;
        context.Request.QueryString = new QueryString(uri.Query);
        context.Response.Body = new MemoryStream();
        if (message.Body is { } body)
        {
            context.Request.Body = new MemoryStream(body);
            context.Request.ContentLength = body.Length;
        }

        foreach (var (name, values) in message.Headers)
        {
            context.Request.Headers[name] = values.ToArray();
        }

        return context;
    }

    private sealed class ThrowingResolver(Exception exception) : IWebBotAuthKeyResolver
    {
        public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<WebBotAuthKeyResolution>(exception);
    }
}
