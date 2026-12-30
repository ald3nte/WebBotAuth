using System.Diagnostics;
using WebBotAuth;
using Xunit;

namespace WebBotAuth.Tests;

[Collection("WebBotAuth diagnostics")]
public sealed class DiagnosticsEmissionTests
{
    [Fact]
    public async Task Verify_NotSigned_EmitsOutcomeWithoutAgentOrErrorStatus()
    {
        using var capture = new DiagnosticsCapture();
        var verifier = DiagnosticsRequests.CreateVerifier(new InMemoryWebBotAuthKeyResolver());
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"), new HttpHeaderCollection());

        var result = await verifier.VerifyAsync(message);

        Assert.Equal(WebBotAuthOutcome.NotSigned, result.Outcome);
        var activity = capture.SingleActivity("WebBotAuth.Verify");
        Assert.Equal("not_signed", activity.Tags["webbotauth.outcome"]);
        Assert.Equal("not_signed", activity.Tags["webbotauth.code"]);
        Assert.Equal("direct", activity.Tags["webbotauth.policy"]);
        Assert.Equal(0, activity.Tags["webbotauth.signature_count"]);
        Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
        Assert.Equal(ActivityStatusCode.Unset, activity.Status);
        Assert.Null(activity.StatusDescription);

        var outcome = capture.SingleMeasurement("webbotauth.verification.outcomes");
        Assert.Equal(1, outcome.Value);
        Assert.Equal("not_signed", outcome.Tags["outcome"]);
        Assert.Equal("not_signed", outcome.Tags["code"]);
        Assert.Equal("direct", outcome.Tags["policy"]);
        Assert.Single(capture.MeasurementsFor("webbotauth.verification.duration"));
    }

    [Fact]
    public async Task Verify_Verified_EmitsAgentIdentifierAndNoFetchActivityForInMemoryResolver()
    {
        using var capture = new DiagnosticsCapture();
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var agentUri = new Uri("https://agent.example/directory?tenant=abc");
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, key);
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, agentUri);

        var result = await verifier.VerifyAsync(message);

        Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail);
        Assert.Empty(capture.FetchActivities);
        var activity = capture.SingleActivity("WebBotAuth.Verify");
        Assert.Equal("verified", activity.Tags["webbotauth.outcome"]);
        Assert.Equal("verified", activity.Tags["webbotauth.code"]);
        Assert.Equal(1, activity.Tags["webbotauth.signature_count"]);
        Assert.Equal("https://agent.example/directory", activity.Tags["webbotauth.agent.identifier"]);
        Assert.Equal(ActivityStatusCode.Unset, activity.Status);

        var outcome = capture.SingleMeasurement("webbotauth.verification.outcomes");
        Assert.Equal(1, outcome.Value);
        Assert.Equal("verified", outcome.Tags["outcome"]);
        Assert.Equal("verified", outcome.Tags["code"]);
        Assert.Equal("direct", outcome.Tags["policy"]);
        Assert.False(outcome.Tags.ContainsKey("agent"));
        var duration = capture.SingleMeasurement("webbotauth.verification.duration");
        Assert.True(duration.Value >= 0);
        Assert.Equal(new[] { "outcome" }, duration.Tags.Keys.ToArray());
    }

    [Fact]
    public async Task Verify_InvalidScenarios_EmitErrorStatusAndCodes()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);

        using (var capture = new DiagnosticsCapture())
        {
            var expired = DiagnosticsRequests.CreateSignedRequest(
                privateKey,
                DiagnosticsRequests.AgentUri,
                created: DiagnosticsRequests.T0.AddMinutes(-10),
                lifetime: TimeSpan.FromMinutes(1));
            var verifier = DiagnosticsRequests.CreateVerifier(resolver);
            var result = await verifier.VerifyAsync(expired);

            Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.SignatureExpired, result.Signatures.Single().Code);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("invalid", activity.Tags["webbotauth.outcome"]);
            Assert.Equal("signature_expired", activity.Tags["webbotauth.code"]);
            Assert.Equal(ActivityStatusCode.Error, activity.Status);
            Assert.Equal("verification failed", activity.StatusDescription);
            Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
        }

        using (var capture = new DiagnosticsCapture())
        {
            var tampered = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);
            TamperSignature(tampered, "sig1");
            var verifier = DiagnosticsRequests.CreateVerifier(resolver);
            var result = await verifier.VerifyAsync(tampered);

            Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, result.Signatures.Single().Code);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("signature_mismatch", activity.Tags["webbotauth.code"]);
            Assert.Equal(ActivityStatusCode.Error, activity.Status);
            Assert.Equal("verification failed", activity.StatusDescription);
            Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
        }

        using (var capture = new DiagnosticsCapture())
        {
            var malformed = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);
            malformed.Headers.Set(WebBotAuthConstants.SignatureInputHeader, "sig1=(");
            var verifier = DiagnosticsRequests.CreateVerifier(resolver);
            var result = await verifier.VerifyAsync(malformed);

            Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.MalformedHeaders, result.Signatures.Single().Code);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("malformed_headers", activity.Tags["webbotauth.code"]);
            Assert.Equal(ActivityStatusCode.Error, activity.Status);
        }
    }

    [Fact]
    public async Task Verify_UnverifiedScenarios_EmitErrorStatusWithoutAgent()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);

        using (var capture = new DiagnosticsCapture())
        {
            var verifier = DiagnosticsRequests.CreateVerifier(new DelegateResolver((_, _) =>
                WebBotAuthKeyResolution.Failed("directory unavailable")));
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Unverified, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.KeyResolutionFailed, result.Signatures.Single().Code);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("unverified", activity.Tags["webbotauth.outcome"]);
            Assert.Equal("key_resolution_failed", activity.Tags["webbotauth.code"]);
            Assert.Equal(ActivityStatusCode.Error, activity.Status);
            Assert.Equal("verification failed", activity.StatusDescription);
            Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
        }

        using (var capture = new DiagnosticsCapture())
        {
            var verifier = DiagnosticsRequests.CreateVerifier(new DelegateResolver((_, _) =>
                WebBotAuthKeyResolution.NotFound("missing")));
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Unverified, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.KeyNotFound, result.Signatures.Single().Code);
            Assert.Equal("key_not_found", capture.SingleActivity("WebBotAuth.Verify").Tags["webbotauth.code"]);
        }

        using (var capture = new DiagnosticsCapture())
        {
            var other = DiagnosticsRequests.NewPublicEd25519Key(out _);
            var verifier = DiagnosticsRequests.CreateVerifier(new DelegateResolver((_, _) =>
                WebBotAuthKeyResolution.Found(other)));
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Unverified, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.InvalidKey, result.Signatures.Single().Code);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("invalid_key", activity.Tags["webbotauth.code"]);
            Assert.Equal(ActivityStatusCode.Error, activity.Status);
        }
    }

    [Fact]
    public async Task Verify_ThrowingResolver_IsKeyResolutionFailedWithoutExceptionText()
    {
        using var capture = new DiagnosticsCapture();
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);
        var verifier = DiagnosticsRequests.CreateVerifier(new DelegateResolver((_, _) =>
            throw new InvalidOperationException("resolver exploded")));

        var result = await verifier.VerifyAsync(message);

        Assert.Equal(WebBotAuthOutcome.Unverified, result.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.KeyResolutionFailed, result.Signatures.Single().Code);
        var activity = capture.SingleActivity("WebBotAuth.Verify");
        Assert.Equal("key_resolution_failed", activity.Tags["webbotauth.code"]);
        Assert.DoesNotContain("resolver exploded", string.Join("|", activity.Tags.Values));
    }

    [Fact]
    public async Task Verify_MultiSignatureAggregate_UsesVerifiedOutcomeAndFirstMatchingInvalidCode()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);

        using (var capture = new DiagnosticsCapture())
        {
            var message = CreateTwoSignatureMessage(
                privateKey,
                expiredFirst: true,
                tamperSecond: false);
            var verifier = DiagnosticsRequests.CreateVerifier(resolver);
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Verified, result.Outcome);
            Assert.Equal(2, result.Signatures.Count);
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("verified", activity.Tags["webbotauth.outcome"]);
            Assert.Equal("verified", activity.Tags["webbotauth.code"]);
            Assert.Equal(2, activity.Tags["webbotauth.signature_count"]);
            Assert.Equal(DiagnosticsRequests.AgentUri.AbsoluteUri, activity.Tags["webbotauth.agent.identifier"]);
            Assert.Equal(ActivityStatusCode.Unset, activity.Status);
        }

        using (var capture = new DiagnosticsCapture())
        {
            var message = CreateTwoSignatureMessage(
                privateKey,
                expiredFirst: true,
                tamperSecond: true);
            var verifier = DiagnosticsRequests.CreateVerifier(resolver);
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
            Assert.Equal(
                new[] { WebBotAuthReasonCodes.SignatureExpired, WebBotAuthReasonCodes.SignatureMismatch },
                result.Signatures.Select(signature => signature.Code).ToArray());
            var activity = capture.SingleActivity("WebBotAuth.Verify");
            Assert.Equal("invalid", activity.Tags["webbotauth.outcome"]);
            Assert.Equal("signature_expired", activity.Tags["webbotauth.code"]);
            Assert.Equal(2, activity.Tags["webbotauth.signature_count"]);
            Assert.Equal(ActivityStatusCode.Error, activity.Status);
            Assert.Equal("verification failed", activity.StatusDescription);
            Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
        }
    }

    [Fact]
    public async Task Verify_Cancellation_EmitsNoActivityOrMetrics()
    {
        using var capture = new DiagnosticsCapture();
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => verifier.VerifyAsync(message, cts.Token).AsTask());

        Assert.Empty(capture.Activities);
        Assert.Empty(capture.Measurements);
    }

    [Fact]
    public async Task Replay_AcceptedThenReplayedThenUnavailable()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri, nonce: "fixed-nonce", generateNonce: false);

        using (var capture = new DiagnosticsCapture())
        {
            var verifier = DiagnosticsRequests.CreateVerifier(resolver);
            var first = await verifier.VerifyAsync(message);
            var second = await verifier.VerifyAsync(message);

            Assert.True(first.IsVerified, first.Signatures.FirstOrDefault()?.Detail);
            Assert.Equal(WebBotAuthOutcome.Invalid, second.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.ReplayDetected, second.Signatures.Single().Code);
            var measurements = capture.MeasurementsFor("webbotauth.replay");
            Assert.Equal(2, measurements.Count);
            Assert.Equal(
                new[] { "accepted", "replayed" },
                measurements.Select(measurement => measurement.Tags["result"]).ToArray());
            Assert.All(measurements, measurement => Assert.Equal(1, measurement.Value));
            Assert.Equal(2, capture.MeasurementsFor("webbotauth.verification.outcomes").Count);
            Assert.Equal(
                new[] { "verified", "invalid" },
                capture.VerifyActivities.Select(activity => activity.Tags["webbotauth.outcome"]).ToArray());
        }

        using (var capture = new DiagnosticsCapture())
        {
            var verifier = DiagnosticsRequests.CreateVerifier(resolver, replayCache: new ThrowingReplayCache());
            var result = await verifier.VerifyAsync(message);

            Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.ReplayCacheUnavailable, result.Signatures.Single().Code);
            var replay = capture.SingleMeasurement("webbotauth.replay");
            Assert.Equal("unavailable", replay.Tags["result"]);
            Assert.Equal(1, replay.Value);
        }
    }

    [Fact]
    public async Task Replay_NotEmittedWithoutNonceOrWhenDisabledOrCryptoInvalid()
    {
        using var capture = new DiagnosticsCapture();
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);

        var noNonce = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri, generateNonce: false);
        var withoutNonce = await DiagnosticsRequests.CreateVerifier(resolver).VerifyAsync(noNonce);
        Assert.True(withoutNonce.IsVerified, withoutNonce.Signatures.FirstOrDefault()?.Detail);

        var withNonce = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri, nonce: "n-1", generateNonce: false);
        var disabled = await DiagnosticsRequests.CreateVerifier(
            resolver,
            options: new WebBotAuthVerificationOptions { EnableReplayProtection = false }).VerifyAsync(withNonce);
        Assert.True(disabled.IsVerified, disabled.Signatures.FirstOrDefault()?.Detail);

        var invalid = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri, nonce: "n-2", generateNonce: false);
        TamperSignature(invalid, "sig1");
        var invalidResult = await DiagnosticsRequests.CreateVerifier(resolver).VerifyAsync(invalid);
        Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, invalidResult.Signatures.Single().Code);

        Assert.Empty(capture.MeasurementsFor("webbotauth.replay"));
    }

    [Fact]
    public async Task NoListener_CreatesNoActivityAndDoesNotChangeOutcome()
    {
        var capture = new DiagnosticsCapture();
        capture.Dispose();
        Activity? observed = new Activity("sentinel");
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new DelegateResolver((_, _) =>
        {
            observed = Activity.Current;
            return WebBotAuthKeyResolution.Found(key);
        });
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);

        var result = await verifier.VerifyAsync(message);

        Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail);
        Assert.Null(observed);
        Assert.Empty(capture.Activities);
        Assert.Empty(capture.Measurements);
    }

    [Fact]
    public async Task SamplingPropagationData_CreatesActivityWithoutTagsOrStatusButMeterStillRecords()
    {
        using var capture = new DiagnosticsCapture(ActivitySamplingResult.PropagationData);
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);

        var result = await verifier.VerifyAsync(message);

        Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail);
        var activity = capture.SingleActivity("WebBotAuth.Verify");
        Assert.False(activity.IsAllDataRequested);
        Assert.Empty(activity.Tags);
        Assert.Equal(ActivityStatusCode.Unset, activity.Status);
        Assert.Null(activity.StatusDescription);
        var outcome = capture.SingleMeasurement("webbotauth.verification.outcomes");
        Assert.Equal("verified", outcome.Tags["outcome"]);
        Assert.Single(capture.MeasurementsFor("webbotauth.verification.duration"));
    }

    [Fact]
    public async Task ListenerAttachDetachAttach_RootedInstrumentsKeepDelivering()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);

        var firstCapture = new DiagnosticsCapture();
        var first = await verifier.VerifyAsync(DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri));
        Assert.True(first.IsVerified, first.Signatures.FirstOrDefault()?.Detail);
        Assert.Single(firstCapture.VerifyActivities);
        Assert.Single(firstCapture.MeasurementsFor("webbotauth.verification.outcomes"));
        firstCapture.Dispose();

        using var secondCapture = new DiagnosticsCapture();
        var second = await verifier.VerifyAsync(DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri));
        Assert.True(second.IsVerified, second.Signatures.FirstOrDefault()?.Detail);
        Assert.Single(secondCapture.VerifyActivities);
        Assert.Single(secondCapture.MeasurementsFor("webbotauth.verification.outcomes"));
        Assert.Single(secondCapture.MeasurementsFor("webbotauth.verification.duration"));
    }

    [Fact]
    public async Task ConcurrentVerifications_KeepIsolatedTagsTracesAndSumCounters()
    {
        using var capture = new DiagnosticsCapture();
        const int count = 8;
        var resolver = new InMemoryWebBotAuthKeyResolver();
        var requests = new List<(JsonWebKey PrivateKey, HttpSignatureMessage Message, string Identifier)>();
        for (var i = 0; i < count; i++)
        {
            var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
            var agentUri = new Uri($"https://agent{i}.example/directory");
            resolver.Add(agentUri, key);
            requests.Add((privateKey, DiagnosticsRequests.CreateSignedRequest(privateKey, agentUri), agentUri.AbsoluteUri));
        }

        var verifier = DiagnosticsRequests.CreateVerifier(resolver);
        var results = await Task.WhenAll(requests.Select(request => verifier.VerifyAsync(request.Message).AsTask()));

        Assert.All(results, result => Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail));
        var activities = capture.VerifyActivities;
        Assert.Equal(count, activities.Count);
        Assert.Equal(count, activities.Select(activity => activity.TraceId).Distinct().Count());
        Assert.Equal(
            requests.Select(request => request.Identifier).OrderBy(value => value, StringComparer.Ordinal),
            activities.Select(activity => (string)activity.Tags["webbotauth.agent.identifier"]!).OrderBy(value => value, StringComparer.Ordinal));
        var outcomes = capture.MeasurementsFor("webbotauth.verification.outcomes");
        Assert.Equal(count, outcomes.Count);
        Assert.All(outcomes, measurement =>
        {
            Assert.Equal(1, measurement.Value);
            Assert.Equal("verified", measurement.Tags["outcome"]);
            Assert.Equal("verified", measurement.Tags["code"]);
            Assert.Equal("direct", measurement.Tags["policy"]);
        });
        Assert.Equal(count, capture.MeasurementsFor("webbotauth.verification.duration").Count);
    }

    private static HttpSignatureMessage CreateTwoSignatureMessage(JsonWebKey privateKey, bool expiredFirst, bool tamperSecond)
    {
        var headers = new HttpHeaderCollection();
        var agent = DiagnosticsRequests.AgentUri;
        headers.Set(
            WebBotAuthConstants.SignatureAgentHeader,
            WebBotAuthSigner.FormatSignatureAgentMember("sig1", agent) + ", " + WebBotAuthSigner.FormatSignatureAgentMember("sig2", agent));
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/articles?id=42"), headers);
        WebBotAuthSigner.SignRequest(
            message,
            privateKey,
            new WebBotAuthSigningOptions
            {
                Label = "sig1",
                Created = expiredFirst ? DiagnosticsRequests.T0.AddMinutes(-10) : DiagnosticsRequests.T0,
                Lifetime = expiredFirst ? TimeSpan.FromMinutes(1) : TimeSpan.FromMinutes(5),
                GenerateNonce = false,
            });
        WebBotAuthSigner.SignRequest(
            message,
            privateKey,
            new WebBotAuthSigningOptions
            {
                Label = "sig2",
                Created = DiagnosticsRequests.T0,
                Lifetime = TimeSpan.FromMinutes(5),
                GenerateNonce = false,
            });
        if (tamperSecond)
        {
            TamperSignature(message, "sig2");
        }

        return message;
    }

    internal static void TamperSignature(HttpSignatureMessage message, string label)
    {
        Assert.True(message.Headers.TryGetValues(WebBotAuthConstants.SignatureHeader, out var values));
        var updated = values.ToList();
        for (var i = 0; i < updated.Count; i++)
        {
            var member = updated[i];
            if (!member.TrimStart().StartsWith(label + "=", StringComparison.Ordinal))
            {
                continue;
            }

            var chars = member.ToCharArray();
            var colon = Array.IndexOf(chars, ':');
            var index = colon >= 0 && colon + 10 < chars.Length ? colon + 10 : chars.Length / 2;
            while (index < chars.Length && chars[index] == ':')
            {
                index--;
            }

            chars[index] = chars[index] == 'A' ? 'B' : 'A';
            updated[i] = new string(chars);
        }

        message.Headers.Set(WebBotAuthConstants.SignatureHeader, updated.ToArray());
    }

    private sealed class DelegateResolver(Func<Uri, string, WebBotAuthKeyResolution> resolve) : IWebBotAuthKeyResolver
    {
        public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(resolve(agentUrl, keyId));
    }

    private sealed class ThrowingReplayCache : IWebBotAuthReplayCache
    {
        public ValueTask<bool> TryUseAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<bool>(new InvalidOperationException("replay store down"));
    }
}
