using System.Text;
using WebBotAuth;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class SigningAndVerifierPolicyTests
{
    private static readonly Uri AgentUri = new("https://agent.example/.well-known/http-message-signatures-directory");
    private static readonly DateTimeOffset T0 = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly Lazy<JsonWebKey> EdKey = new(WebBotAuthKeyGenerator.GenerateEd25519);
    private static readonly Lazy<JsonWebKey> EcP256Key = new(() => WebBotAuthKeyGenerator.GenerateEc("P-256"));
    private static readonly Lazy<JsonWebKey> EcP384Key = new(() => WebBotAuthKeyGenerator.GenerateEc("P-384"));
    private static readonly Lazy<JsonWebKey> RsaKey = new(() => WebBotAuthKeyGenerator.GenerateRsa(2048));

    [Theory]
    [InlineData("ed25519")]
    [InlineData("ecdsa-p256-sha256")]
    [InlineData("ecdsa-p384-sha384")]
    [InlineData("rsa-pss-sha512")]
    [InlineData("rsa-v1_5-sha256")]
    public async Task SignRequest_AndVerify_RoundTripsAllAllowedAlgorithms(string algorithmName)
    {
        var time = new ManualTimeProvider(T0);
        var key = algorithmName switch
        {
            "ed25519" => EdKey.Value,
            "ecdsa-p256-sha256" => EcP256Key.Value,
            "ecdsa-p384-sha384" => EcP384Key.Value,
            _ => RsaKey.Value,
        };

        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
        headers.Set("X-Bot-Purpose", "indexing");

        var body = Encoding.UTF8.GetBytes("{\"query\":\"dotnet\"}");
        var message = HttpSignatureMessage.CreateRequest(
            "POST",
            new Uri("https://origin.example/search?lang=pl&dup=1&dup=2&page=3"),
            headers,
            body);

        var options = new WebBotAuthSigningOptions
        {
            Label = "sig1",
            Algorithm = algorithmName,
            CoverTargetUri = true,
            AdditionalComponents = { new ComponentIdentifier("x-bot-purpose") },
        };

        var signed = WebBotAuthSigner.SignRequest(message, key, options, time);
        Assert.NotNull(signed.ContentDigest);
        Assert.True(message.Headers.Contains(WebBotAuthConstants.SignatureInputHeader));
        Assert.True(message.Headers.Contains(WebBotAuthConstants.SignatureHeader));
        Assert.Contains("\"@query-param\";name=\"lang\"", signed.SignatureInput, StringComparison.Ordinal);
        Assert.Contains("\"@query-param\";name=\"page\"", signed.SignatureInput, StringComparison.Ordinal);
        Assert.DoesNotContain("\"@query-param\";name=\"dup\"", signed.SignatureInput, StringComparison.Ordinal);
        Assert.Contains("\"x-bot-purpose\"", signed.SignatureInput, StringComparison.Ordinal);

        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, key.ToPublic());
        var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);
        var result = await verifier.VerifyAsync(message);

        Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail);
        var primary = Assert.Single(result.Signatures);
        Assert.Equal(WebBotAuthOutcome.Verified, primary.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.Verified, primary.Code);
        Assert.Equal(key.ComputeThumbprint(), primary.KeyId);
        Assert.Equal(AgentUri.AbsoluteUri, primary.AgentIdentifier);
        Assert.NotNull(primary.Nonce);
        Assert.Null(primary.Key!.D);
    }

    [Fact]
    public async Task SignRequest_WithoutExplicitAlg_InfersAlgorithmFromKeyOnVerify()
    {
        var time = new ManualTimeProvider(T0);
        var message = CreateSignedGetMessage(
            EdKey.Value,
            time,
            new WebBotAuthSigningOptions
            {
                IncludeAlgorithm = false,
                GenerateNonce = false,
            });

        Assert.True(message.Headers.TryGetValues(WebBotAuthConstants.SignatureInputHeader, out var inputs));
        Assert.DoesNotContain(";alg=", inputs![0], StringComparison.Ordinal);

        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, EdKey.Value.ToPublic());
        var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);
        var result = await verifier.VerifyAsync(message);

        Assert.True(result.IsVerified);
        Assert.Equal(HttpSignatureAlgorithm.Ed25519, result.PrimarySignature!.Algorithm);
        Assert.Null(result.PrimarySignature.Nonce);
    }

    [Fact]
    public void SignRequest_RejectsHmacAndInvalidInputs()
    {
        var oct = new JsonWebKey { Kty = "oct", K = Base64Url.Encode(new byte[32]) };
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
        var request = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"), headers);

        Assert.Throws<ArgumentException>(() =>
            WebBotAuthSigner.SignRequest(request, oct, new WebBotAuthSigningOptions { Algorithm = "hmac-sha256" }));
        Assert.Throws<InvalidOperationException>(() =>
            WebBotAuthSigner.SignRequest(request, EdKey.Value, new WebBotAuthSigningOptions { Algorithm = "hmac-sha256" }));

        var response = HttpSignatureMessage.CreateResponse(200, new Uri("https://origin.example/"), headers);
        Assert.Throws<ArgumentException>(() => WebBotAuthSigner.SignRequest(response, EdKey.Value));

        var withoutAgent = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
        Assert.Throws<InvalidOperationException>(() => WebBotAuthSigner.SignRequest(withoutAgent, EdKey.Value));

        Assert.Throws<FormatException>(() => new WebBotAuthSigningOptions { Label = "BadLabel" }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthSigningOptions { Lifetime = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentException>(() => new WebBotAuthSigningOptions { KeyId = "not-a-thumbprint" }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthSigningOptions { Nonce = string.Empty }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthSigningOptions { Nonce = new string('n', 1025) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => WebBotAuthKeyGenerator.GenerateRsa(1024));
        Assert.Throws<ArgumentOutOfRangeException>(() => WebBotAuthKeyGenerator.GenerateEc("P-521"));
    }

    [Fact]
    public void SignRequest_RejectsKeyIdThatDiffersFromSigningKeyThumbprint()
    {
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
        var request = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"), headers);

        var ex = Assert.Throws<ArgumentException>(() =>
            WebBotAuthSigner.SignRequest(request, EdKey.Value, new WebBotAuthSigningOptions
            {
                KeyId = RsaKey.Value.ComputeThumbprint(),
            }));
        Assert.Contains("thumbprint", ex.Message, StringComparison.OrdinalIgnoreCase);

        // Signing with a public-only key is rejected before touching the message.
        Assert.Throws<ArgumentException>(() => WebBotAuthSigner.SignRequest(request, EdKey.Value.ToPublic()));
    }

    [Fact]
    public async Task Verify_DetectsAnyTamperingOfCoveredRequestParts()
    {
        var time = new ManualTimeProvider(T0);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, EdKey.Value.ToPublic());
        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { EnableReplayProtection = false },
            resolver,
            timeProvider: time);

        HttpSignatureMessage FreshSignedPost()
        {
            var headers = new HttpHeaderCollection();
            headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
            headers.Set("X-Extra", "alpha");
            var msg = HttpSignatureMessage.CreateRequest(
                "POST",
                new Uri("https://origin.example/items?filter=active"),
                headers,
                Encoding.UTF8.GetBytes("{\"ok\":true}"));
            WebBotAuthSigner.SignRequest(
                msg,
                EdKey.Value,
                new WebBotAuthSigningOptions
                {
                    Nonce = "fixed-nonce",
                    AdditionalComponents = { new ComponentIdentifier("x-extra") },
                },
                time);
            return msg;
        }

        Assert.True((await verifier.VerifyAsync(FreshSignedPost())).IsVerified);

        // Tamper method
        var wrongMethod = FreshSignedPost();
        var methodMsg = HttpSignatureMessage.CreateRequest("PUT", wrongMethod.Uri, wrongMethod.Headers, wrongMethod.Body);
        var methodResult = await verifier.VerifyAsync(methodMsg);
        Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, methodResult.Signatures[0].Code);

        // Tamper authority
        var wrongHost = FreshSignedPost();
        var hostMsg = HttpSignatureMessage.CreateRequest("POST", new Uri("https://evil.example/items?filter=active"), wrongHost.Headers, wrongHost.Body);
        Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, (await verifier.VerifyAsync(hostMsg)).Signatures[0].Code);

        // Tamper path
        var wrongPath = FreshSignedPost();
        var pathMsg = HttpSignatureMessage.CreateRequest("POST", new Uri("https://origin.example/admin?filter=active"), wrongPath.Headers, wrongPath.Body);
        Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, (await verifier.VerifyAsync(pathMsg)).Signatures[0].Code);

        // Tamper covered query parameter
        var wrongQuery = FreshSignedPost();
        var queryMsg = HttpSignatureMessage.CreateRequest("POST", new Uri("https://origin.example/items?filter=deleted"), wrongQuery.Headers, wrongQuery.Body);
        Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, (await verifier.VerifyAsync(queryMsg)).Signatures[0].Code);

        // Tamper covered custom header
        var wrongHeader = FreshSignedPost();
        wrongHeader.Headers.Set("X-Extra", "beta");
        Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, (await verifier.VerifyAsync(wrongHeader)).Signatures[0].Code);

        // Tamper body while keeping Content-Digest header unchanged
        var wrongBody = FreshSignedPost();
        wrongBody.Body = Encoding.UTF8.GetBytes("{\"ok\":false}");
        Assert.Equal(WebBotAuthReasonCodes.ContentDigestInvalid, (await verifier.VerifyAsync(wrongBody)).Signatures[0].Code);

        // Missing body when content-digest is covered
        var missingBody = FreshSignedPost();
        missingBody.Body = null;
        Assert.Equal(WebBotAuthReasonCodes.ContentDigestBodyMissing, (await verifier.VerifyAsync(missingBody)).Signatures[0].Code);
    }

    [Fact]
    public async Task Verify_EnforcesHeaderSyntaxAndSignatureCountLimits()
    {
        var time = new ManualTimeProvider(T0);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, EdKey.Value.ToPublic());
        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { MaxSignaturesPerMessage = 1 },
            resolver,
            timeProvider: time);

        // Unsigned request
        var unsigned = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
        var unsignedResult = await verifier.VerifyAsync(unsigned);
        Assert.Equal(WebBotAuthOutcome.NotSigned, unsignedResult.Outcome);
        Assert.Empty(unsignedResult.Signatures);

        // Malformed Signature-Input
        var malformed = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
        malformed.Headers.Set(WebBotAuthConstants.SignatureInputHeader, "sig1=(unclosed");
        malformed.Headers.Set(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:");
        var malformedResult = await verifier.VerifyAsync(malformed);
        Assert.Equal(WebBotAuthOutcome.Invalid, malformedResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.MalformedHeaders, malformedResult.Signatures[0].Code);

        // Missing Signature value for label & unmatched Signature label
        var mismatchLabels = CreateSignedGetMessage(EdKey.Value, time);
        mismatchLabels.Headers.Set(WebBotAuthConstants.SignatureHeader, "other=:AAAA:");
        var mismatchVerifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);
        var mismatchResult = await mismatchVerifier.VerifyAsync(mismatchLabels);
        Assert.Equal(WebBotAuthOutcome.Invalid, mismatchResult.Outcome);
        Assert.Contains(mismatchResult.Signatures, s => s.Label == "sig1" && s.Code == WebBotAuthReasonCodes.MissingSignatureValue);
        Assert.Contains(mismatchResult.Signatures, s => s.Label == "other" && s.Code == WebBotAuthReasonCodes.UnmatchedSignatureValue);

        // Too many signatures
        var twoSigs = CreateSignedGetMessage(EdKey.Value, time, new WebBotAuthSigningOptions { Label = "sig1" });
        twoSigs.Headers.Add(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig2", AgentUri));
        WebBotAuthSigner.SignRequest(twoSigs, EdKey.Value, new WebBotAuthSigningOptions { Label = "sig2" }, time);
        var tooMany = await verifier.VerifyAsync(twoSigs);
        Assert.Equal(WebBotAuthOutcome.Invalid, tooMany.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.TooManySignatures, tooMany.Signatures[0].Code);
    }

    [Fact]
    public async Task Verify_EnforcesRequiredParametersTimestampsAndSkewBoundaries()
    {
        var time = new ManualTimeProvider(T0);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, EdKey.Value.ToPublic());
        var options = new WebBotAuthVerificationOptions
        {
            AllowedClockSkew = TimeSpan.FromSeconds(30),
            MaxSignatureLifetime = TimeSpan.FromMinutes(10),
            EnableReplayProtection = false,
        };
        var verifier = new WebBotAuthVerifier(options, resolver, timeProvider: time);

        // Response message is rejected for Web Bot Auth request profile
        var signedReq = CreateSignedGetMessage(EdKey.Value, time);
        var responseMsg = HttpSignatureMessage.CreateResponse(200, signedReq.Uri, signedReq.Headers);
        Assert.Equal(WebBotAuthReasonCodes.UnsupportedMessageKind, (await verifier.VerifyAsync(responseMsg)).Signatures[0].Code);

        async Task<string> VerifyRawInputAsync(string signatureInput)
        {
            var msg = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
            msg.Headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
            msg.Headers.Set(WebBotAuthConstants.SignatureInputHeader, signatureInput);
            msg.Headers.Set(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:");
            var res = await verifier.VerifyAsync(msg);
            return res.Signatures[0].Code;
        }

        var now = T0.ToUnixTimeSeconds();
        var kid = EdKey.Value.ComputeThumbprint();

        Assert.Equal(WebBotAuthReasonCodes.MissingRequiredParameter, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");expires={now + 60};keyid=\"{kid}\";tag=\"web-bot-auth\""));
        Assert.Equal(WebBotAuthReasonCodes.MissingRequiredParameter, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};keyid=\"{kid}\";tag=\"web-bot-auth\""));
        Assert.Equal(WebBotAuthReasonCodes.MissingRequiredParameter, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};tag=\"web-bot-auth\""));
        Assert.Equal(WebBotAuthReasonCodes.MissingRequiredParameter, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\""));
        Assert.Equal(WebBotAuthReasonCodes.InvalidTag, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";tag=\"other\""));
        Assert.Equal(WebBotAuthReasonCodes.InvalidKeyId, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"short-kid\";tag=\"web-bot-auth\""));
        Assert.Equal(WebBotAuthReasonCodes.InvalidParameter, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now};keyid=\"{kid}\";tag=\"web-bot-auth\""));
        Assert.Equal(WebBotAuthReasonCodes.LifetimeExceeded, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 601};keyid=\"{kid}\";tag=\"web-bot-auth\""));
        Assert.Equal(WebBotAuthReasonCodes.SignatureCreatedInFuture, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now + 31};expires={now + 90};keyid=\"{kid}\";tag=\"web-bot-auth\""));
        Assert.Equal(WebBotAuthReasonCodes.SignatureExpired, await VerifyRawInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now - 120};expires={now - 31};keyid=\"{kid}\";tag=\"web-bot-auth\""));

        // Exact skew boundaries succeed when properly signed
        var futureAtSkew = CreateSignedGetMessage(
            EdKey.Value,
            time,
            new WebBotAuthSigningOptions
            {
                Created = T0.AddSeconds(30),
                Lifetime = TimeSpan.FromMinutes(1),
            });
        Assert.True((await verifier.VerifyAsync(futureAtSkew)).IsVerified);

        var expiredWithinSkew = CreateSignedGetMessage(
            EdKey.Value,
            time,
            new WebBotAuthSigningOptions
            {
                Created = T0.AddSeconds(-90),
                Lifetime = TimeSpan.FromSeconds(60), // expires = now - 30 (exact skew boundary)
            });
        Assert.True((await verifier.VerifyAsync(expiredWithinSkew)).IsVerified);
    }

    [Fact]
    public async Task Verify_EnforcesAlgorithmCoverageAndSignatureAgentRules()
    {
        var time = new ManualTimeProvider(T0);
        var now = T0.ToUnixTimeSeconds();
        var kid = EdKey.Value.ComputeThumbprint();
        var resolver = new InMemoryWebBotAuthKeyResolver()
            .Add(AgentUri, EdKey.Value.ToPublic())
            .Add(AgentUri, RsaKey.Value.ToPublic());

        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions
            {
                AllowedAlgorithms = new[] { HttpSignatureAlgorithm.Ed25519 },
                AcceptLegacySignatureAgentString = false,
                RequireNonce = true,
            },
            resolver,
            timeProvider: time);

        async Task<string> VerifyInputAsync(string signatureInput, string? signatureAgent = null)
        {
            var msg = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
            if (signatureAgent is not null)
            {
                msg.Headers.Set(WebBotAuthConstants.SignatureAgentHeader, signatureAgent);
            }

            msg.Headers.Set(WebBotAuthConstants.SignatureInputHeader, signatureInput);
            msg.Headers.Set(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:");
            return (await verifier.VerifyAsync(msg)).Signatures[0].Code;
        }

        var agentHeader = WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri);

        // Algorithm checks
        Assert.Equal(WebBotAuthReasonCodes.InvalidParameter, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=123;nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.UnsupportedAlgorithm, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"none\";nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.AlgorithmNotAllowed, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"hmac-sha256\";nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.AlgorithmNotAllowed, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{RsaKey.Value.ComputeThumbprint()}\";alg=\"rsa-pss-sha512\";nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));

        // Inferred RSA algorithm also blocked when AllowedAlgorithms only permits Ed25519
        var rsaNoAlg = CreateSignedGetMessage(
            RsaKey.Value,
            time,
            new WebBotAuthSigningOptions { IncludeAlgorithm = false, Nonce = "n1" });
        Assert.Equal(WebBotAuthReasonCodes.AlgorithmNotAllowed, (await verifier.VerifyAsync(rsaNoAlg)).Signatures[0].Code);

        // Nonce checks
        Assert.Equal(WebBotAuthReasonCodes.NonceRequired, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.InvalidNonce, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.InvalidNonce, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=42;tag=\"web-bot-auth\"", agentHeader));

        // Coverage checks
        Assert.Equal(WebBotAuthReasonCodes.MissingAuthorityCoverage, await VerifyInputAsync($"sig1=(\"@method\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.InvalidSignatureAgent, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", null));
        Assert.Equal(WebBotAuthReasonCodes.InvalidSignatureAgent, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", "\"https://agent.example/dir\""));
        Assert.Equal(WebBotAuthReasonCodes.InvalidSignatureAgent, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", "sig1=\"https://agent.example/dir\";extra=1"));
        Assert.Equal(WebBotAuthReasonCodes.InvalidSignatureAgent, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", "sig1=\"http://agent.example/dir\""));
        Assert.Equal(WebBotAuthReasonCodes.SignatureAgentNotCovered, await VerifyInputAsync($"sig1=(\"@authority\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.SignatureAgentNotCovered, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\");created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));
        Assert.Equal(WebBotAuthReasonCodes.ContentDigestUsageInvalid, await VerifyInputAsync($"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\" \"content-digest\";tr);created={now};expires={now + 60};keyid=\"{kid}\";alg=\"ed25519\";nonce=\"n\";tag=\"web-bot-auth\"", agentHeader));

        // @target-uri alone (without @authority) satisfies authority coverage per draft-01
        var targetUriOnlyHeaders = new HttpHeaderCollection();
        targetUriOnlyHeaders.Set(WebBotAuthConstants.SignatureAgentHeader, agentHeader);
        var targetUriMsg = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/hello"), targetUriOnlyHeaders);
        var keyParam = new SfParameters { ["key"] = "sig1" };
        var sigParams = new SfParameters
        {
            ["created"] = now,
            ["keyid"] = kid,
            ["alg"] = "ed25519",
            ["expires"] = now + 60,
            ["nonce"] = "target-uri-nonce",
            ["tag"] = WebBotAuthConstants.Tag,
        };
        var input = SignatureInput.Create(
            "sig1",
            new[] { new ComponentIdentifier("@target-uri"), new ComponentIdentifier("signature-agent", keyParam) },
            sigParams);
        var sigBytes = HttpSignatureCrypto.Sign(targetUriMsg, input, EdKey.Value, HttpSignatureAlgorithm.Ed25519);
        targetUriMsg.Headers.Set(WebBotAuthConstants.SignatureInputHeader, input.SerializeMember());
        targetUriMsg.Headers.Set(WebBotAuthConstants.SignatureHeader, "sig1=" + SfSerializer.SerializeBareItem(sigBytes));
        Assert.True((await verifier.VerifyAsync(targetUriMsg)).IsVerified);
    }

    [Fact]
    public async Task Verify_ReplayProtection_ConsumesValidNoncesAtomically_AndIgnoresInvalidAttempts()
    {
        var time = new ManualTimeProvider(T0);
        var replayCache = new InMemoryWebBotAuthReplayCache(maxEntries: 8, timeProvider: time);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, EdKey.Value.ToPublic());
        var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, replayCache, time);

        var valid = CreateSignedGetMessage(
            EdKey.Value,
            time,
            new WebBotAuthSigningOptions { Nonce = "nonce-1", Lifetime = TimeSpan.FromSeconds(60) });

        // Forged attempt carrying the same nonce must NOT burn the nonce before the genuine request arrives.
        var forged = HttpSignatureMessage.CreateRequest("GET", valid.Uri);
        forged.Headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
        valid.Headers.TryGetValues(WebBotAuthConstants.SignatureInputHeader, out var validInput);
        forged.Headers.Set(WebBotAuthConstants.SignatureInputHeader, validInput![0]);
        forged.Headers.Set(WebBotAuthConstants.SignatureHeader, "sig1=" + SfSerializer.SerializeBareItem(new byte[64]));

        var forgedResult = await verifier.VerifyAsync(forged);
        Assert.Equal(WebBotAuthReasonCodes.SignatureMismatch, forgedResult.Signatures[0].Code);

        // First genuine verification succeeds and consumes nonce-1.
        var first = await verifier.VerifyAsync(valid);
        Assert.True(first.IsVerified);

        // Replay of the exact signed request fails with ReplayDetected.
        var replay = await verifier.VerifyAsync(valid);
        Assert.Equal(WebBotAuthOutcome.Invalid, replay.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.ReplayDetected, replay.Signatures[0].Code);

        // Concurrent replay race: only 1 of 16 parallel verifications of a fresh nonce may succeed.
        var concurrentMsg = CreateSignedGetMessage(
            EdKey.Value,
            time,
            new WebBotAuthSigningOptions { Nonce = "nonce-race", Lifetime = TimeSpan.FromSeconds(60) });
        var parallelResults = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => verifier.VerifyAsync(concurrentMsg).AsTask()));
        Assert.Equal(1, parallelResults.Count(r => r.IsVerified));
        Assert.Equal(15, parallelResults.Count(r => r.Signatures[0].Code == WebBotAuthReasonCodes.ReplayDetected));

        // Broken replay cache fails closed with ReplayCacheUnavailable.
        var brokenVerifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions(),
            resolver,
            new ThrowingReplayCache(),
            time);
        var brokenMsg = CreateSignedGetMessage(EdKey.Value, time, new WebBotAuthSigningOptions { Nonce = "nonce-broken" });
        var brokenResult = await brokenVerifier.VerifyAsync(brokenMsg);
        Assert.Equal(WebBotAuthOutcome.Invalid, brokenResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.ReplayCacheUnavailable, brokenResult.Signatures[0].Code);
    }

    [Fact]
    public async Task ReplayCache_EvictsExpiredEntriesAndEnforcesMaxCapacity()
    {
        var time = new ManualTimeProvider(T0);
        var cache = new InMemoryWebBotAuthReplayCache(maxEntries: 3, timeProvider: time);

        Assert.True(await cache.TryUseAsync("k1", T0.AddSeconds(10)));
        Assert.False(await cache.TryUseAsync("k1", T0.AddSeconds(10)));

        // After expiry k1 can be used again.
        time.Advance(TimeSpan.FromSeconds(11));
        Assert.True(await cache.TryUseAsync("k1", T0.AddSeconds(30)));
        Assert.True(await cache.TryUseAsync("k2", T0.AddSeconds(40)));
        Assert.True(await cache.TryUseAsync("k3", T0.AddSeconds(50)));

        // Inserting k4 at capacity evicts the soonest-to-expire entry (k1).
        Assert.True(await cache.TryUseAsync("k4", T0.AddSeconds(60)));
        Assert.False(await cache.TryUseAsync("k2", T0.AddSeconds(40)));
        Assert.True(await cache.TryUseAsync("k1", T0.AddSeconds(70)));
    }

    [Fact]
    public async Task Verify_MultiSignatureAndChainedSignatures_AggregateOutcomesCorrectly()
    {
        var time = new ManualTimeProvider(T0);
        var unknownKey = WebBotAuthKeyGenerator.GenerateEd25519();
        var proxyUri = new Uri("https://proxy.example/.well-known/http-message-signatures-directory");
        var proxyKey = WebBotAuthKeyGenerator.GenerateEc("P-256");

        var resolver = new InMemoryWebBotAuthKeyResolver()
            .Add(AgentUri, EdKey.Value.ToPublic())
            .Add(proxyUri, proxyKey.ToPublic());
        var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);

        // Message with sig1 (unknown key -> Unverified) and sig2 (known proxy key covering sig1's signature -> Verified)
        var headers = new HttpHeaderCollection();
        headers.Add(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
        headers.Add(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig2", proxyUri));
        var msg = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/resource"), headers);

        WebBotAuthSigner.SignRequest(msg, unknownKey, new WebBotAuthSigningOptions { Label = "sig1" }, time);
        var sig1Param = new SfParameters { ["key"] = "sig1" };
        WebBotAuthSigner.SignRequest(
            msg,
            proxyKey,
            new WebBotAuthSigningOptions
            {
                Label = "sig2",
                AdditionalComponents = { new ComponentIdentifier("signature", sig1Param) },
            },
            time);

        var result = await verifier.VerifyAsync(msg);
        Assert.True(result.IsVerified);
        Assert.Equal(2, result.Signatures.Count);
        Assert.Equal(WebBotAuthOutcome.Unverified, result.Signatures[0].Outcome);
        Assert.Equal(WebBotAuthReasonCodes.KeyNotFound, result.Signatures[0].Code);
        Assert.Equal(WebBotAuthOutcome.Verified, result.Signatures[1].Outcome);
        Assert.Equal("sig2", result.PrimarySignature!.Label);
        Assert.Equal(proxyUri.AbsoluteUri, result.PrimarySignature.AgentIdentifier);

        // Unknown key alone yields overall Unverified (not Invalid)
        var onlyUnknown = CreateSignedGetMessage(unknownKey, time);
        var unknownResult = await verifier.VerifyAsync(onlyUnknown);
        Assert.Equal(WebBotAuthOutcome.Unverified, unknownResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.KeyNotFound, unknownResult.Signatures[0].Code);
    }

    [Fact]
    public async Task Verify_KeyResolverEdgeCases_HandleMismatchedThumbprintIncompatibleKeyAndCompositeResolver()
    {
        var time = new ManualTimeProvider(T0);

        // Resolver returns a key whose thumbprint does not match keyid -> Unverified (InvalidKey)
        var mismatchedResolver = new InMemoryWebBotAuthKeyResolver()
            .Add(AgentUri, EdKey.Value.ComputeThumbprint(), EcP256Key.Value.ToPublic());
        var mismatchedVerifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), mismatchedResolver, timeProvider: time);
        var msg = CreateSignedGetMessage(EdKey.Value, time);
        var mismatchedResult = await mismatchedVerifier.VerifyAsync(msg);
        Assert.Equal(WebBotAuthOutcome.Unverified, mismatchedResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.InvalidKey, mismatchedResult.Signatures[0].Code);

        // Signature claims alg="rsa-pss-sha512" for an Ed25519 key -> Invalid (IncompatibleKey)
        var wrongAlgHeaders = new HttpHeaderCollection();
        wrongAlgHeaders.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
        var now = T0.ToUnixTimeSeconds();
        wrongAlgHeaders.Set(
            WebBotAuthConstants.SignatureInputHeader,
            $"sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created={now};expires={now + 60};keyid=\"{EdKey.Value.ComputeThumbprint()}\";alg=\"rsa-pss-sha512\";tag=\"web-bot-auth\"");
        wrongAlgHeaders.Set(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:");
        var wrongAlgMsg = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"), wrongAlgHeaders);
        var normalResolver = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, EdKey.Value.ToPublic());
        var normalVerifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), normalResolver, timeProvider: time);
        var wrongAlgResult = await normalVerifier.VerifyAsync(wrongAlgMsg);
        Assert.Equal(WebBotAuthOutcome.Invalid, wrongAlgResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.IncompatibleKey, wrongAlgResult.Signatures[0].Code);

        // Composite resolver: falls through NotFound to second resolver, and preserves Failed when none find the key
        var first = new InMemoryWebBotAuthKeyResolver();
        var second = new InMemoryWebBotAuthKeyResolver().Add(AgentUri, EdKey.Value.ToPublic());
        var composite = new CompositeWebBotAuthKeyResolver(first, second);
        Assert.Equal(
            WebBotAuthKeyResolutionStatus.Found,
            (await composite.ResolveAsync(AgentUri, EdKey.Value.ComputeThumbprint())).Status);

        var failingComposite = new CompositeWebBotAuthKeyResolver(first, new ThrowingKeyResolver(returnFailedInstead: true));
        Assert.Equal(
            WebBotAuthKeyResolutionStatus.Failed,
            (await failingComposite.ResolveAsync(AgentUri, RsaKey.Value.ComputeThumbprint())).Status);

        // Throwing resolver is translated into Unverified / KeyResolutionFailed
        var throwingVerifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), new ThrowingKeyResolver(returnFailedInstead: false), timeProvider: time);
        var thrownResult = await throwingVerifier.VerifyAsync(CreateSignedGetMessage(EdKey.Value, time));
        Assert.Equal(WebBotAuthOutcome.Unverified, thrownResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.KeyResolutionFailed, thrownResult.Signatures[0].Code);
    }

    [Fact]
    public void VerificationOptions_ValidateBounds()
    {
        var resolver = new InMemoryWebBotAuthKeyResolver();
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthVerifier(new WebBotAuthVerificationOptions { AllowedClockSkew = TimeSpan.FromMinutes(10) }, resolver));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthVerifier(new WebBotAuthVerificationOptions { MaxSignatureLifetime = TimeSpan.Zero }, resolver));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthVerifier(new WebBotAuthVerificationOptions { MaxSignaturesPerMessage = 0 }, resolver));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebBotAuthVerifier(new WebBotAuthVerificationOptions { DefaultRsaAlgorithm = HttpSignatureAlgorithm.Ed25519 }, resolver));
        Assert.Throws<ArgumentException>(() => new WebBotAuthVerifier(new WebBotAuthVerificationOptions { AllowedAlgorithms = new[] { HttpSignatureAlgorithm.HmacSha256 } }, resolver));
    }

    private static HttpSignatureMessage CreateSignedGetMessage(
        JsonWebKey key,
        TimeProvider time,
        WebBotAuthSigningOptions? options = null)
    {
        options ??= new WebBotAuthSigningOptions();
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember(options.Label, AgentUri));
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/articles?id=42"), headers);
        WebBotAuthSigner.SignRequest(message, key, options, time);
        return message;
    }

    private sealed class ThrowingReplayCache : IWebBotAuthReplayCache
    {
        public ValueTask<bool> TryUseAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Redis unavailable");
    }

    private sealed class ThrowingKeyResolver : IWebBotAuthKeyResolver
    {
        private readonly bool _returnFailedInstead;

        public ThrowingKeyResolver(bool returnFailedInstead) => _returnFailedInstead = returnFailedInstead;

        public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default) =>
            _returnFailedInstead
                ? ValueTask.FromResult(WebBotAuthKeyResolution.Failed("upstream error"))
                : throw new HttpRequestException("DNS failure");
    }
}
