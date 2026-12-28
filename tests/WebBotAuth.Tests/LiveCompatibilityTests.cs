using WebBotAuth;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class LiveCompatibilityTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SignatureAgentHeader_CanonicalizesLegacyOriginBareString()
    {
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, "\"https://chatgpt.com\"");

        Assert.True(SignatureAgentHeader.TryGetAgent(headers, "sig1", acceptLegacyString: true, out var agent, out var legacy, out var error), error);
        Assert.True(legacy);
        Assert.NotNull(agent);
        Assert.True(agent!.IsWellKnown);
        Assert.Equal("https://chatgpt.com/.well-known/http-message-signatures-directory", agent.Identifier);
        Assert.Equal("https://chatgpt.com/.well-known/http-message-signatures-directory", agent.FetchUri.AbsoluteUri);
    }

    [Fact]
    public void SignatureAgentHeader_CanonicalizesDictionaryOrigin()
    {
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, "g=\"https://agent.bot.goog\"");

        Assert.True(SignatureAgentHeader.TryGetAgent(headers, "g", acceptLegacyString: true, out var agent, out var legacy, out var error), error);
        Assert.False(legacy);
        Assert.NotNull(agent);
        Assert.True(agent!.IsWellKnown);
        Assert.Equal("https://agent.bot.goog/.well-known/http-message-signatures-directory", agent.Identifier);
        Assert.Equal("https://agent.bot.goog/.well-known/http-message-signatures-directory", agent.FetchUri.AbsoluteUri);
    }

    [Fact]
    public async Task Verifier_AcceptsShortKeyIdMatchingKeyKid_AndStrictModeRejectsIt()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        key.Kid = "mhxuPw";
        var agentUri = new Uri("https://agent.bot.goog/.well-known/http-message-signatures-directory");
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, "mhxuPw", key.ToPublic());
        var message = CreateSignedRequestWithKeyId(key, agentUri, "mhxuPw", "sig1");

        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { EnableReplayProtection = false },
            resolver,
            timeProvider: new ManualTimeProvider(T0));
        var result = await verifier.VerifyAsync(message);
        Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail);
        var signature = Assert.Single(result.Signatures);
        Assert.Equal("mhxuPw", signature.KeyId);

        var strict = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { StrictDraft01 = true, EnableReplayProtection = false },
            resolver,
            timeProvider: new ManualTimeProvider(T0));
        var strictResult = await strict.VerifyAsync(message);
        Assert.Equal(WebBotAuthOutcome.Invalid, strictResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.InvalidKeyId, strictResult.Signatures.Single().Code);
    }

    [Fact]
    public async Task Verifier_RejectsShortKeyIdThatDoesNotMatchResolvedKeyKid()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        key.Kid = "mhxuPw";
        var agentUri = new Uri("https://agent.bot.goog/.well-known/http-message-signatures-directory");
        var resolver = new AnyKeyResolver(key.ToPublic());
        var message = CreateSignedRequestWithKeyId(key, agentUri, "wrong-kid", "sig1");

        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { EnableReplayProtection = false },
            resolver,
            timeProvider: new ManualTimeProvider(T0));
        var result = await verifier.VerifyAsync(message);
        Assert.Equal(WebBotAuthOutcome.Unverified, result.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.InvalidKey, result.Signatures.Single().Code);
    }

    [Fact]
    public async Task Verifier_OriginOnlyAgentMatchesFullWellKnownIdentifierAllowlist()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        Uri? fetchedAgentUri = null;
        var resolver = new DelegateResolver((uri, _) =>
        {
            fetchedAgentUri = uri;
            return WebBotAuthKeyResolution.Found(key.ToPublic());
        });
        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions
            {
                EnableReplayProtection = false,
                AllowedAgentIdentifiers = new[]
                {
                    "https://chatgpt.example/.well-known/http-message-signatures-directory",
                },
            },
            resolver,
            timeProvider: new ManualTimeProvider(T0));

        var message = CreateSignedRequestWithKeyId(key, new Uri("https://chatgpt.example"), key.ComputeThumbprint(), "sig1");
        var result = await verifier.VerifyAsync(message);
        Assert.True(result.IsVerified, result.Signatures.FirstOrDefault()?.Detail);
        Assert.Equal("https://chatgpt.example/.well-known/http-message-signatures-directory", fetchedAgentUri!.AbsoluteUri);
        Assert.Equal("https://chatgpt.example/.well-known/http-message-signatures-directory", result.Signatures.Single().AgentIdentifier);
    }

    [Fact]
    public async Task Resolver_OriginSignatureAgentFetchesWellKnownDirectory()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        string? requestedUri = null;
        var handler = new StubHttpMessageHandler(request =>
        {
            requestedUri = request.RequestUri!.AbsoluteUri;
            return UnsignedDirectoryResponse(key.ToPublic());
        });
        var time = new ManualTimeProvider(T0);
        using var resolver = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true },
            handler,
            time);

        var result = await resolver.ResolveAsync(new Uri("https://chatgpt.example"), key.ComputeThumbprint());

        Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        Assert.Equal("https://chatgpt.example/.well-known/http-message-signatures-directory", requestedUri);
    }

    [Fact]
    public async Task Resolver_WellKnownShortKid_WorksByDefaultAndStrictModeRejectsIt()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        publicKey.Kid = "mhxuPw";
        var handler = new StubHttpMessageHandler(_ => UnsignedDirectoryResponse(publicKey));
        var time = new ManualTimeProvider(T0);

        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true },
            handler,
            time))
        {
            var result = await resolver.ResolveAsync(WellKnownAgentUrl, "mhxuPw");
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
            Assert.Equal(key.ComputeThumbprint(), result.Key!.ComputeThumbprint());
        }

        using (var strict = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true, StrictDraft01 = true },
            handler,
            time))
        {
            var result = await strict.ResolveAsync(WellKnownAgentUrl, "mhxuPw");
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("thumbprint", result.Error, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Resolver_AmbiguousShortKid_IsNotResolvedArbitrarily()
    {
        var first = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        var second = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        first.Kid = "dup";
        second.Kid = "dup";
        var handler = new StubHttpMessageHandler(_ => UnsignedDirectoryResponse(first, second));
        using var resolver = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true },
            handler,
            new ManualTimeProvider(T0));

        var result = await resolver.ResolveAsync(WellKnownAgentUrl, "dup");

        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, result.Status);
        Assert.Contains("ambiguous", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Resolver_LegacyAuthorityReqProof_VerifiesWithRequireProofForUse()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        var handler = new StubHttpMessageHandler(_ => SignedDirectoryResponse(
            key,
            publicKey,
            publicKey.Kid ?? key.ComputeThumbprint(),
            "\"@authority\";req",
            signAsRequest: false));
        using var resolver = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions
            {
                AllowPrivateNetwork = true,
                SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
            },
            handler,
            new ManualTimeProvider(T0));

        var result = await resolver.ResolveAsync(WellKnownAgentUrl, key.ComputeThumbprint());

        Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        Assert.True(result.ResponseSignatureVerified);
    }

    [Fact]
    public async Task Resolver_RequestStyleAuthorityProof_VerifiesWithRequireProofForUse()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        var handler = new StubHttpMessageHandler(_ => SignedDirectoryResponse(
            key,
            publicKey,
            key.ComputeThumbprint(),
            "\"@authority\"",
            signAsRequest: true));
        using var resolver = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions
            {
                AllowPrivateNetwork = true,
                SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
            },
            handler,
            new ManualTimeProvider(T0));

        var result = await resolver.ResolveAsync(WellKnownAgentUrl, key.ComputeThumbprint());

        Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        Assert.True(result.ResponseSignatureVerified);
    }

    [Fact]
    public async Task Resolver_ShortKidProof_VerifiesByKeyLabelAndStrictModeRejectsLegacyCoverage()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        publicKey.Kid = "DYiMjA";
        var handler = new StubHttpMessageHandler(_ => SignedDirectoryResponse(
            key,
            publicKey,
            "DYiMjA",
            "\"@authority\";req",
            signAsRequest: false));
        var time = new ManualTimeProvider(T0);

        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions
            {
                AllowPrivateNetwork = true,
                SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
            },
            handler,
            time))
        {
            var result = await resolver.ResolveAsync(WellKnownAgentUrl, "DYiMjA");
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
            Assert.True(result.ResponseSignatureVerified);
        }

        using (var strict = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions
            {
                AllowPrivateNetwork = true,
                StrictDraft01 = true,
                SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
            },
            handler,
            time))
        {
            var result = await strict.ResolveAsync(WellKnownAgentUrl, "DYiMjA");
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        }
    }

    private static readonly Uri WellKnownAgentUrl = new("https://agent.example/.well-known/http-message-signatures-directory");
    private static readonly Uri DirectoryRequestUrl = new("https://agent.example/.well-known/http-message-signatures-directory");

    private static HttpResponseMessage UnsignedDirectoryResponse(params JsonWebKey[] keys)
    {
        var body = new JsonWebKeySet(keys.Select(key => key.ToPublic())).ToJson();
        var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK)
        {
            Content = new StringContent(body, System.Text.Encoding.UTF8),
        };
        response.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType) { CharSet = "utf-8" };
        return response;
    }

    private static HttpResponseMessage SignedDirectoryResponse(
        JsonWebKey signingKey,
        JsonWebKey publishedKey,
        string proofKeyId,
        string coveredComponents,
        bool signAsRequest)
    {
        var body = System.Text.Encoding.UTF8.GetBytes(new JsonWebKeySet(new[] { publishedKey.ToPublic() }).ToJson());
        var headers = new HttpHeaderCollection();
        headers.Set("Content-Type", WebBotAuthConstants.DirectoryMediaType);
        var now = T0.ToUnixTimeSeconds();
        var inputText = $"sig1=({coveredComponents});created={now};expires={now + 300};keyid=\"{proofKeyId}\";alg=\"ed25519\";tag=\"http-message-signatures-directory\"";
        headers.Set(WebBotAuthConstants.SignatureInputHeader, inputText);

        var message = signAsRequest
            ? HttpSignatureMessage.CreateRequest("GET", DirectoryRequestUrl, headers, body)
            : HttpSignatureMessage.CreateResponse(200, DirectoryRequestUrl, headers, body);
        if (!signAsRequest)
        {
            message.RelatedRequest = HttpSignatureMessage.CreateRequest("GET", DirectoryRequestUrl);
        }

        var input = HttpSignatureFields.ParseSignatureInputs(message.Headers).Single();
        var signature = HttpSignatureCrypto.Sign(message, input, signingKey, HttpSignatureAlgorithm.Ed25519);
        var signatureHeader = "sig1=" + SfSerializer.SerializeBareItem(signature);

        var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body),
        };
        response.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType);
        response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureInputHeader, inputText);
        response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureHeader, signatureHeader);
        return response;
    }

    internal static HttpSignatureMessage CreateSignedRequestWithKeyId(
        JsonWebKey privateKey,
        Uri agentUri,
        string keyId,
        string label)
    {
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember(label, agentUri));
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/articles?id=42"), headers);
        var agentParams = new SfParameters { ["key"] = label };
        var parameters = new SfParameters
        {
            ["created"] = T0.ToUnixTimeSeconds(),
            ["expires"] = T0.ToUnixTimeSeconds() + 60,
            ["keyid"] = keyId,
            ["alg"] = "ed25519",
            ["tag"] = WebBotAuthConstants.Tag,
        };
        var input = SignatureInput.Create(
            label,
            new[] { new ComponentIdentifier("@authority"), new ComponentIdentifier("signature-agent", agentParams) },
            parameters);
        var signatureBytes = HttpSignatureCrypto.Sign(message, input, privateKey, HttpSignatureAlgorithm.Ed25519);
        message.Headers.Set(WebBotAuthConstants.SignatureInputHeader, input.SerializeMember());
        message.Headers.Set(WebBotAuthConstants.SignatureHeader, label + "=" + SfSerializer.SerializeBareItem(signatureBytes));
        return message;
    }

    private sealed class AnyKeyResolver(JsonWebKey key) : IWebBotAuthKeyResolver
    {
        public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(WebBotAuthKeyResolution.Found(key));
    }

    private sealed class DelegateResolver(Func<Uri, string, WebBotAuthKeyResolution> resolve) : IWebBotAuthKeyResolver
    {
        public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(resolve(agentUrl, keyId));
    }
}

