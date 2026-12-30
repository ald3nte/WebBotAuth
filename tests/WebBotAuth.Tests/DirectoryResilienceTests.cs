using System.Net;
using System.Net.Http.Headers;
using System.Text;
using WebBotAuth;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class DirectoryResilienceTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);
    private static readonly Uri AgentUrl = new("https://agent.example/directory");
    private static readonly Uri WellKnownAgentUrl = new("https://agent.example/.well-known/http-message-signatures-directory");
    private static readonly string X25519X = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
    private static readonly string P521X = Base64Url.Encode(new byte[66]);
    private static readonly string P521Y = Base64Url.Encode(new byte[67]);

    [Fact]
    public async Task Resolver_MixedUnknownKtyDirectory_ResolvesAcceptedKeyAndCachesSkippedAsNotFound()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        publicKey.Kid = publicKey.ComputeThumbprint();
        var json = Directory(publicKey.ToJson(), UnknownKey("ml-dsa-1"));
        var handler = new StubHttpMessageHandler(_ => DirectoryResponse(json));
        using var resolver = CreateResolver(handler);

        var found = await resolver.ResolveAsync(AgentUrl, publicKey.ComputeThumbprint());
        Assert.True(found.Status == WebBotAuthKeyResolutionStatus.Found, found.Error);
        Assert.Equal(publicKey.ComputeThumbprint(), found.Key!.ComputeThumbprint());

        var skipped = await resolver.ResolveAsync(AgentUrl, "ml-dsa-1");
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, skipped.Status);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Resolver_MixedUnsupportedCurvesDirectory_ResolvesAcceptedKeyAndSkipsUnsupported()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        var x25519 = $"{{\"kty\":\"OKP\",\"crv\":\"X25519\",\"kid\":\"x25519-1\",\"x\":\"{X25519X}\"}}";
        var p521 = $"{{\"kty\":\"EC\",\"crv\":\"P-521\",\"kid\":\"p521-1\",\"x\":\"{P521X}\",\"y\":\"{P521Y}\"}}";
        var p521Thumbprint = JwkThumbprint.Compute(new JsonWebKey { Kty = "EC", Crv = "P-521", X = P521X, Y = P521Y });
        var json = Directory(publicKey.ToJson(), x25519, p521);
        var handler = new StubHttpMessageHandler(_ => DirectoryResponse(json));
        using var resolver = CreateResolver(handler);

        var found = await resolver.ResolveAsync(AgentUrl, publicKey.ComputeThumbprint());
        Assert.True(found.Status == WebBotAuthKeyResolutionStatus.Found, found.Error);
        Assert.Equal(publicKey.ComputeThumbprint(), found.Key!.ComputeThumbprint());

        var skipped = await resolver.ResolveAsync(AgentUrl, p521Thumbprint);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, skipped.Status);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Resolver_MixedSymmetricDirectory_FailsClosed()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        const string oct = "{\"kty\":\"oct\",\"kid\":\"symmetric\",\"k\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}";
        var handler = new StubHttpMessageHandler(_ => DirectoryResponse(Directory(key.ToPublic().ToJson(), oct)));
        using var resolver = CreateResolver(handler);

        var result = await resolver.ResolveAsync(AgentUrl, key.ComputeThumbprint());

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        Assert.Contains("symmetric", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Resolver_MixedMalformedKnownKeyDirectory_FailsClosed()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var malformed = $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"bad\",\"x\":\"{X25519X[..10]}\"}}";
        var handler = new StubHttpMessageHandler(_ => DirectoryResponse(Directory(key.ToPublic().ToJson(), malformed)));
        using var resolver = CreateResolver(handler);

        var result = await resolver.ResolveAsync(AgentUrl, key.ComputeThumbprint());

        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        Assert.Contains("malformed", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Resolver_MixedDuplicateKid_UnknownEntryDoesNotCauseAmbiguity_WhileTwoAcceptedKeysDo()
    {
        var first = WebBotAuthKeyGenerator.GenerateEd25519();
        var firstPublic = first.ToPublic();
        firstPublic.Kid = "dup";
        var mixedJson = Directory(firstPublic.ToJson(), UnknownKey("dup"));
        using (var mixedHandler = new StubHttpMessageHandler(_ => DirectoryResponse(mixedJson)))
        using (var resolver = CreateResolver(mixedHandler))
        {
            var result = await resolver.ResolveAsync(AgentUrl, "dup");
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
            Assert.Equal(firstPublic.ComputeThumbprint(), result.Key!.ComputeThumbprint());
        }

        var second = WebBotAuthKeyGenerator.GenerateEd25519();
        var secondPublic = second.ToPublic();
        secondPublic.Kid = "dup";
        var duplicateJson = Directory(firstPublic.ToJson(), secondPublic.ToJson());
        using (var duplicateHandler = new StubHttpMessageHandler(_ => DirectoryResponse(duplicateJson)))
        using (var resolver = CreateResolver(duplicateHandler))
        {
            var result = await resolver.ResolveAsync(AgentUrl, "dup");
            Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, result.Status);
            Assert.Contains("ambiguous", result.Error, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Resolver_NonSigningUseWithDuplicateKid_IsSkippedSoAcceptedKeyResolves()
    {
        var signing = WebBotAuthKeyGenerator.GenerateEd25519();
        var signingPublic = signing.ToPublic();
        signingPublic.Kid = "dup";
        var encrypted = WebBotAuthKeyGenerator.GenerateEd25519();
        var encryptedPublic = encrypted.ToPublic();
        encryptedPublic.Kid = "dup";
        encryptedPublic.Use = "enc";
        var json = Directory(signingPublic.ToJson(), encryptedPublic.ToJson());
        var handler = new StubHttpMessageHandler(_ => DirectoryResponse(json));
        using var resolver = CreateResolver(handler);

        var result = await resolver.ResolveAsync(AgentUrl, "dup");

        Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        Assert.Equal(signingPublic.ComputeThumbprint(), result.Key!.ComputeThumbprint());
    }

    [Fact]
    public async Task Verifier_RequestForSkippedKey_IsUnverifiedKeyNotFound()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var json = Directory(key.ToPublic().ToJson(), UnknownKey("ml-dsa-1"));
        var handler = new StubHttpMessageHandler(_ => DirectoryResponse(json));
        using var resolver = CreateResolver(handler);
        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { EnableReplayProtection = false },
            resolver,
            timeProvider: new ManualTimeProvider(T0));
        var message = LiveCompatibilityTests.CreateSignedRequestWithKeyId(key, WellKnownAgentUrl, "ml-dsa-1", "sig1");

        var result = await verifier.VerifyAsync(message);

        Assert.Equal(WebBotAuthOutcome.Unverified, result.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.KeyNotFound, result.Signatures.Single().Code);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task Resolver_StrictDraft01_MixedDirectory_ThumbprintKidWorksAndOperatorKidFails()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var thumbprintKey = key.ToPublic();
        thumbprintKey.Kid = thumbprintKey.ComputeThumbprint();
        var strictJson = Directory(thumbprintKey.ToJson(), UnknownKey("ml-dsa-1"));
        using (var handler = new StubHttpMessageHandler(_ => DirectoryResponse(strictJson)))
        using (var resolver = CreateResolver(handler, options => options.StrictDraft01 = true))
        {
            var result = await resolver.ResolveAsync(WellKnownAgentUrl, thumbprintKey.ComputeThumbprint());
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        }

        var operatorKey = key.ToPublic();
        operatorKey.Kid = "short";
        var operatorJson = Directory(operatorKey.ToJson(), UnknownKey("ml-dsa-1"));
        using (var handler = new StubHttpMessageHandler(_ => DirectoryResponse(operatorJson)))
        using (var resolver = CreateResolver(handler, options => options.StrictDraft01 = true))
        {
            var result = await resolver.ResolveAsync(WellKnownAgentUrl, "short");
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("thumbprint", result.Error, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Resolver_DirectoryProofInMixedBody_VerifiesAcceptedKeyAndFailsForSkippedOnlyProof()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        var json = Directory(publicKey.ToJson(), UnknownKey("ml-dsa-1"));
        using (var handler = new StubHttpMessageHandler(_ => SignedDirectoryResponse(json, key, publicKey.ComputeThumbprint())))
        using (var resolver = CreateResolver(handler, options => options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse))
        {
            var result = await resolver.ResolveAsync(WellKnownAgentUrl, publicKey.ComputeThumbprint());
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
            Assert.True(result.ResponseSignatureVerified);
        }

        using (var handler = new StubHttpMessageHandler(_ => SignedDirectoryResponse(json, key, "ml-dsa-1")))
        using (var resolver = CreateResolver(handler, options => options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse))
        {
            var result = await resolver.ResolveAsync(WellKnownAgentUrl, publicKey.ComputeThumbprint());
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("not published", result.Error, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Resolver_OriginOnlyUrlWithShortOperatorKidAndUnsupportedSibling_Resolves()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = key.ToPublic();
        publicKey.Kid = "short";
        var json = Directory(publicKey.ToJson(), UnknownKey("ml-dsa-1"));
        string? requestedUri = null;
        var handler = new StubHttpMessageHandler(request =>
        {
            requestedUri = request.RequestUri!.AbsoluteUri;
            return DirectoryResponse(json);
        });
        using var resolver = CreateResolver(handler);

        var result = await resolver.ResolveAsync(new Uri("https://agent.example"), "short");

        Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        Assert.Equal(publicKey.ComputeThumbprint(), result.Key!.ComputeThumbprint());
        Assert.Equal(WellKnownAgentUrl.AbsoluteUri, requestedUri);
    }

    private static WebBotAuthDirectoryKeyResolver CreateResolver(
        StubHttpMessageHandler handler,
        Action<WebBotAuthDirectoryOptions>? configure = null)
    {
        var options = new WebBotAuthDirectoryOptions { AllowPrivateNetwork = true };
        configure?.Invoke(options);
        return new WebBotAuthDirectoryKeyResolver(options, handler, new ManualTimeProvider(T0));
    }

    private static HttpResponseMessage DirectoryResponse(string json)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8),
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType) { CharSet = "utf-8" };
        return response;
    }

    private static HttpResponseMessage SignedDirectoryResponse(string json, JsonWebKey signingKey, string proofKeyId)
    {
        var body = Encoding.UTF8.GetBytes(json);
        var digest = ContentDigest.ComputeSha256(body);
        var now = T0.ToUnixTimeSeconds();
        var inputText = $"sig1=(\"@authority\";req \"content-digest\");created={now};expires={now + 300};keyid=\"{proofKeyId}\";alg=\"ed25519\";tag=\"{WebBotAuthConstants.DirectoryTag}\"";
        var headers = new HttpHeaderCollection();
        headers.Set("Content-Type", WebBotAuthConstants.DirectoryMediaType);
        headers.Set(WebBotAuthConstants.ContentDigestHeader, digest);
        headers.Set(WebBotAuthConstants.SignatureInputHeader, inputText);
        var message = HttpSignatureMessage.CreateResponse(200, WellKnownAgentUrl, headers, body);
        message.RelatedRequest = HttpSignatureMessage.CreateRequest("GET", WellKnownAgentUrl);
        var input = HttpSignatureFields.ParseSignatureInputs(headers).Single();
        var signature = HttpSignatureCrypto.Sign(message, input, signingKey, HttpSignatureAlgorithm.Ed25519);
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body),
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType);
        response.Headers.TryAddWithoutValidation(WebBotAuthConstants.ContentDigestHeader, digest);
        response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureInputHeader, inputText);
        response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureHeader, "sig1=" + SfSerializer.SerializeBareItem(signature));
        return response;
    }

    private static string UnknownKey(string kid) =>
        $"{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"kid\":\"{kid}\",\"pub\":\"AAAA\"}}";

    private static string Directory(params string[] entries) =>
        "{\"keys\":[" + string.Join(",", entries) + "]}";
}
