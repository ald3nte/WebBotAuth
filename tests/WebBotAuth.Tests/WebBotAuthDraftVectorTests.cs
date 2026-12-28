using System.Net;
using System.Net.Http.Headers;
using System.Text;
using WebBotAuth;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class WebBotAuthDraftVectorTests
{
    private static readonly DateTimeOffset CreatedAt = DateTimeOffset.FromUnixTimeSeconds(1735689600);
    private const string AgentUrl = "https://signature-agent.test";
    private const string RsaKeyId = "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";
    private const string EdKeyId = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";

    private const string E11Input = "sig2=(\"@authority\" \"signature-agent\";key=\"sig2\");created=1735689600;keyid=\"oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA\";alg=\"rsa-pss-sha512\";expires=4889289600;nonce=\"wcfPQPh7SzkvrIVvhD00vNk9PkxJNY2NVbYl2PVBB4zmUoluSwE7W6bPtF60QA3k8g06FU7PPCD+J58YofY1zg==\";tag=\"web-bot-auth\"";
    private const string E11Signature = "sig2=:iOCCPgZeV5D5KlfZLXIFQOZR2njqFiCMZIrb5HRRLrFZR5Wtpsn7HwbKfWYHqW3dYU7HV/RohjNg7fuyQ1Mdy2J4mya9JnQCZtCcIcOK/LM9Yc6g6ZTw0onurllrzEzuNQIFFkBTgPJZlA3rHioFrmDmn+nnN7HaC+it/PA2iGfENHYq9D3Ud7ZeDICmF1s5bsMgc+y+MxTPFQHxOEyhbCDjZbT5yeSkGP1Czczg7Cpf0Fz/wuF3mJJ7TL1mzQk3PPizXFr/EnjdUWri1/W8M/f93d389BFF+qbkISzAvOHEk5TqOoyrzzotTn3xmYN6SCGTHG42fK4rA4Ei0qCnnA==:";

    private const string E12Input = "sig2=(\"@authority\" \"signature-agent\");created=1735689600;keyid=\"oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA\";alg=\"rsa-pss-sha512\";expires=1735693200;nonce=\"XSHtZVCThSIAksXsH9WBs6AtxtXC0eQGiIcUGSoJstFs8lAWakjhrfwzLhyjtme5iXMZvmFWqDEs6cT3Jf+BbQ==\";tag=\"web-bot-auth\"";
    private const string E12Signature = "sig2=:I1QWNzGXdP1a4dSvOHLCVOOanEYHDk+ZsVxM9MLX/p4ko69ghKwR5EOtAD96g7g4GWP7lmpM/jFAf9q8EFRDTPLjUXySwMv4YPgabv2LQihTJG2y8a2m6IGltyruwQNiqSJVUuRaG9+b17CGmAMFZh30X6GXLdQJrCARpeTqPwp2DC+a8haDE/VE5EruqzjA5/2mKwvrkzkSqeW5tOVtFwWRRHIOidquf/8Je6kM9mhgkg4arudLA5SL4wyyYE1jURIgcOl8agrfdJ5Def23DIRtiOLRa8jT9cpTLFAuFHN+mrZA/LH9h0gSIg1cPb+0cMASee5uku1KjWcFer7jWA==:";

    private const string E21Input = "sig2=(\"@authority\" \"signature-agent\";key=\"sig2\");created=1735689600;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";alg=\"ed25519\";expires=4889289600;nonce=\"n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==\";tag=\"web-bot-auth\"";
    private const string E21Signature = "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:";

    private const string E22Input = "sig2=(\"@authority\" \"signature-agent\");created=1735689600;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";alg=\"ed25519\";expires=1735693200;nonce=\"e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==\";tag=\"web-bot-auth\"";
    private const string E22Signature = "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:";

    private const string E23Body = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\",\"use\":\"sig\"}]}";
    private const string E23Digest = "sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:";
    private const string E23Input = "binding=(\"@authority\";req \"content-digest\");created=1735689600;expires=4889289600;keyid=\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\";tag=\"http-message-signatures-directory\"";
    private const string E23Signature = "binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:";

    [Fact]
    public async Task E11_RsaPssDictionarySignatureAgent_Verifies()
    {
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(new Uri(AgentUrl), TestKeys.RfcKey("test-key-rsa-pss"));
        var verifier = CreateVerifier(resolver, rejectTestKeys: false);
        var result = await verifier.VerifyAsync(CreateRequestMessage(E11Input, E11Signature, "sig2=\"https://signature-agent.test\""));
        Assert.Equal(WebBotAuthOutcome.Verified, result.Outcome);
        var signature = Assert.Single(result.Signatures);
        Assert.Equal("sig2", signature.Label);
        Assert.Equal(RsaKeyId, signature.KeyId);
        Assert.Equal(HttpSignatureAlgorithm.RsaPssSha512, signature.Algorithm);
        Assert.Equal("https://signature-agent.test/.well-known/http-message-signatures-directory", signature.AgentIdentifier);
        Assert.Equal(CreatedAt.ToUnixTimeSeconds(), signature.Created);
        Assert.Equal(4889289600, signature.Expires);
        Assert.False(signature.DirectoryResponseSigned);

        // Same request, same verifier: replay with the same nonce must now fail.
        var replay = await verifier.VerifyAsync(CreateRequestMessage(E11Input, E11Signature, "sig2=\"https://signature-agent.test\""));
        Assert.Equal(WebBotAuthOutcome.Invalid, replay.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.ReplayDetected, replay.Signatures.Single().Code);
    }

    [Fact]
    public async Task E12_RsaPssLegacyStringSignatureAgent_Verifies()
    {
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(new Uri(AgentUrl), TestKeys.RfcKey("test-key-rsa-pss"));
        var result = await CreateVerifier(resolver, rejectTestKeys: false)
            .VerifyAsync(CreateRequestMessage(E12Input, E12Signature, "\"https://signature-agent.test\""));
        Assert.Equal(WebBotAuthOutcome.Verified, result.Outcome);
        Assert.Equal(RsaKeyId, result.Signatures.Single().KeyId);

        var strict = await CreateVerifier(resolver, rejectTestKeys: false, options => options.AcceptLegacySignatureAgentString = false)
            .VerifyAsync(CreateRequestMessage(E12Input, E12Signature, "\"https://signature-agent.test\""));
        Assert.Equal(WebBotAuthOutcome.Invalid, strict.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.InvalidSignatureAgent, strict.Signatures.Single().Code);
    }

    [Fact]
    public async Task E21_Ed25519DictionarySignatureAgent_Verifies()
    {
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(new Uri(AgentUrl), TestKeys.RfcKey("test-key-ed25519"));
        var result = await CreateVerifier(resolver, rejectTestKeys: false)
            .VerifyAsync(CreateRequestMessage(E21Input, E21Signature, "sig2=\"https://signature-agent.test\""));
        Assert.Equal(WebBotAuthOutcome.Verified, result.Outcome);
        var signature = Assert.Single(result.Signatures);
        Assert.Equal(EdKeyId, signature.KeyId);
        Assert.Equal(HttpSignatureAlgorithm.Ed25519, signature.Algorithm);
    }

    [Fact]
    public async Task E22_Ed25519LegacyStringSignatureAgent_Verifies()
    {
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(new Uri(AgentUrl), TestKeys.RfcKey("test-key-ed25519"));
        var result = await CreateVerifier(resolver, rejectTestKeys: false)
            .VerifyAsync(CreateRequestMessage(E22Input, E22Signature, "\"https://signature-agent.test\""));
        Assert.Equal(WebBotAuthOutcome.Verified, result.Outcome);
        Assert.Equal(EdKeyId, result.Signatures.Single().KeyId);
    }

    [Fact]
    public async Task E2X_Ed25519Vector_IsRejectedWhenTestKeysAreNotAllowed()
    {
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(new Uri(AgentUrl), TestKeys.RfcKey("test-key-ed25519"));
        var result = await CreateVerifier(resolver, rejectTestKeys: true)
            .VerifyAsync(CreateRequestMessage(E21Input, E21Signature, "sig2=\"https://signature-agent.test\""));
        Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.TestKeyRejected, result.Signatures.Single().Code);
    }

    [Fact]
    public async Task E23_SignedDirectoryResponse_MatchesVectorAndResolvesVerifiedKey()
    {
        var body = Encoding.UTF8.GetBytes(E23Body);
        Assert.Equal(E23Digest, ContentDigest.ComputeSha256(body));

        var time = new ManualTimeProvider(CreatedAt);
        var stub = new StubHttpMessageHandler(_ => SignedDirectoryResponse(body, E23Input, E23Signature));
        var resolverOptions = DirectoryOptions(rejectTestKeys: false);
        using var resolver = new WebBotAuthDirectoryKeyResolver(resolverOptions, stub, time);
        var result = await resolver.ResolveAsync(
            new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
            EdKeyId);
        Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
        Assert.True(result.ResponseSignatureVerified);
        Assert.Equal("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs", result.Key!.X);
        Assert.Null(result.Key.D);

        // A tampered proof signature must fail the fetch.
        var tamperedSignature = E23Signature[..^2] + "A=:";
        using var tamperedResolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: false),
            new StubHttpMessageHandler(_ => SignedDirectoryResponse(body, E23Input, tamperedSignature)),
            time);
        var tampered = await tamperedResolver.ResolveAsync(
            new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
            EdKeyId);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, tampered.Status);

        // Rejecting test keys also applies to directory proofs: a response whose
        // possession proof relies on a known test key fails closed.
        using var strictResolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: true),
            new StubHttpMessageHandler(_ => SignedDirectoryResponse(body, E23Input, E23Signature)),
            time);
        var strict = await strictResolver.ResolveAsync(
            new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
            EdKeyId);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, strict.Status);
        Assert.Contains("test key", strict.Error, StringComparison.OrdinalIgnoreCase);

        // In ValidatePresent mode an unsigned directory is still fetched, but its
        // published test keys are filtered out.
        using var filteredResolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: true),
            new StubHttpMessageHandler(_ => UnsignedDirectoryResponse(body)),
            time);
        var filtered = await filteredResolver.ResolveAsync(
            new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
            EdKeyId);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, filtered.Status);
        Assert.False(filtered.ResponseSignatureVerified);
    }

    [Fact]
    public async Task E23_DirectorySignature_RejectsTamperedBodyAndFutureCreated()
    {
        var body = Encoding.UTF8.GetBytes(E23Body);
        var time = new ManualTimeProvider(CreatedAt);
        var tamperedBody = Encoding.UTF8.GetBytes(E23Body.Replace("use\":\"sig\"", "use\":\"enc\"", StringComparison.Ordinal));

        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: false),
            new StubHttpMessageHandler(_ => SignedDirectoryResponse(tamperedBody, E23Input, E23Signature)),
            time))
        {
            var result = await resolver.ResolveAsync(
                new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
                EdKeyId);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
        }

        var futureInput = E23Input.Replace("created=1735689600", "created=1735689601", StringComparison.Ordinal);
        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: false),
            new StubHttpMessageHandler(_ => SignedDirectoryResponse(body, futureInput, E23Signature)),
            time))
        {
            var result = await resolver.ResolveAsync(
                new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
                EdKeyId);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Failed, result.Status);
            Assert.Contains("future", result.Error, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task E23_DirectorySignature_RejectedWhenPolicyRequiresProof()
    {
        var body = Encoding.UTF8.GetBytes(E23Body);
        var time = new ManualTimeProvider(CreatedAt);

        // A directory without any response proof is accepted in ValidatePresent mode...
        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: false),
            new StubHttpMessageHandler(_ => UnsignedDirectoryResponse(body)),
            time))
        {
            var result = await resolver.ResolveAsync(
                new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
                EdKeyId);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Status);
            Assert.False(result.ResponseSignatureVerified);
        }

        // ...but keys without a valid proof are not usable when RequireProofForUse is set.
        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: false, WebBotAuthDirectorySignaturePolicy.RequireProofForUse),
            new StubHttpMessageHandler(_ => UnsignedDirectoryResponse(body)),
            time))
        {
            var result = await resolver.ResolveAsync(
                new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
                EdKeyId);
            Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, result.Status);
        }

        // A valid proof makes the signed key usable when proof is required, and marks it as verified.
        using (var resolver = new WebBotAuthDirectoryKeyResolver(
            DirectoryOptions(rejectTestKeys: false, WebBotAuthDirectorySignaturePolicy.RequireProofForUse),
            new StubHttpMessageHandler(_ => SignedDirectoryResponse(body, E23Input, E23Signature)),
            time))
        {
            var result = await resolver.ResolveAsync(
                new Uri("https://signature-agent.test/.well-known/http-message-signatures-directory"),
                EdKeyId);
            Assert.True(result.Status == WebBotAuthKeyResolutionStatus.Found, result.Error);
            Assert.True(result.ResponseSignatureVerified);
        }
    }

    private static WebBotAuthDirectoryOptions DirectoryOptions(
        bool rejectTestKeys,
        WebBotAuthDirectorySignaturePolicy policy = WebBotAuthDirectorySignaturePolicy.ValidatePresent) => new()
    {
        AllowPrivateNetwork = true,
        RejectKnownTestKeys = rejectTestKeys,
        SignaturePolicy = policy,
    };

    private static HttpResponseMessage SignedDirectoryResponse(byte[] body, string signatureInput, string signature)
    {
        var response = UnsignedDirectoryResponse(body);
        response.Headers.TryAddWithoutValidation("Content-Digest", E23Digest);
        response.Headers.TryAddWithoutValidation("Signature-Input", signatureInput);
        response.Headers.TryAddWithoutValidation("Signature", signature);
        return response;
    }

    private static HttpResponseMessage UnsignedDirectoryResponse(byte[] body)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body),
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType);
        return response;
    }

    private static WebBotAuthVerifier CreateVerifier(
        IWebBotAuthKeyResolver resolver,
        bool rejectTestKeys,
        Action<WebBotAuthVerificationOptions>? configure = null)
    {
        var options = new WebBotAuthVerificationOptions
        {
            MaxSignatureLifetime = null,
            RejectKnownTestKeys = rejectTestKeys,
            AllowedClockSkew = TimeSpan.Zero,
        };
        configure?.Invoke(options);
        return new WebBotAuthVerifier(options, resolver, timeProvider: new ManualTimeProvider(CreatedAt));
    }

    private static HttpSignatureMessage CreateRequestMessage(string input, string signature, string signatureAgent)
    {
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, signatureAgent);
        headers.Set(WebBotAuthConstants.SignatureInputHeader, input);
        headers.Set(WebBotAuthConstants.SignatureHeader, signature);
        return HttpSignatureMessage.CreateRequest("GET", new Uri("https://example.com/"), headers);
    }
}
