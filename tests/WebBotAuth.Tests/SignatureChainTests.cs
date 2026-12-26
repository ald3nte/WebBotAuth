using System.Text;
using WebBotAuth;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class SignatureChainTests
{
    private static readonly DateTimeOffset T0 = new(2026, 8, 2, 12, 0, 0, TimeSpan.Zero);
    private static readonly Uri AgentUri = new("https://agent.example/.well-known/http-message-signatures-directory");

    [Fact]
    public void SignatureBase_RejectsEquivalentComponentIdentifiersWithReorderedParameters()
    {
        var headers = new HttpHeaderCollection();
        headers.Set("x-test", "a=1");
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"), headers);

        var first = new SfParameters();
        first["key"] = "a";
        first["sf"] = true;
        var second = new SfParameters();
        second["sf"] = true;
        second["key"] = "a";
        var input = SignatureInput.Create(
            "sig1",
            new[] { new ComponentIdentifier("x-test", first), new ComponentIdentifier("x-test", second) },
            new SfParameters());

        var ex = Assert.Throws<SignatureBaseException>(() => HttpSignatureBase.Create(message, input));
        Assert.Contains("x-test", ex.Message, StringComparison.Ordinal);
        Assert.Contains("appears more than once", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verifier_RejectsChainedSignatureWithoutRequiredInnerCoverage()
    {
        var time = new ManualTimeProvider(T0);
        var innerKey = WebBotAuthKeyGenerator.GenerateEd25519();
        var outerKey = WebBotAuthKeyGenerator.GenerateEc("P-256");
        var resolver = new InMemoryWebBotAuthKeyResolver()
            .Add(AgentUri, innerKey.ToPublic())
            .Add(AgentUri, outerKey.ToPublic());
        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { EnableReplayProtection = false },
            resolver,
            timeProvider: time);

        // Case 1: outer covers "signature";key="sig1" but omits "signature-input";key="sig1".
        var missingInput = CreateInnerSignedMessage(innerKey, time);
        AddRawOuterSignature(
            missingInput,
            outerKey,
            time,
            new[]
            {
                new ComponentIdentifier("@authority"),
                new ComponentIdentifier("signature-agent", Key("sig2")),
                new ComponentIdentifier("signature", Key("sig1")),
            },
            includeInnerInput: false);
        var missingInputResult = await verifier.VerifyAsync(missingInput);
        var missingInputOuter = missingInputResult.Signatures.Single(signature => signature.Label == "sig2");
        Assert.Equal(WebBotAuthOutcome.Invalid, missingInputOuter.Outcome);
        Assert.Equal("invalid_signature_chain", missingInputOuter.Code);

        // Case 2: outer covers signature-input but omits components listed by the inner signature.
        var missingComponents = CreateInnerSignedMessage(innerKey, time);
        AddRawOuterSignature(
            missingComponents,
            outerKey,
            time,
            new[]
            {
                new ComponentIdentifier("@authority"),
                new ComponentIdentifier("signature-agent", Key("sig2")),
                new ComponentIdentifier("signature", Key("sig1")),
            },
            includeInnerInput: true);
        var missingComponentsResult = await verifier.VerifyAsync(missingComponents);
        var missingComponentsOuter = missingComponentsResult.Signatures.Single(signature => signature.Label == "sig2");
        Assert.Equal(WebBotAuthOutcome.Invalid, missingComponentsOuter.Outcome);
        Assert.Equal("invalid_signature_chain", missingComponentsOuter.Code);

        // The inner signature itself remains valid and independently verifiable.
        Assert.Contains(missingComponentsResult.Signatures, signature =>
            signature.Label == "sig1" && signature.Outcome == WebBotAuthOutcome.Verified);
    }

    [Fact]
    public async Task SignerAndVerifier_SupportConformingChainedSignatures()
    {
        var time = new ManualTimeProvider(T0);
        var innerKey = WebBotAuthKeyGenerator.GenerateEd25519();
        var outerKey = WebBotAuthKeyGenerator.GenerateEc("P-256");
        var resolver = new InMemoryWebBotAuthKeyResolver()
            .Add(AgentUri, innerKey.ToPublic())
            .Add(AgentUri, outerKey.ToPublic());
        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { EnableReplayProtection = false },
            resolver,
            timeProvider: time);

        var message = CreateInnerSignedMessage(innerKey, time);
        var outerKeyParam = Key("sig1");
        WebBotAuthSigner.SignRequest(
            message,
            outerKey,
            new WebBotAuthSigningOptions
            {
                Label = "sig2",
                AdditionalComponents =
                {
                    new ComponentIdentifier("signature", outerKeyParam),
                },
            },
            time);

        // The signer MUST also cover "signature-input";key="sig1" and every component listed by sig1.
        message.Headers.TryGetValues(WebBotAuthConstants.SignatureInputHeader, out var inputs);
        var outerInput = Assert.Single(inputs!, value => value.StartsWith("sig2=", StringComparison.Ordinal));
        Assert.Contains("\"signature-input\";key=\"sig1\"", outerInput, StringComparison.Ordinal);
        Assert.Contains("\"signature-agent\";key=\"sig1\"", outerInput, StringComparison.Ordinal);
        Assert.Contains("\"@query-param\";name=\"id\"", outerInput, StringComparison.Ordinal);

        var result = await verifier.VerifyAsync(message);
        Assert.True(result.IsVerified);
        Assert.Equal(2, result.Signatures.Count);
        Assert.All(result.Signatures, signature => Assert.Equal(WebBotAuthOutcome.Verified, signature.Outcome));
    }

    private static SfParameters Key(string key)
    {
        var parameters = new SfParameters();
        parameters["key"] = key;
        return parameters;
    }

    private static HttpSignatureMessage CreateInnerSignedMessage(JsonWebKey innerKey, TimeProvider time)
    {
        var headers = new HttpHeaderCollection();
        headers.Add(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentUri));
        headers.Add(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig2", AgentUri));
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/items?id=7"), headers);
        WebBotAuthSigner.SignRequest(
            message,
            innerKey,
            new WebBotAuthSigningOptions { Label = "sig1", Nonce = "inner-nonce" },
            time);
        return message;
    }

    private static void AddRawOuterSignature(
        HttpSignatureMessage message,
        JsonWebKey outerKey,
        TimeProvider time,
        IReadOnlyList<ComponentIdentifier> baseComponents,
        bool includeInnerInput)
    {
        var now = time.GetUtcNow().ToUnixTimeSeconds();
        var components = new List<ComponentIdentifier>(baseComponents);
        if (includeInnerInput)
        {
            components.Add(new ComponentIdentifier("signature-input", Key("sig1")));
        }

        var parameters = new SfParameters
        {
            ["created"] = now,
            ["keyid"] = outerKey.ComputeThumbprint(),
            ["alg"] = "ecdsa-p256-sha256",
            ["expires"] = now + 300,
            ["nonce"] = "outer-nonce",
            ["tag"] = WebBotAuthConstants.Tag,
        };
        var input = SignatureInput.Create("sig2", components, parameters);
        var signatureBase = HttpSignatureBase.Create(message, input);
        var signatureBytes = HttpSignatureCrypto.SignSignatureBase(signatureBase, outerKey, HttpSignatureAlgorithm.EcdsaP256Sha256);
        message.Headers.Add(WebBotAuthConstants.SignatureInputHeader, input.SerializeMember());
        message.Headers.Add(WebBotAuthConstants.SignatureHeader, "sig2=" + SfSerializer.SerializeBareItem(signatureBytes));
    }
}
