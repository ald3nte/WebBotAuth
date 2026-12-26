using System.Net;
using System.Security.Cryptography;
using System.Text;
using WebBotAuth;
using WebBotAuth.HttpClient;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class EnterpriseFeaturesTests
{
    private static readonly DateTimeOffset T0 = new(2026, 8, 1, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Verify_AllowedAgentIdentifiers_BlocksUntrustedAgentsBeforeNetworkFetch()
    {
        var time = new ManualTimeProvider(T0);
        var trustedKey = WebBotAuthKeyGenerator.GenerateEd25519();
        var untrustedKey = WebBotAuthKeyGenerator.GenerateEd25519();

        var trustedUri = new Uri("https://chatgpt.example/.well-known/http-message-signatures-directory");
        var untrustedUri = new Uri("https://evil-bot.example/.well-known/http-message-signatures-directory");

        var resolverCalls = 0;
        var countingResolver = new CountingResolver((uri, keyId) =>
        {
            Interlocked.Increment(ref resolverCalls);
            if (uri.Host == "chatgpt.example" && keyId == trustedKey.ComputeThumbprint())
            {
                return WebBotAuthKeyResolution.Found(trustedKey.ToPublic());
            }

            return WebBotAuthKeyResolution.Found(untrustedKey.ToPublic());
        });

        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions
            {
                // Intentionally non-canonical casing/port to verify normalization of allowlist entries.
                AllowedAgentIdentifiers = new[] { "HTTPS://ChatGPT.Example:443/.well-known/http-message-signatures-directory" },
            },
            countingResolver,
            timeProvider: time);

        // Untrusted agent is rejected immediately as UntrustedSignatureAgent with ZERO resolver/network calls!
        var untrustedMsg = CreateSignedRequest(untrustedKey, untrustedUri, time);
        var untrustedResult = await verifier.VerifyAsync(untrustedMsg);
        Assert.Equal(WebBotAuthOutcome.Invalid, untrustedResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.UntrustedSignatureAgent, untrustedResult.Signatures[0].Code);
        Assert.Equal(0, Volatile.Read(ref resolverCalls));

        // Trusted agent (even with query parameter on fetch URL) matches identifier allowlist and resolves key.
        var trustedFetchWithQuery = new Uri("https://chatgpt.example/.well-known/http-message-signatures-directory?shard=eu");
        var trustedMsg = CreateSignedRequest(trustedKey, trustedFetchWithQuery, time);
        var trustedResult = await verifier.VerifyAsync(trustedMsg);
        Assert.True(trustedResult.IsVerified, trustedResult.Signatures.FirstOrDefault()?.Detail);
        Assert.Equal(1, Volatile.Read(ref resolverCalls));
    }

    [Fact]
    public async Task Verify_AllowedAgentHostsAndCustomValidator_EnforceStrictDomainBoundariesAndFailClosed()
    {
        var time = new ManualTimeProvider(T0);
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var resolver = new CountingResolver((_, _) => WebBotAuthKeyResolution.Found(key.ToPublic()));

        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions
            {
                AllowedAgentHosts = new[] { "exact.partner.example", ".crawler.example" },
                AgentTrustValidator = agent => agent.IsWellKnown,
                EnableReplayProtection = false,
            },
            resolver,
            timeProvider: time);

        // Exact host + well-known path -> Verified
        var exactOk = CreateSignedRequest(key, new Uri("https://exact.partner.example/.well-known/http-message-signatures-directory"), time);
        Assert.True((await verifier.VerifyAsync(exactOk)).IsVerified);

        // Subdomain of .crawler.example + well-known path -> Verified
        var subOk = CreateSignedRequest(key, new Uri("https://eu.bot.crawler.example/.well-known/http-message-signatures-directory"), time);
        Assert.True((await verifier.VerifyAsync(subOk)).IsVerified);

        // Lookalike suffix attack (evilcrawler.example vs .crawler.example) -> Rejected!
        var lookalike = CreateSignedRequest(key, new Uri("https://evilcrawler.example/.well-known/http-message-signatures-directory"), time);
        Assert.Equal(WebBotAuthReasonCodes.UntrustedSignatureAgent, (await verifier.VerifyAsync(lookalike)).Signatures[0].Code);

        // Apex crawler.example when only ".crawler.example" (subdomains) is listed -> Rejected!
        var apex = CreateSignedRequest(key, new Uri("https://crawler.example/.well-known/http-message-signatures-directory"), time);
        Assert.Equal(WebBotAuthReasonCodes.UntrustedSignatureAgent, (await verifier.VerifyAsync(apex)).Signatures[0].Code);

        // Subdomain of exact.partner.example (no leading dot) -> Rejected!
        var unexpectedSub = CreateSignedRequest(key, new Uri("https://sub.exact.partner.example/.well-known/http-message-signatures-directory"), time);
        Assert.Equal(WebBotAuthReasonCodes.UntrustedSignatureAgent, (await verifier.VerifyAsync(unexpectedSub)).Signatures[0].Code);

        // Host allowed, but custom AgentTrustValidator requires well-known path -> Rejected (AND semantics)!
        var nonWellKnown = CreateSignedRequest(key, new Uri("https://eu.crawler.example/custom-jwks.json"), time);
        Assert.Equal(WebBotAuthReasonCodes.UntrustedSignatureAgent, (await verifier.VerifyAsync(nonWellKnown)).Signatures[0].Code);

        // Empty AllowedAgentHosts denies everything (fail-closed)
        var denyAllVerifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions { AllowedAgentHosts = Array.Empty<string>() },
            resolver,
            timeProvider: time);
        Assert.Equal(WebBotAuthReasonCodes.UntrustedSignatureAgent, (await denyAllVerifier.VerifyAsync(exactOk)).Signatures[0].Code);
    }

    [Fact]
    public async Task AsyncKmsSigner_SignsWithoutExportingPrivateJwk_InCoreAndHttpClientHandler()
    {
        var time = new ManualTimeProvider(T0);
        var agentUri = new Uri("https://enterprise-bot.example/.well-known/http-message-signatures-directory");

        using var hsmKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var kmsSigner = new SimulatedHsmP256Signer(hsmKey);

        // PublicKey exposed by KMS signer has NO private key parameter 'D'
        Assert.False(kmsSigner.PublicKey.HasPrivateMaterial);
        Assert.Null(kmsSigner.PublicKey.D);

        var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, kmsSigner.PublicKey);
        var verifier = new WebBotAuthVerifier(
            new WebBotAuthVerificationOptions
            {
                AllowedAgentIdentifiers = new[] { agentUri.AbsoluteUri },
            },
            resolver,
            timeProvider: time);

        // 1. Direct SignRequestAsync
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", agentUri));
        var directMessage = HttpSignatureMessage.CreateRequest(
            "POST",
            new Uri("https://api.origin.example/v1/events?source=kms"),
            headers,
            Encoding.UTF8.GetBytes("{\"hsm\":true}"));

        var signed = await WebBotAuthSigner.SignRequestAsync(directMessage, kmsSigner, timeProvider: time);
        Assert.Equal(HttpSignatureAlgorithm.EcdsaP256Sha256, signed.Algorithm);
        Assert.Equal(1, kmsSigner.SignCalls);
        Assert.True((await verifier.VerifyAsync(directMessage)).IsVerified);

        // 2. HttpClient WebBotAuthSigningHandler configured with Signer (no private JWK Key)
        HttpSignatureMessage? captured = null;
        var transport = new StubHttpMessageHandler(async (request, token) =>
        {
            var body = request.Content is not null
                ? await request.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false)
                : null;
            captured = HttpSignatureMessage.FromHttpRequestMessage(request);
            captured.Body = body;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var handler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Signer = kmsSigner,
                SignatureAgent = agentUri,
            },
            time,
            transport);
        using var client = new System.Net.Http.HttpClient(handler);

        using var response = await client.PostAsync(
            "https://api.origin.example/v1/orders",
            new StringContent("{\"id\":123}", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, kmsSigner.SignCalls);
        Assert.NotNull(captured);
        var handlerVerified = await verifier.VerifyAsync(captured!);
        Assert.True(handlerVerified.IsVerified, handlerVerified.Signatures.FirstOrDefault()?.Detail);
        Assert.Equal(kmsSigner.PublicKey.ComputeThumbprint(), handlerVerified.PrimarySignature!.KeyId);

        // JwkWebBotAuthSigner adapter & option validation
        var edKey = WebBotAuthKeyGenerator.GenerateEd25519();
        var jwkSigner = new JwkWebBotAuthSigner(edKey);
        Assert.Equal(HttpSignatureAlgorithm.Ed25519, jwkSigner.Algorithm);
        Assert.False(jwkSigner.PublicKey.HasPrivateMaterial);
        Assert.Throws<ArgumentException>(() => new JwkWebBotAuthSigner(edKey.ToPublic()));
        Assert.Throws<ArgumentException>(() => new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
        {
            SignatureAgent = agentUri,
        }));
    }

    private static HttpSignatureMessage CreateSignedRequest(JsonWebKey key, Uri agentUri, TimeProvider time)
    {
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", agentUri));
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/data"), headers);
        WebBotAuthSigner.SignRequest(message, key, timeProvider: time);
        return message;
    }

    private sealed class CountingResolver : IWebBotAuthKeyResolver
    {
        private readonly Func<Uri, string, WebBotAuthKeyResolution> _resolve;

        public CountingResolver(Func<Uri, string, WebBotAuthKeyResolution> resolve) => _resolve = resolve;

        public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(_resolve(agentUrl, keyId));
    }

    private sealed class SimulatedHsmP256Signer : IWebBotAuthAsyncSigner
    {
        private readonly ECDsa _ecdsa;
        private int _calls;

        public SimulatedHsmP256Signer(ECDsa ecdsa)
        {
            _ecdsa = ecdsa;
            var p = ecdsa.ExportParameters(includePrivateParameters: false);
            PublicKey = new JsonWebKey
            {
                Kty = "EC",
                Crv = "P-256",
                X = Convert.ToBase64String(p.Q.X!).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
                Y = Convert.ToBase64String(p.Q.Y!).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
                Use = "sig",
            };
            PublicKey.Kid = PublicKey.ComputeThumbprint();
        }

        public int SignCalls => Volatile.Read(ref _calls);

        public HttpSignatureAlgorithm Algorithm => HttpSignatureAlgorithm.EcdsaP256Sha256;

        public string? KeyId => PublicKey.Kid;

        public JsonWebKey PublicKey { get; }

        public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _calls);
            return _ecdsa.SignData(signatureBaseUtf8.Span, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
    }
}
