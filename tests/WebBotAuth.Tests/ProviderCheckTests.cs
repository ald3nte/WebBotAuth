using System.Net;
using System.Text;
using WebBotAuth;
using WebBotAuth.ProviderCheck;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class ProviderCheckTests
{
    private static readonly Uri AgentDirectoryUrl = new("https://agent.example/.well-known/http-message-signatures-directory");

    [Fact]
    public void ProofKeyId_SelectsDirectoryTaggedMember_IgnoresOtherTags()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.Headers.TryAddWithoutValidation(
            WebBotAuthConstants.SignatureInputHeader,
            "sig1=(\"@authority\");created=1766923200;expires=1766923500;keyid=\"other-key\";tag=\"web-bot-auth\", "
            + "sig2=(\"@authority\");created=1766923200;expires=1766923500;keyid=\"directory-key\";tag=\"" + WebBotAuthConstants.DirectoryTag + "\", "
            + "sig3=(\"@authority\");created=1766923200;expires=1766923500;keyid=\"later-key\";tag=\"" + WebBotAuthConstants.DirectoryTag + "\"");

        var keyId = DirectoryProof.TryGetProofKeyId(response);

        Assert.Equal("directory-key", keyId);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("malformed")]
    [InlineData("non-directory")]
    [InlineData("directory-without-keyid")]
    public void ProofKeyId_ReturnsNull_WhenMissingMalformedOrNonDirectory(string scenario)
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        switch (scenario)
        {
            case "missing":
                break;
            case "malformed":
                response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureInputHeader, "sig1=(\"@authority\";keyid=\"broken\"");
                break;
            case "non-directory":
                response.Headers.TryAddWithoutValidation(
                    WebBotAuthConstants.SignatureInputHeader,
                    "sig1=(\"@authority\");created=1766923200;expires=1766923500;keyid=\"other\";tag=\"web-bot-auth\"");
                break;
            case "directory-without-keyid":
                response.Headers.TryAddWithoutValidation(
                    WebBotAuthConstants.SignatureInputHeader,
                    "sig1=(\"@authority\");created=1766923200;expires=1766923500;tag=\"" + WebBotAuthConstants.DirectoryTag + "\"");
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(scenario));
        }

        Assert.Null(DirectoryProof.TryGetProofKeyId(response));
    }

    [Fact]
    public async Task Runner_SignedDirectory_UsesProofKey_AndReportsProofOkForAllViews()
    {
        var first = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        first.Kid = "first";
        var signingKey = WebBotAuthKeyGenerator.GenerateEd25519();
        var second = signingKey.ToPublic();
        second.Kid = "second";
        var handler = new StubHttpMessageHandler(_ => ProviderCheckTestSupport.SignedDirectoryResponse(
            signingKey,
            new[] { first, second },
            "second",
            "\"@authority\";req",
            signAsRequest: false,
            directoryUrl: AgentDirectoryUrl,
            now: ProviderCheckTestSupport.FixedNow));
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider())));

        Assert.True(result.IsSuccess);
        Assert.Null(result.DirectoryError);
        Assert.Equal("second", result.KeyId);
        Assert.Equal(4, handler.Calls);
        foreach (var view in new[] { result.Default, result.RequireProof, result.Origin })
        {
            Assert.NotNull(view);
            Assert.Equal(WebBotAuthKeyResolutionStatus.Found, view!.Status);
            Assert.True(view.ResponseSignatureVerified);
            Assert.Equal("Found (proof OK)", ProviderCheckFormatter.FormatStatus(view));
        }
    }

    [Fact]
    public async Task Runner_UnsignedDirectory_TreatsOriginAsValidatePresent_AndRequireProofAsInformational()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        key.Kid = "public-key";
        var handler = new StubHttpMessageHandler(_ => ProviderCheckTestSupport.UnsignedDirectoryResponse(key));
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider())));

        Assert.True(result.IsSuccess);
        Assert.Null(result.DirectoryError);
        Assert.Equal(4, handler.Calls);
        Assert.NotNull(result.Default);
        Assert.NotNull(result.RequireProof);
        Assert.NotNull(result.Origin);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Default!.Status);
        Assert.False(result.Default.ResponseSignatureVerified);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Origin!.Status);
        Assert.False(result.Origin.ResponseSignatureVerified);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, result.RequireProof!.Status);
        Assert.False(result.RequireProof.ResponseSignatureVerified);
        Assert.Equal("Found (no proof)", ProviderCheckFormatter.FormatStatus(result.Default));
        Assert.Equal("NotFound", ProviderCheckFormatter.FormatStatus(result.RequireProof));
    }

    [Fact]
    public async Task Runner_FallsBackToFirstKeyKid_WhenUnsigned()
    {
        var first = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        first.Kid = "first-kid";
        var second = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        second.Kid = "second-kid";
        var handler = new StubHttpMessageHandler(_ => ProviderCheckTestSupport.UnsignedDirectoryResponse(first, second));
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider())));

        Assert.True(result.IsSuccess);
        Assert.Equal("first-kid", result.KeyId);
        Assert.Equal(4, handler.Calls);
    }

    [Fact]
    public async Task Runner_FallsBackToFirstKeyThumbprint_WhenFirstKeyHasNoKid()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        key.Kid = null;
        var thumbprint = key.ComputeThumbprint();
        var handler = new StubHttpMessageHandler(_ => ProviderCheckTestSupport.UnsignedDirectoryResponse(key));
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider())));

        Assert.True(result.IsSuccess);
        Assert.Equal(thumbprint, result.KeyId);
        Assert.Equal(4, handler.Calls);
    }

    [Fact]
    public async Task Runner_UsesRegistryHostAndDirectoryUrl_ForDirectAndOriginRequests()
    {
        const string expectedUri = "https://registry-host.example/.well-known/http-message-signatures-directory";
        var key = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        key.Kid = "agent-key";
        var requested = new List<string>();
        var handler = new StubHttpMessageHandler(request =>
        {
            lock (requested)
            {
                requested.Add(request.RequestUri!.AbsoluteUri);
            }

            return ProviderCheckTestSupport.UnsignedDirectoryResponse(key);
        });
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider(host: "registry-host.example"))));

        Assert.True(result.IsSuccess);
        Assert.Equal(4, requested.Count);
        Assert.All(requested, uri => Assert.Equal(expectedUri, uri));
    }

    [Fact]
    public async Task Runner_FailsProvider_WhenOriginViewFails()
    {
        const string customDirectoryUrl = "https://agent.example/custom-directory";
        var customKey = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        customKey.Kid = "custom-key";
        var otherKey = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        otherKey.Kid = "other-key";
        var requested = new List<string>();
        var handler = new StubHttpMessageHandler(request =>
        {
            var uri = request.RequestUri!.AbsoluteUri;
            lock (requested)
            {
                requested.Add(uri);
            }

            return uri == customDirectoryUrl
                ? ProviderCheckTestSupport.UnsignedDirectoryResponse(customKey)
                : ProviderCheckTestSupport.UnsignedDirectoryResponse(otherKey);
        });
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider(directoryUrl: customDirectoryUrl))));

        Assert.False(result.IsSuccess);
        Assert.Equal("custom-key", result.KeyId);
        Assert.Equal(WebBotAuthKeyResolutionStatus.Found, result.Default!.Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, result.RequireProof!.Status);
        Assert.Equal(WebBotAuthKeyResolutionStatus.NotFound, result.Origin!.Status);
        Assert.Equal(4, handler.Calls);
        Assert.Equal(3, requested.Count(uri => uri == customDirectoryUrl));
        Assert.Equal(1, requested.Count(uri => uri == AgentDirectoryUrl.AbsoluteUri));
    }

    [Fact]
    public async Task Runner_DirectoryHttpError_FailsWithoutResolverCalls()
    {
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider())));

        Assert.False(result.IsSuccess);
        Assert.Equal(1, handler.Calls);
        Assert.Null(result.KeyId);
        Assert.Null(result.Default);
        Assert.Null(result.RequireProof);
        Assert.Null(result.Origin);
        Assert.NotNull(result.DirectoryError);
        Assert.Equal(ProviderCheckFailureKind.HttpError, result.DirectoryError!.Kind);
        Assert.Equal("HTTP 404 while reading directory", result.DirectoryError.Message);
    }

    [Theory]
    [InlineData("{\"keys\":[]}", "directory has no keys", ProviderCheckFailureKind.EmptyDirectory)]
    [InlineData("{ not valid json", "directory fetch error", ProviderCheckFailureKind.FetchError)]
    public async Task Runner_EmptyOrMalformedDirectory_FailsWithoutThrowing(
        string body,
        string expectedMessage,
        ProviderCheckFailureKind expectedKind)
    {
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8, WebBotAuthConstants.DirectoryMediaType),
        });
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider())));

        Assert.False(result.IsSuccess);
        Assert.Equal(1, handler.Calls);
        Assert.Null(result.KeyId);
        Assert.Null(result.Default);
        Assert.NotNull(result.DirectoryError);
        Assert.Equal(expectedKind, result.DirectoryError!.Kind);
        if (expectedKind == ProviderCheckFailureKind.EmptyDirectory)
        {
            Assert.Equal(expectedMessage, result.DirectoryError.Message);
        }
        else
        {
            Assert.StartsWith(expectedMessage, result.DirectoryError.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Runner_TransportFailure_IsReportedAsProviderFailure()
    {
        var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromException<HttpResponseMessage>(new HttpRequestException("simulated transport failure")));
        using var runner = new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow));

        var result = Assert.Single(await runner.RunAsync(CreateCatalog(CreateProvider())));

        Assert.False(result.IsSuccess);
        Assert.Equal(1, handler.Calls);
        Assert.Null(result.KeyId);
        Assert.Null(result.Default);
        Assert.Null(result.RequireProof);
        Assert.Null(result.Origin);
        Assert.NotNull(result.DirectoryError);
        Assert.Equal(ProviderCheckFailureKind.FetchError, result.DirectoryError!.Kind);
        Assert.Equal("directory fetch error: simulated transport failure", result.DirectoryError.Message);
    }

    [Fact]
    public void Formatter_Header_MatchesLegacyLayout()
    {
        var expected = string.Join(
            " ",
            new[]
            {
                "Provider".PadRight(32),
                "Default".PadRight(22),
                "RequireProof".PadRight(22),
                "Origin->well-known".PadRight(22),
                "KeyId",
            });

        Assert.Equal(expected, ProviderCheckFormatter.FormatHeader());
        Assert.Equal(new string('-', 128), ProviderCheckFormatter.FormatSeparator());
        Assert.Equal(128, ProviderCheckFormatter.SeparatorLength);
    }

    [Fact]
    public void Formatter_Row_FormatsStatusesAndTruncatesKeyId()
    {
        var provider = CreateProvider(name: "Provider");
        var longKeyId = new string('a', 24) + "0123456789";
        var failed = new ProviderCheckResult(
            provider,
            longKeyId,
            new ResolverViewResult(WebBotAuthKeyResolutionStatus.Found, true, null),
            new ResolverViewResult(WebBotAuthKeyResolutionStatus.Found, false, null),
            new ResolverViewResult(WebBotAuthKeyResolutionStatus.NotFound, false, "No key with id 'x'."),
            DirectoryError: null);

        var lines = ProviderCheckFormatter.FormatRow(failed).Split('\n');

        Assert.Equal(
            $"{"Provider",-32} {"Found (proof OK)",-22} {"Found (no proof)",-22} {"NotFound",-22} {new string('a', 24)}...",
            lines[0]);
        Assert.Equal(4, lines.Length);
        Assert.Equal("    default: ", lines[1]);
        Assert.Equal("    proof:   ", lines[2]);
        Assert.Equal("    origin:  No key with id 'x'.", lines[3]);

        var unsignedSuccess = new ProviderCheckResult(
            provider,
            "short-key",
            new ResolverViewResult(WebBotAuthKeyResolutionStatus.Found, false, null),
            new ResolverViewResult(WebBotAuthKeyResolutionStatus.NotFound, false, "No key available."),
            new ResolverViewResult(WebBotAuthKeyResolutionStatus.Found, false, null),
            DirectoryError: null);

        Assert.True(unsignedSuccess.IsSuccess);
        var successLine = Assert.Single(ProviderCheckFormatter.FormatRow(unsignedSuccess).Split('\n'));
        Assert.Equal(
            $"{"Provider",-32} {"Found (no proof)",-22} {"NotFound",-22} {"Found (no proof)",-22} short-key",
            successLine);
    }

    [Fact]
    public async Task Cli_Help_ReturnsZero_AndDocumentsOptions()
    {
        foreach (var argument in new[] { "--help", "-h" })
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();

            var exitCode = await ProviderCheckCli.RunAsync(new[] { argument }, stdout, stderr);

            Assert.Equal(0, exitCode);
            Assert.Equal(string.Empty, stderr.ToString());
            var output = stdout.ToString();
            Assert.Contains("--providers", output, StringComparison.Ordinal);
            Assert.Contains("--help", output, StringComparison.Ordinal);
            Assert.Contains("Exit codes", output, StringComparison.Ordinal);
            Assert.Contains("RequireProof", output, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Cli_InvalidArguments_AndInvalidOrMissingRegistry_ReturnTwo()
    {
        static ProviderCheckRunner UnexpectedRunner() =>
            throw new InvalidOperationException("Runner must not be created for usage or configuration errors.");

        using var invalidRegistry = TempRegistry.Create("{\"schemaVersion\":2,\"checkedOn\":\"2026-12-28\",\"providers\":[]}");
        using var malformedRegistry = TempRegistry.Create("{ not valid json");
        var missingPath = Path.Combine(Path.GetTempPath(), "webbotauth-missing-" + Guid.NewGuid().ToString("N"), "providers.json");
        var argumentSets = new[]
        {
            new[] { "--bogus" },
            new[] { "--providers" },
            new[] { "--providers", missingPath },
            new[] { "--providers", invalidRegistry.FilePath },
            new[] { "--providers", malformedRegistry.FilePath },
        };

        foreach (var arguments in argumentSets)
        {
            var stdout = new StringWriter();
            var stderr = new StringWriter();

            var exitCode = await ProviderCheckCli.RunAsync(arguments, stdout, stderr, UnexpectedRunner);

            Assert.Equal(2, exitCode);
            Assert.Equal(string.Empty, stdout.ToString());
            Assert.False(string.IsNullOrWhiteSpace(stderr.ToString()));
        }
    }

    [Fact]
    public async Task Cli_Run_ReturnsZeroOrOneFromProviderResults()
    {
        var successProvider = CreateProvider(id: "one", name: "One", host: "one.example");
        var failingProvider = CreateProvider(id: "two", name: "Two", host: "two.example");
        var key = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        key.Kid = "one-key";
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.Host == "one.example"
                ? ProviderCheckTestSupport.UnsignedDirectoryResponse(key)
                : new HttpResponseMessage(HttpStatusCode.NotFound));

        using var successRegistry = ProviderCheckTestSupport.CreateTempRegistry(new[] { successProvider });
        var successOut = new StringWriter();
        var successErr = new StringWriter();
        var successCode = await ProviderCheckCli.RunAsync(
            new[] { "--providers", successRegistry.FilePath },
            successOut,
            successErr,
            () => new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow)));

        Assert.Equal(0, successCode);
        Assert.Equal(string.Empty, successErr.ToString());
        Assert.Contains("All provider directories resolved.", successOut.ToString(), StringComparison.Ordinal);

        using var failingRegistry = ProviderCheckTestSupport.CreateTempRegistry(new[] { successProvider, failingProvider });
        var failingOut = new StringWriter();
        var failingErr = new StringWriter();
        var failingCode = await ProviderCheckCli.RunAsync(
            new[] { "--providers", failingRegistry.FilePath },
            failingOut,
            failingErr,
            () => new ProviderCheckRunner(handler, handler, new ManualTimeProvider(ProviderCheckTestSupport.FixedNow)));

        Assert.Equal(1, failingCode);
        Assert.Equal(string.Empty, failingErr.ToString());
        Assert.Contains("1 provider(s) failed.", failingOut.ToString(), StringComparison.Ordinal);
        Assert.Contains("HTTP 404 while reading directory", failingOut.ToString(), StringComparison.Ordinal);
    }

    private static ProviderDefinition CreateProvider(
        string id = "agent",
        string name = "Agent",
        string host = "agent.example",
        string? directoryUrl = null,
        string? docsUrl = null)
    {
        return new ProviderDefinition
        {
            Id = id,
            Name = name,
            Host = host,
            DirectoryUrl = directoryUrl ?? $"https://{host}/.well-known/http-message-signatures-directory",
            DocsUrl = docsUrl ?? $"https://{host}/docs",
            Status = "directory",
            Aliases = new[] { name },
            Notes = "Test provider.",
        };
    }

    private static ProviderCatalog CreateCatalog(params ProviderDefinition[] providers) =>
        ProviderCatalog.Parse(ProviderCheckTestSupport.RegistryJson(providers));
}
