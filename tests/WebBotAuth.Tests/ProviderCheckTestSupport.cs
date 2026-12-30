using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using WebBotAuth;
using WebBotAuth.ProviderCheck;
using WebBotAuth.StructuredFields;

namespace WebBotAuth.Tests;

internal static class ProviderCheckTestSupport
{
    public static readonly DateTimeOffset FixedNow = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    private static readonly JsonSerializerOptions RegistrySerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static string FindRepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "WebBotAuth.sln")))
        {
            directory = directory.Parent;
        }

        if (directory is null)
        {
            throw new InvalidOperationException("Could not locate the repository root (WebBotAuth.sln) from the test output directory.");
        }

        return directory.FullName;
    }

    public static string ProvidersJsonPath => Path.Combine(FindRepoRoot(), "providers", "providers.json");

    public static string RegistryJson(IEnumerable<ProviderDefinition> providers, string checkedOn = "2026-12-28", int schemaVersion = 1)
    {
        return JsonSerializer.Serialize(
            new Dictionary<string, object?>
            {
                ["schemaVersion"] = schemaVersion,
                ["checkedOn"] = checkedOn,
                ["providers"] = providers.ToArray(),
            },
            RegistrySerializerOptions);
    }

    public static TempRegistry CreateTempRegistry(IEnumerable<ProviderDefinition> providers) =>
        TempRegistry.Create(RegistryJson(providers));

    public static HttpResponseMessage UnsignedDirectoryResponse(params JsonWebKey[] keys)
    {
        var body = new JsonWebKeySet(keys.Select(key => key.ToPublic())).ToJson();
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8),
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType) { CharSet = "utf-8" };
        return response;
    }

    public static HttpResponseMessage SignedDirectoryResponse(
        JsonWebKey signingKey,
        JsonWebKey publishedKey,
        string proofKeyId,
        string coveredComponents = "\"@authority\";req",
        bool signAsRequest = false,
        Uri? directoryUrl = null,
        DateTimeOffset? now = null) =>
        SignedDirectoryResponse(signingKey, new[] { publishedKey }, proofKeyId, coveredComponents, signAsRequest, directoryUrl, now);

    public static HttpResponseMessage SignedDirectoryResponse(
        JsonWebKey signingKey,
        IEnumerable<JsonWebKey> publishedKeys,
        string proofKeyId,
        string coveredComponents = "\"@authority\";req",
        bool signAsRequest = false,
        Uri? directoryUrl = null,
        DateTimeOffset? now = null)
    {
        var url = directoryUrl ?? new Uri("https://agent.example/.well-known/http-message-signatures-directory");
        var timestamp = now ?? FixedNow;
        var body = Encoding.UTF8.GetBytes(new JsonWebKeySet(publishedKeys.Select(key => key.ToPublic())).ToJson());
        var headers = new HttpHeaderCollection();
        headers.Set("Content-Type", WebBotAuthConstants.DirectoryMediaType);
        var nowSeconds = timestamp.ToUnixTimeSeconds();
        var inputText = $"sig1=({coveredComponents});created={nowSeconds};expires={nowSeconds + 300};keyid=\"{proofKeyId}\";alg=\"ed25519\";tag=\"{WebBotAuthConstants.DirectoryTag}\"";
        headers.Set(WebBotAuthConstants.SignatureInputHeader, inputText);

        var message = signAsRequest
            ? HttpSignatureMessage.CreateRequest("GET", url, headers, body)
            : HttpSignatureMessage.CreateResponse(200, url, headers, body);
        if (!signAsRequest)
        {
            message.RelatedRequest = HttpSignatureMessage.CreateRequest("GET", url);
        }

        var input = HttpSignatureFields.ParseSignatureInputs(message.Headers).Single();
        var signature = HttpSignatureCrypto.Sign(message, input, signingKey, HttpSignatureAlgorithm.Ed25519);
        var signatureHeader = "sig1=" + SfSerializer.SerializeBareItem(signature);

        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body),
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(WebBotAuthConstants.DirectoryMediaType);
        response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureInputHeader, inputText);
        response.Headers.TryAddWithoutValidation(WebBotAuthConstants.SignatureHeader, signatureHeader);
        return response;
    }
}

internal sealed class TempRegistry : IDisposable
{
    private TempRegistry(string directoryPath)
    {
        DirectoryPath = directoryPath;
        FilePath = Path.Combine(directoryPath, "providers.json");
    }

    public string DirectoryPath { get; }

    public string FilePath { get; }

    public static TempRegistry Create(string json)
    {
        var directory = Path.Combine(Path.GetTempPath(), "WebBotAuth.ProviderCheck.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var registry = new TempRegistry(directory);
        File.WriteAllText(registry.FilePath, json);
        return registry;
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(DirectoryPath))
            {
                Directory.Delete(DirectoryPath, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
