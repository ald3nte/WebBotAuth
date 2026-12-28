using System.Net.Http.Headers;
using System.Text.Json;
using WebBotAuth;

var providers = new (string Name, string Host)[]
{
    ("OpenAI ChatGPT cloud browser", "chatgpt.com"),
    ("Google-Agent (experimental)", "agent.bot.goog"),
    ("Meta", "www.meta.com"),
    ("DuckDuckGo DuckAssistBot", "assistbot.duckduckgo.com"),
    ("Exa", "crawler.exa.ai"),
    ("Parallel ShapBot", "shapbot.parallel.ai"),
    ("You.com", "you.com"),
    ("Browserbase", "www.browserbase.com"),
    ("Muse", "muse.ai"),
    ("Fossick", "fossick.bot"),
    ("Enfilade", "enfilade.guide"),
};

using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
{
    Timeout = TimeSpan.FromSeconds(20),
};
http.DefaultRequestHeaders.UserAgent.ParseAdd("WebBotAuth.Net/1.0");
http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue(WebBotAuthConstants.DirectoryMediaType));
http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

var failed = 0;
Console.WriteLine($"{"Provider",-32} {"Default",-22} {"RequireProof",-22} {"Origin->well-known",-22} KeyId");
Console.WriteLine(new string('-', 128));

foreach (var provider in providers)
{
    var directoryUrl = new Uri($"https://{provider.Host}/.well-known/http-message-signatures-directory");
    string keyId;
    try
    {
        using var response = await http.GetAsync(directoryUrl);
        if (!response.IsSuccessStatusCode)
        {
            Console.WriteLine($"{provider.Name,-32} HTTP {(int)response.StatusCode} while reading directory");
            failed++;
            continue;
        }

        var json = await response.Content.ReadAsStringAsync();
        var keys = JsonWebKeySet.Parse(json);
        if (keys.Keys.Count == 0)
        {
            Console.WriteLine($"{provider.Name,-32} directory has no keys");
            failed++;
            continue;
        }

        // Prefer the key that signed the directory response (it always has a possession proof);
        // otherwise use the first published key.
        keyId = ExtractProofKeyId(response) ?? keys.Keys[0].Kid ?? keys.Keys[0].ComputeThumbprint();
    }
    catch (Exception ex)
    {
        Console.WriteLine($"{provider.Name,-32} directory fetch error: {ex.Message}");
        failed++;
        continue;
    }

    var defaultResult = await ResolveAsync(directoryUrl, keyId, WebBotAuthDirectorySignaturePolicy.ValidatePresent, strict: false);
    var proofResult = await ResolveAsync(directoryUrl, keyId, WebBotAuthDirectorySignaturePolicy.RequireProofForUse, strict: false);
    var originResult = await ResolveAsync(new Uri($"https://{provider.Host}"), keyId, WebBotAuthDirectorySignaturePolicy.RequireProofForUse, strict: false);

    var ok = defaultResult.Status == WebBotAuthKeyResolutionStatus.Found
        && proofResult.Status == WebBotAuthKeyResolutionStatus.Found
        && originResult.Status == WebBotAuthKeyResolutionStatus.Found;
    if (!ok)
    {
        failed++;
    }

    Console.WriteLine($"{provider.Name,-32} {Format(defaultResult),-22} {Format(proofResult),-22} {Format(originResult),-22} {(keyId.Length > 24 ? keyId[..24] + "..." : keyId)}");
    if (!ok)
    {
        Console.WriteLine($"    default: {defaultResult.Error}");
        Console.WriteLine($"    proof:   {proofResult.Error}");
        Console.WriteLine($"    origin:  {originResult.Error}");
    }
}

Console.WriteLine();
Console.WriteLine(failed == 0 ? "All provider directories resolved." : $"{failed} provider(s) failed.");
return failed == 0 ? 0 : 1;

static async Task<WebBotAuthKeyResolution> ResolveAsync(
    Uri url,
    string keyId,
    WebBotAuthDirectorySignaturePolicy policy,
    bool strict)
{
    using var resolver = new WebBotAuthDirectoryKeyResolver(new WebBotAuthDirectoryOptions
    {
        SignaturePolicy = policy,
        StrictDraft01 = strict,
    });
    return await resolver.ResolveAsync(url, keyId);
}

static string? ExtractProofKeyId(HttpResponseMessage response)
{
    if (!response.Headers.TryGetValues(WebBotAuthConstants.SignatureInputHeader, out var values))
    {
        return null;
    }

    var match = System.Text.RegularExpressions.Regex.Match(
        string.Join(",", values),
        "keyid=\"([^\"]+)\"",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    return match.Success ? match.Groups[1].Value : null;
}

static string Format(WebBotAuthKeyResolution result) => result.Status switch
{
    WebBotAuthKeyResolutionStatus.Found when result.ResponseSignatureVerified => "Found (proof OK)",
    WebBotAuthKeyResolutionStatus.Found => "Found (no proof)",
    _ => result.Status.ToString(),
};
