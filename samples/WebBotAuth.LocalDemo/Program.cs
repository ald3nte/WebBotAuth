using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Http;
using WebBotAuth;
using WebBotAuth.AspNetCore;
using WebBotAuth.HttpClient;

Console.WriteLine("=== WebBotAuth — lokalne demo (bez internetu) ===");
Console.WriteLine();

var time = new DemoTimeProvider(new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero));
var botKey = WebBotAuthKeyGenerator.GenerateEd25519();
var agentUri = new Uri("https://bot.example/.well-known/http-message-signatures-directory");

Console.WriteLine("[1] Bot generuje klucz prywatny (Ed25519) i publikuje klucz publiczny.");
Console.WriteLine($"    kid = {botKey.ComputeThumbprint()}");
Console.WriteLine();

// The bot signs a POST through WebBotAuthSigningHandler; a fake terminal handler captures the request.
HttpSignatureMessage? captured = null;
var transport = new CaptureHandler(async (request, cancellationToken) =>
{
    var body = request.Content is not null
        ? await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false)
        : null;
    captured = HttpSignatureMessage.FromHttpRequestMessage(request);
    captured.Body = body;
    return new HttpResponseMessage(HttpStatusCode.OK);
});

using var signingHandler = new WebBotAuthSigningHandler(
    new WebBotAuthSigningHandlerOptions
    {
        Key = botKey,
        SignatureAgent = agentUri,
    },
    time,
    transport);
using var client = new HttpClient(signingHandler);

using var response = await client.PostAsync(
    "https://origin.example/api/orders?page=2",
    new StringContent("{\"order\":42}", Encoding.UTF8, "application/json"));
if (response.StatusCode != HttpStatusCode.OK || captured is null)
{
    throw new InvalidOperationException("Signing handler did not forward the request.");
}

Console.WriteLine("[2] Bot wysłał podpisane żądanie POST do https://origin.example/api/orders?page=2");
foreach (var (name, values) in captured.Headers)
{
    if (name is "Signature-Agent" or "Signature-Input" or "Content-Digest")
    {
        var value = values.Count > 110 ? values[0][..110] + "..." : string.Join(", ", values);
        Console.WriteLine($"    {name}: {value}");
    }
    else if (name == "Signature")
    {
        Console.WriteLine($"    Signature: {values[0][..Math.Min(values[0].Length, 40)]}... (base64)");
    }
}

Console.WriteLine();

var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, botKey.ToPublic());
var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);

PrintResult("3. Poprawne żądanie", await verifier.VerifyAsync(captured));

var tamperedBody = HttpSignatureMessage.CreateRequest(
    "POST",
    captured.Uri,
    captured.Headers,
    Encoding.UTF8.GetBytes("{\"order\":999}"));
PrintResult("4. Ktoś podmienił ciało żądania (podpis bez zmian)", await verifier.VerifyAsync(tamperedBody));

var tamperedMethod = HttpSignatureMessage.CreateRequest("PUT", captured.Uri, captured.Headers, captured.Body);
PrintResult("5. Ktoś zmienił metodę POST na PUT", await verifier.VerifyAsync(tamperedMethod));

// The first successful verification consumed the nonce, so the exact same signed request is now a replay.
PrintResult("6. Ktoś wysyła to samo żądanie jeszcze raz (replay)", await verifier.VerifyAsync(captured));

// Trust policy is separate from cryptographic validity: a valid signature from a non-allowlisted agent is rejected.
var trustPolicyVerifier = new WebBotAuthVerifier(
    new WebBotAuthVerificationOptions
    {
        AllowedAgentHosts = new[] { "trusted-partner.example" },
        EnableReplayProtection = false,
    },
    resolver,
    timeProvider: time);
PrintResult("7. Podpis poprawny, ale bot.example nie jest na liście zaufanych", await trustPolicyVerifier.VerifyAsync(captured));

// Publish a signed well-known directory and read it back through WebBotAuthDirectoryKeyResolver.
var directoryResponse = await CreateSignedDirectoryResponseAsync(botKey, agentUri, time);
using var directoryResolver = new WebBotAuthDirectoryKeyResolver(
    new WebBotAuthDirectoryOptions
    {
        AllowPrivateNetwork = true, // demo only: in production keep the default false
        SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
    },
    new StubHandler(directoryResponse),
    time);
var directoryResult = await directoryResolver.ResolveAsync(agentUri, botKey.ComputeThumbprint());
if (directoryResult.Status != WebBotAuthKeyResolutionStatus.Found || !directoryResult.ResponseSignatureVerified)
{
    throw new InvalidOperationException("Signed directory verification failed: " + directoryResult.Error);
}

Console.WriteLine();
Console.WriteLine("[8] Podpisany katalog well-known /.well-known/http-message-signatures-directory");
Console.WriteLine($"    Status: {directoryResult.Status}, podpis odpowiedzi zweryfikowany: {directoryResult.ResponseSignatureVerified}");
Console.WriteLine();
Console.WriteLine("Gotowe. Wszystko odbyło się lokalnie — żadne żądanie nie wyszło do internetu.");

static void PrintResult(string label, WebBotAuthVerificationResult result)
{
    var signature = result.Signatures.FirstOrDefault();
    Console.WriteLine($"{label}:");
    Console.WriteLine($"    Outcome = {result.Outcome}, Code = {signature?.Code ?? "(brak)"}");
}

static async Task<HttpResponseMessage> CreateSignedDirectoryResponseAsync(JsonWebKey key, Uri agentUri, TimeProvider time)
{
    var context = new DefaultHttpContext();
    context.Request.Method = HttpMethods.Get;
    context.Request.Scheme = agentUri.Scheme;
    context.Request.Host = new HostString(agentUri.Host);
    context.Request.Path = agentUri.AbsolutePath;
    context.Response.Body = new MemoryStream();

    await WebBotAuthDirectoryEndpoint.HandleAsync(
        context,
        new WebBotAuthDirectoryEndpointOptions { SigningKeys = new[] { key } },
        time).ConfigureAwait(false);

    if (context.Response.StatusCode != StatusCodes.Status200OK)
    {
        throw new InvalidOperationException("Directory endpoint returned HTTP " + context.Response.StatusCode + ".");
    }

    context.Response.Body.Position = 0;
    var bytes = ((MemoryStream)context.Response.Body).ToArray();
    var message = new HttpResponseMessage(HttpStatusCode.OK)
    {
        Content = new ByteArrayContent(bytes),
    };
    if (!string.IsNullOrEmpty(context.Response.ContentType))
    {
        message.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(context.Response.ContentType);
    }

    foreach (var (name, values) in context.Response.Headers)
    {
        if (string.Equals(name, "Content-Type", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
        {
            continue;
        }

        if (!message.Headers.TryAddWithoutValidation(name, values.ToArray()))
        {
            message.Content.Headers.TryAddWithoutValidation(name, values.ToArray());
        }
    }

    return message;
}

internal sealed class DemoTimeProvider : TimeProvider
{
    private readonly DateTimeOffset _utcNow;

    public DemoTimeProvider(DateTimeOffset utcNow) => _utcNow = utcNow;

    public override DateTimeOffset GetUtcNow() => _utcNow;
}

internal sealed class CaptureHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

    public CaptureHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) => _handler = handler;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        _handler(request, cancellationToken);
}

internal sealed class StubHandler : HttpMessageHandler
{
    private readonly Func<HttpResponseMessage> _factory;

    public StubHandler(HttpResponseMessage response) => _factory = () => response;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(_factory());
}
