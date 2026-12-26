using System.Net;
using System.Net.Http.Headers;
using System.Text;
using WebBotAuth;

namespace WebBotAuth.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    public ManualTimeProvider(DateTimeOffset utcNow) => UtcNow = utcNow;

    public DateTimeOffset UtcNow { get; set; }

    public override DateTimeOffset GetUtcNow() => UtcNow;

    public void Advance(TimeSpan delta) => UtcNow += delta;
}

internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

    public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) => _handler = handler;

    public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler)
        : this((request, _) => Task.FromResult(handler(request)))
    {
    }

    public int Calls => Volatile.Read(ref _calls);

    private int _calls;

    public List<string> ObservedIfNoneMatch { get; } = new();

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        var ifNoneMatch = request.Headers.IfNoneMatch.Count > 0 ? string.Join(", ", request.Headers.IfNoneMatch.Select(tag => tag.ToString())) : string.Empty;
        lock (ObservedIfNoneMatch)
        {
            ObservedIfNoneMatch.Add(ifNoneMatch);
        }

        return _handler(request, cancellationToken);
    }
}

internal static class TestKeys
{
    public static readonly DateTimeOffset FixedNow = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public const string TestRequestContentDigestSha512 =
        "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:";

    public const string TestResponseContentDigestSha512 =
        "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:";

    public const string FixedNonce = "b3k2pp5k7z-50gnwp.yemd";

    public static JsonWebKey RfcKey(string kid) =>
        KnownTestKeys.TestKeys.Single(key => string.Equals(key.Kid, kid, StringComparison.Ordinal));

    public static HttpSignatureMessage CreateTestRequest()
    {
        var headers = new HttpHeaderCollection();
        headers.Set("Host", "example.com");
        headers.Set("Date", "Tue, 20 Apr 2021 02:07:55 GMT");
        headers.Set("Content-Type", "application/json");
        headers.Set("Content-Digest", TestRequestContentDigestSha512);
        headers.Set("Content-Length", "18");
        return HttpSignatureMessage.CreateRequest(
            "POST",
            new Uri("https://example.com/foo?param=Value&Pet=dog"),
            headers,
            Encoding.UTF8.GetBytes("{\"hello\": \"world\"}"));
    }

    public static HttpSignatureMessage CreateTestResponse()
    {
        var headers = new HttpHeaderCollection();
        headers.Set("Content-Type", "application/json");
        headers.Set("Content-Digest", TestResponseContentDigestSha512);
        headers.Set("Content-Length", "23");
        return HttpSignatureMessage.CreateResponse(
            200,
            new Uri("https://example.com/"),
            headers,
            Encoding.UTF8.GetBytes("{\"message\": \"good dog\"}"));
    }

    public static HttpSignatureMessage AddSignature(HttpSignatureMessage message, string signatureInput, string signature)
    {
        message.Headers.Set(WebBotAuthConstants.SignatureInputHeader, signatureInput);
        message.Headers.Set(WebBotAuthConstants.SignatureHeader, signature);
        return message;
    }
}

internal static class HeaderAssert
{
    public static HttpResponseMessage JsonResponse(HttpStatusCode status, string json, string mediaType = WebBotAuthConstants.DirectoryMediaType)
    {
        var response = new HttpResponseMessage(status)
        {
            Content = new StringContent(json, Encoding.UTF8),
        };
        response.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType) { CharSet = "utf-8" };
        return response;
    }
}
