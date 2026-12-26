namespace WebBotAuth;

/// <summary>Ordered, case-insensitive HTTP header collection preserving repeated field lines.</summary>
public sealed class HttpHeaderCollection : IEnumerable<KeyValuePair<string, IReadOnlyList<string>>>
{
    private readonly Dictionary<string, List<string>> _headers = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _order = new();

    public int Count => _order.Count;

    public IReadOnlyList<string> Names => _order;

    public void Add(string name, string value)
    {
        ValidateName(name);
        ArgumentNullException.ThrowIfNull(value);
        if (!_headers.TryGetValue(name, out var values))
        {
            values = new List<string>();
            _headers[name] = values;
            _order.Add(name);
        }

        values.Add(value);
    }

    public void Set(string name, params string[] values)
    {
        ValidateName(name);
        ArgumentNullException.ThrowIfNull(values);
        if (!_headers.ContainsKey(name))
        {
            _order.Add(name);
        }

        _headers[name] = values.ToList();
    }

    public void Set(string name, string value) => Set(name, new[] { value });

    public bool Remove(string name)
    {
        if (!_headers.Remove(name))
        {
            return false;
        }

        _order.RemoveAll(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase));
        return true;
    }

    public bool TryGetValues(string name, out IReadOnlyList<string> values)
    {
        if (_headers.TryGetValue(name, out var found))
        {
            values = found;
            return true;
        }

        values = Array.Empty<string>();
        return false;
    }

    public bool Contains(string name) => _headers.ContainsKey(name);

    public HttpHeaderCollection Clone()
    {
        var copy = new HttpHeaderCollection();
        foreach (var (name, values) in this)
        {
            copy.Set(name, values.ToArray());
        }

        return copy;
    }

    public IEnumerator<KeyValuePair<string, IReadOnlyList<string>>> GetEnumerator()
    {
        foreach (var name in _order)
        {
            yield return new KeyValuePair<string, IReadOnlyList<string>>(name, _headers[name]);
        }
    }

    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();

    private static void ValidateName(string name)
    {
        if (string.IsNullOrEmpty(name) || !name.All(HttpFieldNames.IsTokenChar))
        {
            throw new ArgumentException($"Invalid HTTP field name '{name}'.", nameof(name));
        }
    }
}

internal static class HttpFieldNames
{
    public static bool IsTokenChar(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9'
            or '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~';

    public static bool IsValidFieldName(string name) => !string.IsNullOrEmpty(name) && name.All(IsTokenChar);

    public static bool IsLowercaseFieldName(string name) =>
        !string.IsNullOrEmpty(name) && name.All(c => IsTokenChar(c) && !(c is >= 'A' and <= 'Z'));
}

/// <summary>An HTTP message represented independently of ASP.NET Core or HttpClient for RFC 9421 processing.</summary>
public sealed class HttpSignatureMessage
{
    private HttpSignatureMessage(HttpMessageKind kind, string method, Uri uri, int statusCode, HttpHeaderCollection headers)
    {
        Kind = kind;
        Method = method;
        Uri = uri;
        StatusCode = statusCode;
        Headers = headers;
    }

    public HttpMessageKind Kind { get; }

    /// <summary>Request method; empty for a response.</summary>
    public string Method { get; }

    /// <summary>Target URI for requests; informational absolute URI for responses.</summary>
    public Uri Uri { get; }

    /// <summary>HTTP status code for responses; zero for a request.</summary>
    public int StatusCode { get; }

    public HttpHeaderCollection Headers { get; }

    /// <summary>When set on a response, supplies the request context used by the <c>req</c> component parameter.</summary>
    public HttpSignatureMessage? RelatedRequest { get; set; }

    /// <summary>Message body bytes, when available. <c>null</c> means the body is unknown to the verifier.</summary>
    public byte[]? Body { get; set; }

    /// <summary>Optional trailer fields used by the <c>tr</c> component parameter.</summary>
    public HttpHeaderCollection? Trailers { get; set; }

    public static HttpSignatureMessage CreateRequest(string method, Uri requestUri, HttpHeaderCollection? headers = null, byte[]? body = null)
    {
        if (string.IsNullOrWhiteSpace(method) || !method.All(HttpFieldNames.IsTokenChar))
        {
            throw new ArgumentException("A valid HTTP method is required.", nameof(method));
        }

        if (requestUri is null || !requestUri.IsAbsoluteUri)
        {
            throw new ArgumentException("An absolute request URI is required.", nameof(requestUri));
        }

        return new HttpSignatureMessage(HttpMessageKind.Request, method, requestUri, 0, headers ?? new HttpHeaderCollection()) { Body = body };
    }

    public static HttpSignatureMessage CreateResponse(int statusCode, Uri? uri = null, HttpHeaderCollection? headers = null, byte[]? body = null)
    {
        if (statusCode is < 100 or > 999)
        {
            throw new ArgumentOutOfRangeException(nameof(statusCode));
        }

        return new HttpSignatureMessage(HttpMessageKind.Response, string.Empty, uri ?? new Uri("https://response.invalid/"), statusCode, headers ?? new HttpHeaderCollection()) { Body = body };
    }

    /// <summary>Builds a request model from an <see cref="HttpRequestMessage"/>. The body is not read; assign <see cref="Body"/> explicitly when available.</summary>
    public static HttpSignatureMessage FromHttpRequestMessage(HttpRequestMessage request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestUri is null || !request.RequestUri.IsAbsoluteUri)
        {
            throw new ArgumentException("HttpRequestMessage.RequestUri must be absolute.", nameof(request));
        }

        var headers = new HttpHeaderCollection();
        foreach (var (name, values) in request.Headers)
        {
            headers.Set(name, values.ToArray());
        }

        if (request.Content is not null)
        {
            foreach (var (name, values) in request.Content.Headers)
            {
                if (headers.Contains(name))
                {
                    foreach (var value in values)
                    {
                        headers.Add(name, value);
                    }
                }
                else
                {
                    headers.Set(name, values.ToArray());
                }
            }
        }

        return CreateRequest(request.Method.Method, request.RequestUri, headers);
    }

    /// <summary>Copies selected headers from this model onto an <see cref="HttpRequestMessage"/>.</summary>
    public void CopyHeadersTo(HttpRequestMessage request, params string[] names)
    {
        ArgumentNullException.ThrowIfNull(request);
        foreach (var name in names)
        {
            if (!Headers.TryGetValues(name, out var values))
            {
                continue;
            }

            var contentHeader = name.Equals("Content-Digest", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase);

            if (contentHeader && request.Content is not null)
            {
                request.Content.Headers.Remove(name);
                request.Content.Headers.TryAddWithoutValidation(name, values);
            }
            else
            {
                request.Headers.Remove(name);
                request.Headers.TryAddWithoutValidation(name, values);
            }
        }
    }

    /// <summary>Combined field value using RFC 9421 Section 2.1 canonicalization.</summary>
    public string GetFieldValue(string name)
    {
        if (!Headers.TryGetValues(name, out var values) || values.Count == 0)
        {
            throw new SignatureBaseException($"HTTP field '{name}' is not present in the message.");
        }

        return string.Join(", ", values.Select(CanonicalizeFieldLine));
    }

    internal static string CanonicalizeFieldLine(string raw)
    {
        // Replace obsolete line folding with one SP, then trim leading/trailing OWS.
        var sb = new System.Text.StringBuilder(raw.Length);
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (c == '\r' && i + 2 < raw.Length && raw[i + 1] == '\n' && raw[i + 2] is ' ' or '\t')
            {
                i += 2;
                while (i + 1 < raw.Length && raw[i + 1] is ' ' or '\t')
                {
                    i++;
                }

                sb.Append(' ');
                continue;
            }

            if (c == '\n' && i + 1 < raw.Length && raw[i + 1] is ' ' or '\t')
            {
                i += 1;
                while (i + 1 < raw.Length && raw[i + 1] is ' ' or '\t')
                {
                    i++;
                }

                sb.Append(' ');
                continue;
            }

            sb.Append(c);
        }

        return sb.ToString().Trim(' ', '\t');
    }
}

public enum HttpMessageKind
{
    Request,
    Response,
}

/// <summary>Raised when a signature base cannot be derived from a message.</summary>
public sealed class SignatureBaseException : Exception
{
    public SignatureBaseException(string message)
        : base(message)
    {
    }

    public SignatureBaseException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
