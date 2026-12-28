using System.Text;

namespace WebBotAuth;

/// <summary>A validated, normalized Signature-Agent URL. The fetch URL may carry a query; the identifier never does.</summary>
public sealed record WebBotAuthAgentUrl(Uri FetchUri, string Identifier, bool IsWellKnown);

/// <summary>Normalization and validation of Signature-Agent URLs (draft-ietf-webbotauth-httpsig-protocol).</summary>
public static class WebBotAuthAgentUrls
{
    public const string WellKnownPath = WebBotAuthConstants.WellKnownDirectoryPath;

    public static bool TryCreate(Uri? uri, out WebBotAuthAgentUrl? agentUrl, out string? error)
    {
        agentUrl = null;
        if (uri is null || !uri.IsAbsoluteUri)
        {
            error = "Signature-Agent value must be an absolute URL.";
            return false;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = "Signature-Agent URL must use the https scheme.";
            return false;
        }

        if (string.IsNullOrEmpty(uri.Host))
        {
            error = "Signature-Agent URL must contain a host.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            error = "Signature-Agent URL must not contain user information.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.Fragment))
        {
            error = "Signature-Agent URL must not contain a fragment.";
            return false;
        }

        // Uri handles lowercase scheme/host, default-port removal and dot segments. Normalize percent escapes as well.
        var schemeAndServer = uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped);
        var pathAndQuery = uri.GetComponents(UriComponents.PathAndQuery, UriFormat.UriEscaped);
        var slash = pathAndQuery.IndexOf('?');
        var rawPath = slash >= 0 ? pathAndQuery[..slash] : pathAndQuery;
        var rawQuery = slash >= 0 ? pathAndQuery[(slash + 1)..] : string.Empty;
        var path = "/" + NormalizePercentEncoding(rawPath.TrimStart('/'));
        var query = NormalizePercentEncoding(rawQuery);

        // Legacy/deployed agents commonly send only the origin (for example "https://chatgpt.com")
        // and expect the verifier to resolve the well-known directory on that host. Treat a root
        // path as an origin-only reference and canonicalize it to the well-known directory URL.
        if (string.Equals(path, "/", StringComparison.Ordinal))
        {
            path = WellKnownPath;
        }

        var identifier = schemeAndServer + path;
        var fetch = query.Length > 0 ? identifier + "?" + query : identifier;
        if (!Uri.TryCreate(fetch, UriKind.Absolute, out var fetchUri))
        {
            error = "Signature-Agent URL could not be normalized.";
            return false;
        }

        agentUrl = new WebBotAuthAgentUrl(fetchUri, identifier, string.Equals(path, WellKnownPath, StringComparison.Ordinal));
        error = null;
        return true;
    }

    public static bool TryCreate(string? value, out WebBotAuthAgentUrl? agentUrl, out string? error)
    {
        agentUrl = null;
        if (string.IsNullOrWhiteSpace(value))
        {
            error = "Signature-Agent value is missing.";
            return false;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            error = "Signature-Agent value is not an absolute URI.";
            return false;
        }

        return TryCreate(uri, out agentUrl, out error);
    }

    private static string NormalizePercentEncoding(string value)
    {
        StringBuilder? builder = null;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c == '%' && i + 2 < value.Length && IsHex(value[i + 1]) && IsHex(value[i + 2]))
            {
                var decoded = (char)((HexValue(value[i + 1]) << 4) | HexValue(value[i + 2]));
                if (IsUnreserved(decoded))
                {
                    builder ??= new StringBuilder(value.Length).Append(value, 0, i);
                    builder.Append(decoded);
                }
                else
                {
                    builder ??= new StringBuilder(value.Length).Append(value, 0, i);
                    builder.Append('%').Append(char.ToUpperInvariant(value[i + 1])).Append(char.ToUpperInvariant(value[i + 2]));
                }

                i += 2;
                continue;
            }

            builder?.Append(c);
        }

        return builder?.ToString() ?? value;
    }

    private static bool IsUnreserved(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_' or '~';

    private static bool IsHex(char c) => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        _ => c - 'A' + 10,
    };
}
