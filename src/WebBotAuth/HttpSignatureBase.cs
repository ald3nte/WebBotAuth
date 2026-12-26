using System.Globalization;
using System.Text;
using WebBotAuth.StructuredFields;

namespace WebBotAuth;

/// <summary>Builds RFC 9421 signature bases from an HTTP message and a Signature-Input member.</summary>
public static class HttpSignatureBase
{
    private const string SignatureParamsName = "@signature-params";

    private static readonly HashSet<string> DerivedComponents = new(StringComparer.Ordinal)
    {
        "@method",
        "@target-uri",
        "@authority",
        "@scheme",
        "@request-target",
        "@path",
        "@query",
        "@query-param",
        "@status",
    };

    public static string Create(HttpSignatureMessage message, SignatureInput input)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(input);

        var builder = new StringBuilder();
        var seen = new List<ComponentIdentifier>();
        foreach (var component in input.CoveredComponents)
        {
            var identifier = component.Serialize();
            if (component.Name == SignatureParamsName)
            {
                throw new SignatureBaseException($"'{SignatureParamsName}' must not be listed as a covered component.");
            }

            if (seen.Any(existing => existing.IsEquivalentTo(component)))
            {
                throw new SignatureBaseException($"Covered component identifier {identifier} appears more than once.");
            }

            seen.Add(component);

            var value = ResolveComponentValue(message, component);
            foreach (var c in value)
            {
                if (c is < (char)0x20 or > (char)0x7e)
                {
                    throw new SignatureBaseException($"Covered component {identifier} contains a non-ASCII or control character.");
                }
            }

            builder.Append(identifier).Append(": ").Append(value).Append('\n');
        }

        builder.Append("\"@signature-params\": ").Append(input.SerializedValue);
        return builder.ToString();
    }

    /// <summary>Normalized authority for the <c>@authority</c> derived component.</summary>
    public static string GetAuthority(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!uri.IsAbsoluteUri)
        {
            throw new ArgumentException("An absolute URI is required.", nameof(uri));
        }

        var host = uri.Host.ToLowerInvariant();
        if (host.Length == 0)
        {
            throw new SignatureBaseException("The target URI has no authority.");
        }

        return uri.IsDefaultPort ? host : host + ":" + uri.Port.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>Absolute path for the <c>@path</c> derived component (never empty).</summary>
    public static string GetPath(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        var path = uri.AbsolutePath;
        return string.IsNullOrEmpty(path) ? "/" : path;
    }

    /// <summary>Query including the leading question mark, or the empty string when absent.</summary>
    public static string GetQuery(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return uri.Query;
    }

    private static string ResolveComponentValue(HttpSignatureMessage message, ComponentIdentifier component)
    {
        if (string.IsNullOrEmpty(component.Name))
        {
            throw new SignatureBaseException("A component identifier name must not be empty.");
        }

        return component.Name.StartsWith('@')
            ? ResolveDerivedComponent(message, component)
            : ResolveFieldComponent(message, component);
    }

    private static string ResolveFieldComponent(HttpSignatureMessage message, ComponentIdentifier component)
    {
        if (!HttpFieldNames.IsValidFieldName(component.Name) || !HttpFieldNames.IsLowercaseFieldName(component.Name))
        {
            throw new SignatureBaseException($"Invalid HTTP field component name '{component.Name}'. Field names must be lowercase.");
        }

        var sf = ReadFlag(component.Parameters, "sf");
        var bs = ReadFlag(component.Parameters, "bs");
        var tr = ReadFlag(component.Parameters, "tr");
        var req = ReadFlag(component.Parameters, "req");
        string? key = null;

        foreach (var (name, value) in component.Parameters)
        {
            switch (name)
            {
                case "sf":
                case "bs":
                case "tr":
                case "req":
                    break;
                case "key":
                    if (value is not string keyValue)
                    {
                        throw new SignatureBaseException("The 'key' parameter must be a String value.");
                    }

                    key = keyValue;
                    break;
                default:
                    throw new SignatureBaseException($"Unknown parameter '{name}' for HTTP field component '{component.Name}'.");
            }
        }

        if (bs && (sf || key is not null))
        {
            throw new SignatureBaseException("The 'bs' parameter is incompatible with 'sf' and 'key'.");
        }

        var target = message;
        if (req)
        {
            if (message.Kind == HttpMessageKind.Request)
            {
                throw new SignatureBaseException("The 'req' parameter must not be used when signing a request.");
            }

            target = message.RelatedRequest ?? throw new SignatureBaseException("The response has no related request for a component with the 'req' parameter.");
        }

        var headers = tr ? target.Trailers : target.Headers;
        if (headers is null || !headers.TryGetValues(component.Name, out var values) || values.Count == 0)
        {
            throw new SignatureBaseException($"HTTP field '{component.Name}' is not present in the {(tr ? "trailers" : "headers")}.");
        }

        var lines = values.Select(HttpSignatureMessage.CanonicalizeFieldLine).ToArray();
        var combined = string.Join(", ", lines);

        if (key is not null)
        {
            SfDictionary dictionary;
            try
            {
                dictionary = SfParser.ParseDictionary(combined);
            }
            catch (FormatException ex)
            {
                throw new SignatureBaseException($"HTTP field '{component.Name}' is not a valid Dictionary Structured Field.", ex);
            }

            if (!dictionary.TryGetValue(key, out var member) || member is null)
            {
                throw new SignatureBaseException($"Dictionary member '{key}' is not present in HTTP field '{component.Name}'.");
            }

            try
            {
                return SfSerializer.Serialize(member);
            }
            catch (InvalidOperationException ex)
            {
                throw new SignatureBaseException($"Dictionary member '{key}' in HTTP field '{component.Name}' cannot be serialized.", ex);
            }
        }

        if (sf)
        {
            try
            {
                return SfParser.ReserializeAny(combined);
            }
            catch (FormatException ex)
            {
                throw new SignatureBaseException($"HTTP field '{component.Name}' cannot be serialized as a Structured Field.", ex);
            }
        }

        if (bs)
        {
            var items = lines.Select(line => new SfItem(ToFieldBytes(line))).ToArray();
            try
            {
                return SfSerializer.Serialize(items);
            }
            catch (InvalidOperationException ex)
            {
                throw new SignatureBaseException($"HTTP field '{component.Name}' cannot be serialized as a List of Byte Sequences.", ex);
            }
        }

        return combined;
    }

    private static string ResolveDerivedComponent(HttpSignatureMessage message, ComponentIdentifier component)
    {
        if (!DerivedComponents.Contains(component.Name))
        {
            throw new SignatureBaseException($"Unknown derived component '{component.Name}'.");
        }

        var req = false;
        string? paramName = null;
        foreach (var (name, value) in component.Parameters)
        {
            if (name == "req")
            {
                if (value is not true)
                {
                    throw new SignatureBaseException("The 'req' parameter must be a true Boolean flag.");
                }

                req = true;
            }
            else if (component.Name == "@query-param" && name == "name")
            {
                if (value is not string stringValue)
                {
                    throw new SignatureBaseException("The 'name' parameter of @query-param must be a String value.");
                }

                paramName = stringValue;
            }
            else
            {
                throw new SignatureBaseException($"Unknown parameter '{name}' for derived component '{component.Name}'.");
            }
        }

        if (component.Name == "@query-param" && paramName is null)
        {
            throw new SignatureBaseException("The @query-param derived component requires a 'name' parameter.");
        }

        var target = message;
        if (req)
        {
            if (message.Kind == HttpMessageKind.Request)
            {
                throw new SignatureBaseException("The 'req' parameter must not be used when signing a request.");
            }

            target = message.RelatedRequest ?? throw new SignatureBaseException("The response has no related request for a component with the 'req' parameter.");
        }

        if (component.Name == "@status")
        {
            if (target.Kind != HttpMessageKind.Response)
            {
                throw new SignatureBaseException("@status can only be derived from a response message.");
            }

            return target.StatusCode.ToString("D3", CultureInfo.InvariantCulture);
        }

        if (target.Kind != HttpMessageKind.Request)
        {
            throw new SignatureBaseException($"Derived component '{component.Name}' can only be derived from a request message.");
        }

        var uri = target.Uri;
        var alpha = target.Method;
        return component.Name switch
        {
            "@method" => alpha,
            "@target-uri" => uri.Scheme.ToLowerInvariant() + "://" + GetAuthority(uri) + GetPath(uri) + GetQuery(uri),
            "@authority" => GetAuthority(uri),
            "@scheme" => uri.Scheme.ToLowerInvariant(),
            "@request-target" => GetPath(uri) + GetQuery(uri),
            "@path" => GetPath(uri),
            "@query" => GetQuery(uri) is { Length: > 0 } query ? query : "?",
            "@query-param" => ResolveQueryParameter(uri, paramName!),
            _ => throw new SignatureBaseException($"Unknown derived component '{component.Name}'."),
        };
    }

    /// <summary>Returns canonical query parameter names that occur exactly once in the request target.</summary>
    public static IReadOnlyList<string> GetUniqueQueryParameterNames(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        var query = uri.Query;
        if (query.Length > 0 && query[0] == '?')
        {
            query = query[1..];
        }

        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        var order = new List<string>();
        foreach (var segment in query.Split('&'))
        {
            if (segment.Length == 0)
            {
                continue;
            }

            var equals = segment.IndexOf('=');
            var rawName = equals >= 0 ? segment[..equals] : segment;
            var name = EncodeFormComponent(DecodeFormComponent(rawName));
            if (!counts.TryGetValue(name, out var count))
            {
                order.Add(name);
                counts[name] = 1;
            }
            else
            {
                counts[name] = count + 1;
            }
        }

        return order.Where(name => counts[name] == 1).ToArray();
    }

    private static string ResolveQueryParameter(Uri uri, string encodedName)
    {
        var query = uri.Query;
        if (query.Length > 0 && query[0] == '?')
        {
            query = query[1..];
        }

        string? value = null;
        foreach (var segment in query.Split('&'))
        {
            if (segment.Length == 0)
            {
                continue;
            }

            var equals = segment.IndexOf('=');
            var rawName = equals >= 0 ? segment[..equals] : segment;
            var rawValue = equals >= 0 ? segment[(equals + 1)..] : string.Empty;
            var candidateName = EncodeFormComponent(DecodeFormComponent(rawName));
            if (!string.Equals(candidateName, encodedName, StringComparison.Ordinal))
            {
                continue;
            }

            if (value is not null)
            {
                throw new SignatureBaseException($"Query parameter '{encodedName}' occurs more than once and cannot be covered individually.");
            }

            value = EncodeFormComponent(DecodeFormComponent(rawValue));
        }

        return value ?? throw new SignatureBaseException($"Query parameter '{encodedName}' is not present in the request target.");
    }

    private static bool ReadFlag(SfParameters parameters, string name)
    {
        if (!parameters.TryGetValue(name, out var value))
        {
            return false;
        }

        if (value is true)
        {
            return true;
        }

        throw new SignatureBaseException($"Parameter '{name}' must be a true Boolean flag.");
    }

    private static byte[] ToFieldBytes(string value) => Encoding.Latin1.GetBytes(value);

    private static byte[] DecodeFormComponent(string input)
    {
        var bytes = new List<byte>(input.Length);
        for (var i = 0; i < input.Length; i++)
        {
            var c = input[i];
            if (c == '+')
            {
                bytes.Add(0x20);
            }
            else if (c == '%' && i + 2 < input.Length && IsHex(input[i + 1]) && IsHex(input[i + 2]))
            {
                bytes.Add((byte)((HexValue(input[i + 1]) << 4) | HexValue(input[i + 2])));
                i += 2;
            }
            else if (c <= 0x7f)
            {
                bytes.Add((byte)c);
            }
            else
            {
                bytes.AddRange(Encoding.UTF8.GetBytes(c.ToString()));
            }
        }

        return bytes.ToArray();
    }

    private static string EncodeFormComponent(byte[] bytes)
    {
        var builder = new StringBuilder(bytes.Length * 3);
        foreach (var b in bytes)
        {
            if (b is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or >= (byte)'0' and <= (byte)'9'
                or (byte)'*' or (byte)'-' or (byte)'.' or (byte)'_')
            {
                builder.Append((char)b);
            }
            else
            {
                builder.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
        }

        return builder.ToString();
    }

    private static bool IsHex(char c) => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        _ => c - 'A' + 10,
    };
}
