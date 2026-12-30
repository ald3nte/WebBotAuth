using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WebBotAuth;

/// <summary>A JSON Web Key (RFC 7517) limited to keys usable with HTTP Message Signatures.</summary>
public sealed class JsonWebKey
{
    public string? Kty { get; set; }

    public string? Use { get; set; }

    public string? Alg { get; set; }

    public string? Kid { get; set; }

    public string? Crv { get; set; }

    public string? X { get; set; }

    public string? Y { get; set; }

    public string? N { get; set; }

    public string? E { get; set; }

    public string? D { get; set; }

    public string? P { get; set; }

    public string? Q { get; set; }

    public string? Dp { get; set; }

    public string? Dq { get; set; }

    public string? Qi { get; set; }

    /// <summary>Symmetric key value for <c>oct</c> JWKs. Only serialized when private material is requested.</summary>
    public string? K { get; set; }

    public long? Nbf { get; set; }

    public long? Exp { get; set; }

    public bool HasPrivateMaterial => D is not null;

    public static JsonWebKey Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        using var document = JsonDocument.Parse(json);
        return FromElement(document.RootElement);
    }

    public static JsonWebKey FromElement(JsonElement element)
    {
        var jwk = ReadElement(element);
        jwk.ValidateStructure();
        return jwk;
    }

    internal static JsonWebKey ReadElement(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("A JWK must be a JSON object.");
        }

        var jwk = new JsonWebKey();
        foreach (var property in element.EnumerateObject())
        {
            switch (property.Name)
            {
                case "kty": jwk.Kty = ReadString(property); break;
                case "use": jwk.Use = ReadString(property); break;
                case "alg": jwk.Alg = ReadString(property); break;
                case "kid": jwk.Kid = ReadString(property); break;
                case "crv": jwk.Crv = ReadString(property); break;
                case "x": jwk.X = ReadString(property); break;
                case "y": jwk.Y = ReadString(property); break;
                case "n": jwk.N = ReadString(property); break;
                case "e": jwk.E = ReadString(property); break;
                case "d": jwk.D = ReadString(property); break;
                case "p": jwk.P = ReadString(property); break;
                case "q": jwk.Q = ReadString(property); break;
                case "dp": jwk.Dp = ReadString(property); break;
                case "dq": jwk.Dq = ReadString(property); break;
                case "qi": jwk.Qi = ReadString(property); break;
                case "k": jwk.K = ReadString(property); break;
                case "nbf": jwk.Nbf = ReadInteger(property); break;
                case "exp": jwk.Exp = ReadInteger(property); break;
                default:
                    // Unknown JWK members are ignored (RFC 7517 Section 4).
                    break;
            }
        }

        if (string.IsNullOrEmpty(jwk.Kty))
        {
            throw new FormatException("JWK is missing the 'kty' member.");
        }

        return jwk;
    }

    public string ToJson(bool includePrivate = false)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            WriteJson(writer, includePrivate);
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    public void WriteJson(Utf8JsonWriter writer, bool includePrivate = false)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStartObject();
        WriteIfNotNull(writer, "kty", Kty);
        WriteIfNotNull(writer, "use", Use);
        WriteIfNotNull(writer, "alg", Alg);
        WriteIfNotNull(writer, "kid", Kid);
        WriteIfNotNull(writer, "crv", Crv);
        WriteIfNotNull(writer, "x", X);
        WriteIfNotNull(writer, "y", Y);
        WriteIfNotNull(writer, "n", N);
        WriteIfNotNull(writer, "e", E);
        if (includePrivate)
        {
            WriteIfNotNull(writer, "d", D);
            WriteIfNotNull(writer, "p", P);
            WriteIfNotNull(writer, "q", Q);
            WriteIfNotNull(writer, "dp", Dp);
            WriteIfNotNull(writer, "dq", Dq);
            WriteIfNotNull(writer, "qi", Qi);
            WriteIfNotNull(writer, "k", K);
        }

        if (Nbf.HasValue)
        {
            writer.WriteNumber("nbf", Nbf.Value);
        }

        if (Exp.HasValue)
        {
            writer.WriteNumber("exp", Exp.Value);
        }

        writer.WriteEndObject();
    }

    /// <summary>Returns a copy containing only public key material and metadata. Symmetric keys cannot be made public.</summary>
    public JsonWebKey ToPublic()
    {
        if (Kty == "oct")
        {
            throw new InvalidOperationException("A symmetric JWK has no public form.");
        }

        var copy = new JsonWebKey
        {
            Kty = Kty,
            Use = Use,
            Alg = Alg,
            Kid = Kid,
            Crv = Crv,
            X = X,
            Y = Y,
            N = N,
            E = E,
            Nbf = Nbf,
            Exp = Exp,
        };
        return copy;
    }

    /// <summary>Computes the canonical JWK SHA-256 thumbprint (RFC 7638, RFC 8037 Appendix A.3).</summary>
    public string ComputeThumbprint() => JwkThumbprint.Compute(this);

    internal IReadOnlyList<KeyValuePair<string, string>> ThumbprintMembers()
    {
        return Kty switch
        {
            "RSA" => new[]
            {
                new KeyValuePair<string, string>("e", Require(E, nameof(E))),
                new KeyValuePair<string, string>("kty", "RSA"),
                new KeyValuePair<string, string>("n", Require(N, nameof(N))),
            },
            "EC" => new[]
            {
                new KeyValuePair<string, string>("crv", Require(Crv, nameof(Crv))),
                new KeyValuePair<string, string>("kty", "EC"),
                new KeyValuePair<string, string>("x", Require(X, nameof(X))),
                new KeyValuePair<string, string>("y", Require(Y, nameof(Y))),
            },
            "OKP" => new[]
            {
                new KeyValuePair<string, string>("crv", Require(Crv, nameof(Crv))),
                new KeyValuePair<string, string>("kty", "OKP"),
                new KeyValuePair<string, string>("x", Require(X, nameof(X))),
            },
            "oct" => new[]
            {
                new KeyValuePair<string, string>("k", Require(K, nameof(K))),
                new KeyValuePair<string, string>("kty", "oct"),
            },
            _ => throw new InvalidOperationException($"Unsupported JWK key type '{Kty}'."),
        };
    }

    internal void ValidateStructure()
    {
        switch (Kty)
        {
            case "RSA":
                ValidateBase64Url(E, nameof(E));
                ValidateBase64Url(N, nameof(N));
                break;
            case "EC":
                if (Crv is not ("P-256" or "P-384"))
                {
                    throw new FormatException($"Unsupported EC curve '{Crv}'.");
                }

                ValidateBase64Url(X, nameof(X));
                ValidateBase64Url(Y, nameof(Y));
                var expected = Crv == "P-256" ? 32 : 48;
                if (Base64Url.Decode(X!).Length != expected || Base64Url.Decode(Y!).Length != expected)
                {
                    throw new FormatException($"EC coordinates for {Crv} must be {expected} bytes.");
                }

                break;
            case "OKP":
                if (Crv != "Ed25519")
                {
                    throw new FormatException($"Unsupported OKP curve '{Crv}'.");
                }

                ValidateBase64Url(X, nameof(X));
                if (Base64Url.Decode(X!).Length != 32)
                {
                    throw new FormatException("Ed25519 public key must be 32 bytes.");
                }

                break;
            case "oct":
                ValidateBase64Url(K, nameof(K));
                break;
            default:
                throw new FormatException($"Unsupported JWK key type '{Kty}'.");
        }

        if (D is not null)
        {
            ValidateBase64Url(D, nameof(D));
        }
    }

    internal void ValidateUnsupportedCurveStructure()
    {
        switch (Kty)
        {
            case "EC":
                ValidateBase64Url(X, nameof(X));
                ValidateBase64Url(Y, nameof(Y));
                break;
            case "OKP":
                ValidateBase64Url(X, nameof(X));
                break;
        }

        if (D is not null)
        {
            ValidateBase64Url(D, nameof(D));
        }
    }

    private static void ValidateBase64Url(string? value, string name)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new FormatException($"JWK is missing the '{name}' member.");
        }

        try
        {
            Base64Url.Decode(value);
        }
        catch (FormatException ex)
        {
            throw new FormatException($"JWK member '{name}' is not valid base64url.", ex);
        }
    }

    private static string Require(string? value, string name) =>
        !string.IsNullOrEmpty(value) ? value : throw new InvalidOperationException($"JWK member '{name}' is required.");

    private static void WriteIfNotNull(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is not null)
        {
            writer.WriteString(name, value);
        }
    }

    private static string ReadString(JsonProperty property)
    {
        if (property.Value.ValueKind != JsonValueKind.String)
        {
            throw new FormatException($"JWK member '{property.Name}' must be a string.");
        }

        return property.Value.GetString()!;
    }

    private static long ReadInteger(JsonProperty property)
    {
        if (property.Value.ValueKind != JsonValueKind.Number || !property.Value.TryGetInt64(out var value))
        {
            throw new FormatException($"JWK member '{property.Name}' must be an integer.");
        }

        return value;
    }
}

/// <summary>A JSON Web Key Set (RFC 7517 Section 5).</summary>
public sealed class JsonWebKeySet
{
    public JsonWebKeySet(IEnumerable<JsonWebKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        Keys = keys.ToArray();
    }

    public IReadOnlyList<JsonWebKey> Keys { get; }

    public static JsonWebKeySet Parse(string json, int maxKeys = 100)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (maxKeys < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxKeys));
        }

        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("keys", out var keysElement) || keysElement.ValueKind != JsonValueKind.Array)
        {
            throw new FormatException("A JWKS must be an object with a 'keys' array.");
        }

        if (keysElement.GetArrayLength() > maxKeys)
        {
            throw new FormatException($"JWKS contains more than the allowed {maxKeys} keys.");
        }

        var keys = new List<JsonWebKey>();
        foreach (var keyElement in keysElement.EnumerateArray())
        {
            keys.Add(JsonWebKey.FromElement(keyElement));
        }

        return new JsonWebKeySet(keys);
    }

    internal static JsonWebKeySet ParseForDirectory(string json, int maxKeys, out int skippedEntries)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (maxKeys < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxKeys));
        }

        skippedEntries = 0;
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("keys", out var keysElement) || keysElement.ValueKind != JsonValueKind.Array)
        {
            throw new FormatException("A JWKS must be an object with a 'keys' array.");
        }

        if (keysElement.GetArrayLength() > maxKeys)
        {
            throw new FormatException($"JWKS contains more than the allowed {maxKeys} keys.");
        }

        var keys = new List<JsonWebKey>();
        foreach (var keyElement in keysElement.EnumerateArray())
        {
            var key = JsonWebKey.ReadElement(keyElement);
            switch (key.Kty)
            {
                case "oct":
                    throw new FormatException("Key directories must not publish symmetric keys.");
                case "RSA":
                    key.ValidateStructure();
                    break;
                case "EC" when string.IsNullOrEmpty(key.Crv):
                case "OKP" when string.IsNullOrEmpty(key.Crv):
                case "EC" when key.Crv is "P-256" or "P-384":
                case "OKP" when key.Crv == "Ed25519":
                    key.ValidateStructure();
                    break;
                case "EC":
                case "OKP":
                    key.ValidateUnsupportedCurveStructure();
                    skippedEntries++;
                    continue;
                default:
                    skippedEntries++;
                    continue;
            }

            if (key.Use is not null && !string.Equals(key.Use, "sig", StringComparison.Ordinal))
            {
                skippedEntries++;
                continue;
            }

            keys.Add(key);
        }

        return new JsonWebKeySet(keys);
    }

    public string ToJson()
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WritePropertyName("keys");
            writer.WriteStartArray();
            foreach (var key in Keys)
            {
                key.WriteJson(writer, includePrivate: false);
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }
}
