using System.Security.Cryptography;
using System.Text;

namespace WebBotAuth;

internal static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static byte[] Decode(string value)
    {
        if (value is null)
        {
            throw new FormatException("Base64url value is null.");
        }

        if (value.Length % 4 == 1)
        {
            throw new FormatException("Invalid base64url length.");
        }

        foreach (var c in value)
        {
            var valid = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
            if (!valid)
            {
                throw new FormatException("Invalid base64url character.");
            }
        }

        var padded = value.Replace('-', '+').Replace('_', '/');
        padded = padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '=');
        try
        {
            var bytes = Convert.FromBase64String(padded);
            if (!string.Equals(Encode(bytes), value, StringComparison.Ordinal))
            {
                throw new FormatException("Non-canonical base64url value.");
            }

            return bytes;
        }
        catch (FormatException ex)
        {
            throw new FormatException("Invalid base64url value.", ex);
        }
    }
}

/// <summary>HTTP Message Signature algorithm names from RFC 9421 Section 3.3 and the IANA registry.</summary>
public enum HttpSignatureAlgorithm
{
    RsaPssSha512,
    RsaV15Sha256,
    HmacSha256,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    Ed25519,
}

public static class HttpSignatureAlgorithms
{
    public const string RsaPssSha512 = "rsa-pss-sha512";
    public const string RsaV15Sha256 = "rsa-v1_5-sha256";
    public const string HmacSha256 = "hmac-sha256";
    public const string EcdsaP256Sha256 = "ecdsa-p256-sha256";
    public const string EcdsaP384Sha384 = "ecdsa-p384-sha384";
    public const string Ed25519 = "ed25519";

    public static string GetName(HttpSignatureAlgorithm algorithm) => algorithm switch
    {
        HttpSignatureAlgorithm.RsaPssSha512 => RsaPssSha512,
        HttpSignatureAlgorithm.RsaV15Sha256 => RsaV15Sha256,
        HttpSignatureAlgorithm.HmacSha256 => HmacSha256,
        HttpSignatureAlgorithm.EcdsaP256Sha256 => EcdsaP256Sha256,
        HttpSignatureAlgorithm.EcdsaP384Sha384 => EcdsaP384Sha384,
        HttpSignatureAlgorithm.Ed25519 => Ed25519,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    public static bool TryParseName(string? name, out HttpSignatureAlgorithm algorithm)
    {
        switch (name)
        {
            case RsaPssSha512:
                algorithm = HttpSignatureAlgorithm.RsaPssSha512;
                return true;
            case RsaV15Sha256:
                algorithm = HttpSignatureAlgorithm.RsaV15Sha256;
                return true;
            case HmacSha256:
                algorithm = HttpSignatureAlgorithm.HmacSha256;
                return true;
            case EcdsaP256Sha256:
                algorithm = HttpSignatureAlgorithm.EcdsaP256Sha256;
                return true;
            case EcdsaP384Sha384:
                algorithm = HttpSignatureAlgorithm.EcdsaP384Sha384;
                return true;
            case Ed25519:
                algorithm = HttpSignatureAlgorithm.Ed25519;
                return true;
            default:
                algorithm = default;
                return false;
        }
    }

    /// <summary>Web Bot Auth forbids shared-secret HMAC; all registered asymmetric algorithms are allowed.</summary>
    public static bool IsAllowedInWebBotAuth(HttpSignatureAlgorithm algorithm) => algorithm != HttpSignatureAlgorithm.HmacSha256;

    public static IReadOnlyList<HttpSignatureAlgorithm> WebBotAuthAlgorithms { get; } = new[]
    {
        HttpSignatureAlgorithm.RsaPssSha512,
        HttpSignatureAlgorithm.RsaV15Sha256,
        HttpSignatureAlgorithm.EcdsaP256Sha256,
        HttpSignatureAlgorithm.EcdsaP384Sha384,
        HttpSignatureAlgorithm.Ed25519,
    };
}

/// <summary>RFC 7638 / RFC 8037 JWK SHA-256 thumbprint helpers.</summary>
public static class JwkThumbprint
{
    public static string Compute(JsonWebKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var fields = key.ThumbprintMembers();
        using var stream = new MemoryStream();
        using (var writer = new System.Text.Json.Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            foreach (var (name, value) in fields)
            {
                writer.WriteString(name, value);
            }

            writer.WriteEndObject();
        }

        return Base64Url.Encode(SHA256.HashData(stream.ToArray()));
    }
}
