using System.Security.Cryptography;
using System.Text;

namespace WebBotAuth;

/// <summary>Creates and validates RFC 9530 Content-Digest fields for the algorithms supported by this library.</summary>
public static class ContentDigest
{
    public const string Sha256 = "sha-256";

    public const string Sha512 = "sha-512";

    public static string ComputeSha256(ReadOnlySpan<byte> content) =>
        Sha256 + "=:" + Convert.ToBase64String(SHA256.HashData(content)) + ":";

    public static string ComputeSha512(ReadOnlySpan<byte> content) =>
        Sha512 + "=:" + Convert.ToBase64String(SHA512.HashData(content)) + ":";

    /// <summary>
    /// Validates a Content-Digest field value against the representation bytes as described in RFC 9530 Section 6.6.
    /// At least one recognized algorithm must be present and all recognized algorithms must match.
    /// </summary>
    public static bool TryValidate(string fieldValue, ReadOnlySpan<byte> content, out string? error)
    {
        if (string.IsNullOrWhiteSpace(fieldValue))
        {
            error = "Content-Digest field is empty.";
            return false;
        }

        WebBotAuth.StructuredFields.SfDictionary dictionary;
        try
        {
            dictionary = WebBotAuth.StructuredFields.SfParser.ParseDictionary(fieldValue, rejectDuplicateKeys: true);
        }
        catch (FormatException ex)
        {
            error = "Malformed Content-Digest field: " + ex.Message;
            return false;
        }

        var recognized = 0;
        foreach (var (algorithm, member) in dictionary)
        {
            if (member is not WebBotAuth.StructuredFields.SfItem { BareItem: byte[] digest } item || item.Parameters.Count != 0)
            {
                error = $"Content-Digest member '{algorithm}' must be a Byte Sequence Item without parameters.";
                return false;
            }

            byte[] expected;
            switch (algorithm)
            {
                case Sha256:
                    expected = SHA256.HashData(content);
                    break;
                case Sha512:
                    expected = SHA512.HashData(content);
                    break;
                default:
                    continue;
            }

            recognized++;
            if (digest.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(digest, expected))
            {
                error = $"Content-Digest value for '{algorithm}' does not match the content.";
                return false;
            }
        }

        if (recognized == 0)
        {
            error = "Content-Digest contains no recognized digest algorithm.";
            return false;
        }

        error = null;
        return true;
    }

    /// <summary>Validates the Content-Digest field from header collection against content bytes.</summary>
    public static bool TryValidate(HttpHeaderCollection headers, ReadOnlySpan<byte> content, out string? error)
    {
        ArgumentNullException.ThrowIfNull(headers);
        if (!headers.TryGetValues(WebBotAuthConstants.ContentDigestHeader, out var values) || values.Count == 0)
        {
            error = "Content-Digest field is missing.";
            return false;
        }

        var combined = string.Join(", ", values.Select(HttpSignatureMessage.CanonicalizeFieldLine));
        return TryValidate(combined, content, out error);
    }
}
