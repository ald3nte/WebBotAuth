using System.Text;
using WebBotAuth;

namespace WebBotAuth.ProviderCheck;

public static class ProviderCheckFormatter
{
    public const int SeparatorLength = 128;
    public const int ProviderColumnWidth = 32;
    public const int StatusColumnWidth = 22;
    public const int KeyIdTruncateLength = 24;

    public static string FormatHeader() =>
        $"{"Provider",-ProviderColumnWidth} {"Default",-StatusColumnWidth} {"RequireProof",-StatusColumnWidth} {"Origin->well-known",-StatusColumnWidth} KeyId";

    public static string FormatSeparator() => new('-', SeparatorLength);

    public static string FormatStatus(ResolverViewResult? view)
    {
        if (view is null)
        {
            return string.Empty;
        }

        return view.Status switch
        {
            WebBotAuthKeyResolutionStatus.Found when view.ResponseSignatureVerified => "Found (proof OK)",
            WebBotAuthKeyResolutionStatus.Found => "Found (no proof)",
            _ => view.Status.ToString(),
        };
    }

    public static string FormatKeyId(string? keyId)
    {
        if (string.IsNullOrEmpty(keyId))
        {
            return string.Empty;
        }

        return keyId.Length > KeyIdTruncateLength ? keyId[..KeyIdTruncateLength] + "..." : keyId;
    }

    public static string FormatRow(ProviderCheckResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        if (result.DirectoryError is not null)
        {
            return $"{result.Provider.Name,-ProviderColumnWidth} {result.DirectoryError.Message}";
        }

        var builder = new StringBuilder();
        builder.Append($"{result.Provider.Name,-ProviderColumnWidth} {FormatStatus(result.Default),-StatusColumnWidth} {FormatStatus(result.RequireProof),-StatusColumnWidth} {FormatStatus(result.Origin),-StatusColumnWidth} {FormatKeyId(result.KeyId)}");
        if (!result.IsSuccess)
        {
            builder.Append('\n');
            builder.Append($"    default: {result.Default?.Error}");
            builder.Append('\n');
            builder.Append($"    proof:   {result.RequireProof?.Error}");
            builder.Append('\n');
            builder.Append($"    origin:  {result.Origin?.Error}");
        }

        return builder.ToString();
    }

    public static string Format(IReadOnlyList<ProviderCheckResult> results)
    {
        ArgumentNullException.ThrowIfNull(results);

        var builder = new StringBuilder();
        builder.Append(FormatHeader()).Append('\n');
        builder.Append(FormatSeparator()).Append('\n');

        var failed = 0;
        foreach (var result in results)
        {
            if (!result.IsSuccess)
            {
                failed++;
            }

            builder.Append(FormatRow(result)).Append('\n');
        }

        builder.Append('\n');
        builder.Append(failed == 0 ? "All provider directories resolved." : $"{failed} provider(s) failed.").Append('\n');
        return builder.ToString();
    }
}
