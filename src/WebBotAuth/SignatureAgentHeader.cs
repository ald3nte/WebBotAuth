using WebBotAuth.StructuredFields;

namespace WebBotAuth;

/// <summary>Reads the Signature-Agent member bound to a signature label.</summary>
public static class SignatureAgentHeader
{
    public const string FieldName = WebBotAuthConstants.SignatureAgentHeader;

    /// <summary>
    /// Reads the Signature-Agent value for <paramref name="label"/>. Returns false when the header is absent,
    /// malformed, targets another member, carries parameters, or is not an absolute https URL.
    /// </summary>
    public static bool TryGetAgent(
        HttpHeaderCollection headers,
        string label,
        bool acceptLegacyString,
        out WebBotAuthAgentUrl? agentUrl,
        out bool legacy,
        out string? error)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(label);
        agentUrl = null;
        legacy = false;

        if (!headers.TryGetValues(FieldName, out var values) || values.Count == 0)
        {
            error = "Signature-Agent field is missing.";
            return false;
        }

        var combined = string.Join(", ", values.Select(HttpSignatureMessage.CanonicalizeFieldLine));
        if (string.IsNullOrWhiteSpace(combined))
        {
            error = "Signature-Agent field is empty.";
            return false;
        }

        if (combined[0] == '"')
        {
            if (!acceptLegacyString)
            {
                error = "Legacy bare String Signature-Agent values are not accepted.";
                return false;
            }

            SfItem item;
            try
            {
                item = SfParser.ParseItem(combined);
            }
            catch (FormatException ex)
            {
                error = "Malformed legacy Signature-Agent value: " + ex.Message;
                return false;
            }

            if (item.Parameters.Count != 0 || item.BareItem is not string value)
            {
                error = "Legacy Signature-Agent value must be a String Item without parameters.";
                return false;
            }

            legacy = true;
            return WebBotAuthAgentUrls.TryCreate(value, out agentUrl, out error);
        }

        SfDictionary dictionary;
        try
        {
            dictionary = SfParser.ParseDictionary(combined, rejectDuplicateKeys: true);
        }
        catch (FormatException ex)
        {
            error = "Malformed Signature-Agent Dictionary: " + ex.Message;
            return false;
        }

        if (!dictionary.TryGetValue(label, out var member) || member is null)
        {
            error = $"Signature-Agent has no member for signature label '{label}'.";
            return false;
        }

        if (member is not SfItem { BareItem: string memberValue } itemValue)
        {
            error = $"Signature-Agent member '{label}' must be a String Item.";
            return false;
        }

        if (itemValue.Parameters.Count != 0)
        {
            // A verifier MUST ignore a member that carries parameters.
            error = $"Signature-Agent member '{label}' carries parameters and is ignored.";
            return false;
        }

        return WebBotAuthAgentUrls.TryCreate(memberValue, out agentUrl, out error);
    }
}
