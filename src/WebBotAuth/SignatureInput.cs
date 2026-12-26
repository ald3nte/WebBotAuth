using WebBotAuth.StructuredFields;

namespace WebBotAuth;

/// <summary>One covered component identifier: an HTTP field name or a derived component, plus parameters.</summary>
public sealed class ComponentIdentifier
{
    public ComponentIdentifier(string name, SfParameters? parameters = null)
    {
        ArgumentNullException.ThrowIfNull(name);
        Name = name;
        Parameters = parameters ?? new SfParameters();
    }

    public string Name { get; }

    public SfParameters Parameters { get; }

    public bool IsDerived => Name.StartsWith('@');

    public static ComponentIdentifier Parse(SfItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.BareItem is not string name)
        {
            throw new FormatException("A component identifier must be a String Item.");
        }

        return new ComponentIdentifier(name, item.Parameters.Clone());
    }

    public string Serialize() => SfSerializer.SerializeBareItem(Name) + SfSerializer.SerializeParameters(Parameters);

    /// <summary>
    /// RFC 9421 Section 2.3 equivalence: same component name and same parameter names/values,
    /// independent of parameter order.
    /// </summary>
    public bool IsEquivalentTo(ComponentIdentifier? other)
    {
        if (other is null || !string.Equals(Name, other.Name, StringComparison.Ordinal))
        {
            return false;
        }

        if (Parameters.Count != other.Parameters.Count)
        {
            return false;
        }

        foreach (var (name, value) in Parameters)
        {
            if (!other.Parameters.TryGetValue(name, out var otherValue) || !BareValuesEqual(value, otherValue))
            {
                return false;
            }
        }

        return true;
    }

    private static bool BareValuesEqual(object? left, object? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        if (left is byte[] leftBytes && right is byte[] rightBytes)
        {
            return leftBytes.AsSpan().SequenceEqual(rightBytes);
        }

        if (IsIntegral(left) && IsIntegral(right))
        {
            return Convert.ToInt64(left, System.Globalization.CultureInfo.InvariantCulture)
                == Convert.ToInt64(right, System.Globalization.CultureInfo.InvariantCulture);
        }

        return left.Equals(right);
    }

    private static bool IsIntegral(object value) => value is sbyte or byte or short or ushort or int or uint or long or ulong;

    public override string ToString() => Serialize();
}

/// <summary>A single labeled Signature-Input member (RFC 9421 Section 4.1).</summary>
public sealed class SignatureInput
{
    private SignatureInput(string label, SfInnerList coveredComponents)
    {
        ValidateLabel(label);
        Label = label;
        CoveredComponentsField = coveredComponents;
        CoveredComponents = coveredComponents.Items.Select(ComponentIdentifier.Parse).ToArray();
        Parameters = coveredComponents.Parameters.Clone();
    }

    public string Label { get; }

    public SfInnerList CoveredComponentsField { get; }

    public IReadOnlyList<ComponentIdentifier> CoveredComponents { get; }

    public SfParameters Parameters { get; }

    /// <summary>The member value serialized as a parameterized Inner List (used by Signature-Input and @signature-params).</summary>
    public string SerializedValue => SfSerializer.Serialize(CoveredComponentsField);

    public string SerializeMember() => Label + "=" + SerializedValue;

    public static SignatureInput Create(string label, IEnumerable<ComponentIdentifier> components, SfParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(components);
        ArgumentNullException.ThrowIfNull(parameters);
        var items = components.Select(component => new SfItem(component.Name, component.Parameters.Clone())).ToArray();
        return new SignatureInput(label, new SfInnerList(items, parameters.Clone()));
    }

    public static SignatureInput Parse(string label, SfInnerList value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new SignatureInput(label, value);
    }

    internal static void ValidateLabel(string label)
    {
        if (string.IsNullOrEmpty(label) || !(label[0] is >= 'a' and <= 'z' or '*'))
        {
            throw new FormatException($"Invalid signature label '{label}'.");
        }

        foreach (var c in label)
        {
            if (!(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-' or '.' or '*'))
            {
                throw new FormatException($"Invalid signature label '{label}'.");
            }
        }
    }
}

/// <summary>One labeled signature value from the Signature field.</summary>
public sealed class SignatureValue
{
    public SignatureValue(string label, byte[] value)
    {
        SignatureInput.ValidateLabel(label);
        ArgumentNullException.ThrowIfNull(value);
        Label = label;
        Value = value;
    }

    public string Label { get; }

    public byte[] Value { get; }
}

/// <summary>Parsing of the Signature-Input and Signature Dictionary Structured Fields.</summary>
public static class HttpSignatureFields
{
    public static IReadOnlyList<SignatureInput> ParseSignatureInputs(HttpHeaderCollection headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        var field = CombineFieldValues(headers, WebBotAuthConstants.SignatureInputHeader);
        SfDictionary dictionary;
        try
        {
            dictionary = SfParser.ParseDictionary(field, rejectDuplicateKeys: true);
        }
        catch (FormatException ex)
        {
            throw new FormatException("Malformed Signature-Input field: " + ex.Message, ex);
        }

        var result = new List<SignatureInput>();
        foreach (var (label, member) in dictionary)
        {
            if (member is not SfInnerList innerList)
            {
                throw new FormatException($"Signature-Input member '{label}' must be an Inner List.");
            }

            try
            {
                result.Add(SignatureInput.Parse(label, innerList));
            }
            catch (FormatException ex)
            {
                throw new FormatException($"Invalid Signature-Input member '{label}': {ex.Message}", ex);
            }
        }

        if (result.Count == 0)
        {
            throw new FormatException("Signature-Input field is empty.");
        }

        return result;
    }

    public static IReadOnlyList<SignatureValue> ParseSignatures(HttpHeaderCollection headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        var field = CombineFieldValues(headers, WebBotAuthConstants.SignatureHeader);
        SfDictionary dictionary;
        try
        {
            dictionary = SfParser.ParseDictionary(field, rejectDuplicateKeys: true);
        }
        catch (FormatException ex)
        {
            throw new FormatException("Malformed Signature field: " + ex.Message, ex);
        }

        var result = new List<SignatureValue>();
        foreach (var (label, member) in dictionary)
        {
            if (member is not SfItem { BareItem: byte[] bytes } item || item.Parameters.Count != 0)
            {
                throw new FormatException($"Signature member '{label}' must be a Byte Sequence Item without parameters.");
            }

            result.Add(new SignatureValue(label, bytes));
        }

        if (result.Count == 0)
        {
            throw new FormatException("Signature field is empty.");
        }

        return result;
    }

    public static IReadOnlyDictionary<string, SignatureInput> IndexByLabel(IEnumerable<SignatureInput> inputs)
    {
        var result = new Dictionary<string, SignatureInput>(StringComparer.Ordinal);
        foreach (var input in inputs)
        {
            if (!result.TryAdd(input.Label, input))
            {
                throw new FormatException($"Duplicate signature label '{input.Label}'.");
            }
        }

        return result;
    }

    private static string CombineFieldValues(HttpHeaderCollection headers, string fieldName)
    {
        if (!headers.TryGetValues(fieldName, out var values) || values.Count == 0)
        {
            throw new FormatException($"Missing {fieldName} field.");
        }

        var combined = string.Join(", ", values.Select(HttpSignatureMessage.CanonicalizeFieldLine));
        if (string.IsNullOrWhiteSpace(combined))
        {
            throw new FormatException($"{fieldName} field is empty.");
        }

        return combined;
    }
}
