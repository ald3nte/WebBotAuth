using System.Globalization;
using System.Text;

namespace WebBotAuth.StructuredFields;

/// <summary>Strict RFC 9651 Structured Field serializer.</summary>
public static class SfSerializer
{
    public static string Serialize(SfDictionary dictionary)
    {
        ArgumentNullException.ThrowIfNull(dictionary);
        return string.Join(", ", dictionary.Select(member => SerializeKey(member.Key) + SerializeDictionaryValue(member.Value)));
    }

    public static string Serialize(IEnumerable<SfMember> list)
    {
        ArgumentNullException.ThrowIfNull(list);
        return string.Join(", ", list.Select(SerializeMember));
    }

    public static string Serialize(SfItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return SerializeBareItem(item.BareItem) + SerializeParameters(item.Parameters);
    }

    public static string Serialize(SfInnerList innerList)
    {
        ArgumentNullException.ThrowIfNull(innerList);
        return SerializeInnerListCore(innerList);
    }

    public static string Serialize(SfMember member) => member switch
    {
        SfItem item => Serialize(item),
        SfInnerList list => Serialize(list),
        _ => throw new ArgumentException("Unsupported Structured Field member type.", nameof(member)),
    };

    public static string SerializeParameters(SfParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        var sb = new StringBuilder();
        foreach (var (key, value) in parameters)
        {
            sb.Append(';').Append(SerializeKey(key));
            if (value is not bool flag || !flag)
            {
                sb.Append('=').Append(SerializeBareItem(value));
            }
        }

        return sb.ToString();
    }

    public static string SerializeBareItem(object? value)
    {
        switch (value)
        {
            case long l:
                if (l is < -999_999_999_999_999L or > 999_999_999_999_999L)
                {
                    throw new InvalidOperationException("Integer is outside the RFC 9651 range.");
                }

                return l.ToString(CultureInfo.InvariantCulture);
            case int i:
                return SerializeBareItem((long)i);
            case decimal d:
                var rounded = decimal.Round(d, 3, MidpointRounding.AwayFromZero);
                if (rounded < -999_999_999_999.999m || rounded > 999_999_999_999.999m)
                {
                    throw new InvalidOperationException("Decimal is outside the RFC 9651 range.");
                }

                return rounded == 0m ? "0" : rounded.ToString("0.###", CultureInfo.InvariantCulture);
            case string s:
                return SerializeString(s);
            case SfToken token:
                return SerializeToken(token.Value);
            case byte[] bytes:
                return ":" + Convert.ToBase64String(bytes) + ":";
            case bool b:
                return b ? "?1" : "?0";
            case SfDate date:
                return "@" + date.UnixSeconds.ToString(CultureInfo.InvariantCulture);
            default:
                throw new InvalidOperationException($"Unsupported bare item type: {value?.GetType().Name ?? "null"}.");
        }
    }

    private static string SerializeDictionaryValue(SfMember member)
    {
        if (member is SfItem { BareItem: true } item)
        {
            return SerializeParameters(item.Parameters);
        }

        return "=" + SerializeMember(member);
    }

    private static string SerializeMember(SfMember member) => member switch
    {
        SfItem item => SerializeBareItem(item.BareItem) + SerializeParameters(item.Parameters),
        SfInnerList innerList => SerializeInnerListCore(innerList),
        _ => throw new InvalidOperationException("Unsupported Structured Field member type."),
    };

    private static string SerializeInnerListCore(SfInnerList innerList)
    {
        var sb = new StringBuilder();
        sb.Append('(');
        for (var i = 0; i < innerList.Items.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }

            sb.Append(Serialize(innerList.Items[i]));
        }

        sb.Append(')');
        sb.Append(SerializeParameters(innerList.Parameters));
        return sb.ToString();
    }

    private static string SerializeKey(string key)
    {
        if (string.IsNullOrEmpty(key) || !(key[0] is >= 'a' and <= 'z' or '*'))
        {
            throw new InvalidOperationException($"Invalid Structured Field key '{key}'.");
        }

        foreach (var c in key)
        {
            if (!(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-' or '.' or '*'))
            {
                throw new InvalidOperationException($"Invalid Structured Field key '{key}'.");
            }
        }

        return key;
    }

    private static string SerializeToken(string token)
    {
        if (string.IsNullOrEmpty(token) || !(token[0] is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or '*'))
        {
            throw new InvalidOperationException($"Invalid Structured Field token '{token}'.");
        }

        foreach (var c in token)
        {
            if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9'
                or '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~' or ':' or '/'))
            {
                throw new InvalidOperationException($"Invalid Structured Field token '{token}'.");
            }
        }

        return token;
    }

    private static string SerializeString(string value)
    {
        var sb = new StringBuilder(value.Length + 2);
        sb.Append('"');
        foreach (var c in value)
        {
            if (c is < (char)0x20 or > (char)0x7e)
            {
                throw new InvalidOperationException("Structured Field strings must contain only printable ASCII.");
            }

            if (c is '"' or '\\')
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }

        sb.Append('"');
        return sb.ToString();
    }
}
