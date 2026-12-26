using System.Globalization;

namespace WebBotAuth.StructuredFields;

/// <summary>Strict RFC 9651 Structured Field parser for the subset required by HTTP Message Signatures.</summary>
public static class SfParser
{
    public static SfDictionary ParseDictionary(string input, bool rejectDuplicateKeys = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        var p = new Parser(input);
        return p.ParseDictionary(rejectDuplicateKeys);
    }

    public static List<SfMember> ParseList(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var p = new Parser(input);
        return p.ParseList();
    }

    public static SfItem ParseItem(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var p = new Parser(input);
        return p.ParseTopLevelItem();
    }

    /// <summary>
    /// Parses a Structured Field whose top-level type is not known in advance and returns
    /// its strict serialization. Used by the RFC 9421 <c>sf</c> component parameter.
    /// </summary>
    public static string ReserializeAny(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        try
        {
            return SfSerializer.Serialize(ParseDictionary(input));
        }
        catch (FormatException)
        {
            // Try the other Structured Field top-level types.
        }

        try
        {
            return SfSerializer.Serialize(ParseList(input));
        }
        catch (FormatException)
        {
            // Try Item.
        }

        return SfSerializer.Serialize(ParseItem(input));
    }

    private sealed class Parser
    {
        private readonly string _s;
        private int _i;

        public Parser(string s)
        {
            foreach (var c in s)
            {
                if (c > 0x7f)
                {
                    throw new FormatException("Structured Field values must contain only ASCII characters.");
                }
            }

            _s = s;
        }

        public SfDictionary ParseDictionary(bool rejectDuplicateKeys)
        {
            var result = new SfDictionary();
            SkipOws();
            if (AtEnd)
            {
                return result;
            }

            while (true)
            {
                var key = ParseKey();
                SfMember member;
                if (Peek() == '=')
                {
                    _i++;
                    member = ParseItemOrInnerList();
                }
                else
                {
                    member = new SfItem(true, ParseParameters());
                }

                if (result.ContainsKey(key))
                {
                    if (rejectDuplicateKeys)
                    {
                        throw new FormatException($"Duplicate dictionary member '{key}'.");
                    }

                    result.Set(key, member);
                }
                else
                {
                    result.Add(key, member);
                }

                SkipOws();
                if (AtEnd)
                {
                    return result;
                }

                if (Consume() != ',')
                {
                    throw Error("Expected ',' between dictionary members.");
                }

                SkipOws();
                if (AtEnd)
                {
                    throw Error("Trailing comma in dictionary.");
                }
            }
        }

        public List<SfMember> ParseList()
        {
            var result = new List<SfMember>();
            SkipOws();
            if (AtEnd)
            {
                return result;
            }

            while (true)
            {
                result.Add(ParseItemOrInnerList());
                SkipOws();
                if (AtEnd)
                {
                    return result;
                }

                if (Consume() != ',')
                {
                    throw Error("Expected ',' between list members.");
                }

                SkipOws();
                if (AtEnd)
                {
                    throw Error("Trailing comma in list.");
                }
            }
        }

        public SfItem ParseTopLevelItem()
        {
            SkipOws();
            var item = ParseItem();
            SkipOws();
            if (!AtEnd)
            {
                throw Error("Unexpected trailing data after item.");
            }

            return item;
        }

        private SfMember ParseItemOrInnerList()
        {
            if (Peek() == '(')
            {
                return ParseInnerList();
            }

            return ParseItem();
        }

        private SfItem ParseItem()
        {
            var bare = ParseBareItem();
            return new SfItem(bare, ParseParameters());
        }

        private SfInnerList ParseInnerList()
        {
            Expect('(');
            var items = new List<SfItem>();
            while (true)
            {
                while (Peek() == ' ')
                {
                    _i++;
                }

                if (Peek() == ')')
                {
                    _i++;
                    break;
                }

                if (AtEnd)
                {
                    throw Error("Unterminated inner list.");
                }

                items.Add(ParseItem());

                if (Peek() == ' ')
                {
                    while (Peek() == ' ')
                    {
                        _i++;
                    }
                }
                else if (Peek() != ')')
                {
                    throw Error("Inner list items must be separated by spaces.");
                }
            }

            return new SfInnerList(items, ParseParameters());
        }

        private SfParameters ParseParameters()
        {
            var parameters = new SfParameters();
            while (Peek() == ';')
            {
                _i++;
                while (Peek() == ' ')
                {
                    _i++;
                }

                var key = ParseKey();
                object? value = true;
                if (Peek() == '=')
                {
                    _i++;
                    value = ParseBareItem();
                }

                parameters.Set(key, value);
            }

            return parameters;
        }

        private string ParseKey()
        {
            if (!(IsLowerAlpha(Peek()) || Peek() == '*'))
            {
                throw Error("Invalid key start.");
            }

            var start = _i++;
            while (IsLowerAlpha(Peek()) || IsDigit(Peek()) || Peek() is '_' or '-' or '.' or '*')
            {
                _i++;
            }

            return _s[start.._i];
        }

        private object ParseBareItem()
        {
            if (AtEnd)
            {
                throw Error("Expected a bare item.");
            }

            var c = Peek();
            if (c is '-' or >= '0' and <= '9')
            {
                return ParseNumber();
            }

            switch (c)
            {
                case '"':
                    return ParseString();
                case ':':
                    return ParseByteSequence();
                case '?':
                    _i++;
                    var b = Consume();
                    return b switch
                    {
                        '0' => false,
                        '1' => true,
                        _ => throw Error("Invalid boolean."),
                    };
                case '@':
                    _i++;
                    return new SfDate(ParseInteger());
                default:
                    if (IsAlpha(c) || c == '*')
                    {
                        return ParseToken();
                    }

                    throw Error($"Unexpected character '{c}'.");
            }
        }

        private object ParseNumber()
        {
            var start = _i;
            if (Peek() == '-')
            {
                _i++;
            }

            if (!IsDigit(Peek()))
            {
                throw Error("Invalid number.");
            }

            while (IsDigit(Peek()))
            {
                _i++;
            }

            var integerDigits = _i - start - (_s[start] == '-' ? 1 : 0);
            if (Peek() == '.')
            {
                if (integerDigits > 12)
                {
                    throw Error("Decimal has too many integer digits.");
                }

                _i++;
                var fractionStart = _i;
                while (IsDigit(Peek()))
                {
                    _i++;
                }

                var fractionDigits = _i - fractionStart;
                if (fractionDigits is < 1 or > 3)
                {
                    throw Error("Decimal must have one to three fractional digits.");
                }

                var text = _s[start.._i];
                if (!decimal.TryParse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var dec))
                {
                    throw Error("Invalid decimal.");
                }

                return dec;
            }

            if (integerDigits > 15)
            {
                throw Error("Integer has too many digits.");
            }

            var intText = _s[start.._i];
            if (!long.TryParse(intText, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number))
            {
                throw Error("Invalid integer.");
            }

            return number;
        }

        private long ParseInteger()
        {
            var start = _i;
            if (Peek() == '-')
            {
                _i++;
            }

            if (!IsDigit(Peek()))
            {
                throw Error("Invalid integer.");
            }

            while (IsDigit(Peek()))
            {
                _i++;
            }

            var digits = _i - start - (_s[start] == '-' ? 1 : 0);
            if (digits > 15 || !long.TryParse(_s[start.._i], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value))
            {
                throw Error("Invalid integer.");
            }

            return value;
        }

        private string ParseString()
        {
            Expect('"');
            var sb = new System.Text.StringBuilder();
            while (true)
            {
                var c = Consume();
                if (c == '"')
                {
                    return sb.ToString();
                }

                if (c == '\\')
                {
                    var escaped = Consume();
                    if (escaped is not ('"' or '\\'))
                    {
                        throw Error("Invalid string escape.");
                    }

                    sb.Append(escaped);
                }
                else if (c is < (char)0x20 or > (char)0x7e)
                {
                    throw Error("Invalid character in string.");
                }
                else
                {
                    sb.Append(c);
                }
            }
        }

        private string ParseToken()
        {
            var start = _i;
            _i++;
            while (IsTokenChar(Peek()))
            {
                _i++;
            }

            return _s[start.._i];
        }

        private byte[] ParseByteSequence()
        {
            Expect(':');
            var start = _i;
            while (!AtEnd && Peek() != ':')
            {
                var c = Peek();
                if (!(IsAlpha(c) || IsDigit(c) || c is '+' or '/' or '='))
                {
                    throw Error("Invalid base64 character in byte sequence.");
                }

                _i++;
            }

            Expect(':');
            var encoded = _s[start..(_i - 1)];
            if (encoded.Length == 0)
            {
                return Array.Empty<byte>();
            }

            try
            {
                var bytes = Convert.FromBase64String(encoded);
                if (!string.Equals(Convert.ToBase64String(bytes), encoded, StringComparison.Ordinal))
                {
                    throw Error("Byte sequence is not canonical base64.");
                }

                return bytes;
            }
            catch (FormatException)
            {
                throw Error("Invalid base64 in byte sequence.");
            }
        }

        private void SkipOws()
        {
            while (Peek() is ' ' or '\t')
            {
                _i++;
            }
        }

        private bool AtEnd => _i >= _s.Length;

        private char Peek() => _i < _s.Length ? _s[_i] : '\0';

        private char Consume()
        {
            if (AtEnd)
            {
                throw Error("Unexpected end of input.");
            }

            return _s[_i++];
        }

        private void Expect(char c)
        {
            if (Consume() != c)
            {
                throw Error($"Expected '{c}'.");
            }
        }

        private FormatException Error(string message) => new($"{message} (at offset {_i}).");

        private static bool IsAlpha(char c) => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z';

        private static bool IsLowerAlpha(char c) => c is >= 'a' and <= 'z';

        private static bool IsDigit(char c) => c is >= '0' and <= '9';

        private static bool IsTokenChar(char c) =>
            c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9'
                or '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~' or ':' or '/';
    }
}
