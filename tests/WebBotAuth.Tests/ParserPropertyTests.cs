using System.Text;
using System.Text.Json;
using WebBotAuth;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class ParserPropertyTests
{
    private const int Cases = 1024;

    private static readonly char[] Alphabet = BuildAlphabet();

    private static char[] BuildAlphabet()
    {
        var chars = new List<char>();
        for (var c = 'a'; c <= 'z'; c++)
        {
            chars.Add(c);
        }

        for (var c = 'A'; c <= 'Z'; c++)
        {
            chars.Add(c);
        }

        for (var c = '0'; c <= '9'; c++)
        {
            chars.Add(c);
        }

        chars.AddRange("()<>@,;:\\\"/[]?={} \t%*!#$&'+-._`|~^".ToCharArray());
        chars.Add('\0');
        for (var c = '\x01'; c <= '\x1f'; c++)
        {
            chars.Add(c);
        }

        chars.Add('\x7f');
        chars.AddRange("\u00e9\u00fc\u00a0\u03a9\u4e2d\ufffd".ToCharArray());
        return chars.ToArray();
    }

    private static string RandomString(Random rng, int minLength, int maxLength)
    {
        var length = rng.Next(minLength, maxLength + 1);
        var buffer = new char[length];
        for (var i = 0; i < buffer.Length; i++)
        {
            buffer[i] = Alphabet[rng.Next(Alphabet.Length)];
        }

        return new string(buffer);
    }

    private static string Describe(string input)
    {
        var preview = input.Length > 80 ? input[..80] + "..." : input;
        var builder = new StringBuilder();
        foreach (var c in preview)
        {
            if (c < 0x20 || c > 0x7e)
            {
                builder.Append("\\u").Append(((int)c).ToString("x4"));
            }
            else
            {
                builder.Append(c);
            }
        }

        return $"length={input.Length}, preview=\"{builder}\"";
    }

    private static void AssertOnlyFormatException(Action action, string input, int index, string operation)
    {
        try
        {
            action();
        }
        catch (FormatException)
        {
        }
        catch (Exception ex)
        {
            Assert.Fail($"case {index} ({operation}) threw {ex.GetType().Name}: {ex.Message}; input {Describe(input)}");
        }
    }

    private static string RandomKey(Random rng, HashSet<string> used)
    {
        for (var attempt = 0; attempt < 100; attempt++)
        {
            var length = rng.Next(1, 9);
            var chars = new char[length];
            chars[0] = (char)('a' + rng.Next(26));
            for (var i = 1; i < chars.Length; i++)
            {
                chars[i] = "abcdefghijklmnopqrstuvwxyz0123456789_-.*"[rng.Next(39)];
            }

            var key = new string(chars);
            if (used.Add(key))
            {
                return key;
            }
        }

        throw new InvalidOperationException("Unable to generate a unique key.");
    }

    private static string RandomToken(Random rng)
    {
        const string first = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ*";
        const string rest = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~:/";
        var length = rng.Next(1, 13);
        var chars = new char[length];
        chars[0] = first[rng.Next(first.Length)];
        for (var i = 1; i < chars.Length; i++)
        {
            chars[i] = rest[rng.Next(rest.Length)];
        }

        return new string(chars);
    }

    private static string RandomPrintableString(Random rng)
    {
        var length = rng.Next(0, 21);
        var chars = new char[length];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = (char)rng.Next(0x20, 0x7f);
        }

        return new string(chars);
    }

    private static byte[] RandomBytes(Random rng)
    {
        var bytes = new byte[rng.Next(0, 17)];
        rng.NextBytes(bytes);
        return bytes;
    }

    private static object RandomBareItem(Random rng)
    {
        switch (rng.Next(7))
        {
            case 0:
                return RandomPrintableString(rng);
            case 1:
                return new SfToken(RandomToken(rng));
            case 2:
                return RandomBytes(rng);
            case 3:
                return new SfDate(rng.NextInt64(-1_000_000_000_000L, 1_000_000_000_001L));
            case 4:
                return rng.NextInt64(-1_000_000_000_000L, 1_000_000_000_001L);
            case 5:
                var integer = rng.Next(-1_000_000_000, 1_000_000_001);
                var fraction = rng.Next(0, 1000);
                return integer + (fraction / 1000m);
            default:
                return rng.Next(2) == 0;
        }
    }

    private static SfParameters RandomParameters(Random rng, int minCount = 0, int maxCount = 4)
    {
        var parameters = new SfParameters();
        var used = new HashSet<string>(StringComparer.Ordinal);
        var count = rng.Next(minCount, maxCount + 1);
        for (var i = 0; i < count; i++)
        {
            parameters.Add(RandomKey(rng, used), RandomBareItem(rng));
        }

        return parameters;
    }

    private static SfItem RandomItem(Random rng) => new(RandomBareItem(rng), RandomParameters(rng));

    private static SfInnerList RandomInnerList(Random rng)
    {
        var items = new List<SfItem>();
        var count = rng.Next(0, 7);
        for (var i = 0; i < count; i++)
        {
            items.Add(new SfItem(RandomBareItem(rng), RandomParameters(rng, 0, 2)));
        }

        return new SfInnerList(items, RandomParameters(rng, 0, 2));
    }

    private static SfMember RandomMember(Random rng)
    {
        switch (rng.Next(3))
        {
            case 0:
                return new SfItem(true, RandomParameters(rng));
            case 1:
                return RandomItem(rng);
            default:
                return RandomInnerList(rng);
        }
    }

    private static string[] ParameterNames(SfParameters parameters) =>
        parameters.Select(pair => pair.Key).ToArray();

    [Fact]
    public void ArbitraryStrings_OnlyThrowFormatException()
    {
        var rng = new Random(0x5F1A2026);
        for (var i = 0; i < Cases; i++)
        {
            var input = RandomString(rng, 0, 2048);
            AssertOnlyFormatException(() => SfParser.ParseDictionary(input), input, i, "ParseDictionary");
            AssertOnlyFormatException(() => SfParser.ParseDictionary(input, rejectDuplicateKeys: true), input, i, "ParseDictionary(strict)");
            AssertOnlyFormatException(() => SfParser.ParseList(input), input, i, "ParseList");
            AssertOnlyFormatException(() => SfParser.ParseItem(input), input, i, "ParseItem");
            AssertOnlyFormatException(() => SfParser.ReserializeAny(input), input, i, "ReserializeAny");
        }
    }

    [Fact]
    public void GeneratedValidFields_RoundTrip_IsIdempotent()
    {
        var rng = new Random(0x0A11CE01);
        for (var i = 0; i < Cases; i++)
        {
            switch (i % 3)
            {
                case 0:
                {
                    var used = new HashSet<string>(StringComparer.Ordinal);
                    var dictionary = new SfDictionary();
                    var count = rng.Next(3, 41);
                    for (var member = 0; member < count; member++)
                    {
                        dictionary.Add(RandomKey(rng, used), RandomMember(rng));
                    }

                    var serialized = SfSerializer.Serialize(dictionary);
                    var parsed = SfParser.ParseDictionary(serialized);
                    var parsedStrict = SfParser.ParseDictionary(serialized, rejectDuplicateKeys: true);
                    var canonical = SfSerializer.Serialize(parsed);

                    Assert.Equal(canonical, SfSerializer.Serialize(parsedStrict));
                    Assert.Equal(canonical, SfParser.ReserializeAny(canonical));
                    Assert.Equal(dictionary.Count, parsed.Count);
                    Assert.Equal(dictionary.Select(pair => pair.Key), parsed.Select(pair => pair.Key));
                    Assert.Equal(
                        dictionary.Select(pair => string.Join("\u001f", ParameterNames(pair.Value.Parameters))),
                        parsed.Select(pair => string.Join("\u001f", ParameterNames(pair.Value.Parameters))));
                    Assert.Equal(
                        dictionary.Select(pair => pair.Value.Parameters.Count),
                        parsed.Select(pair => pair.Value.Parameters.Count));
                    break;
                }

                case 1:
                {
                    var list = new List<SfMember>();
                    var count = rng.Next(3, 41);
                    for (var member = 0; member < count; member++)
                    {
                        list.Add(RandomMember(rng));
                    }

                    var serialized = SfSerializer.Serialize(list);
                    var parsed = SfParser.ParseList(serialized);
                    var canonical = SfSerializer.Serialize(parsed);

                    Assert.Equal(canonical, SfParser.ReserializeAny(canonical));
                    Assert.Equal(list.Count, parsed.Count);
                    Assert.Equal(
                        list.Select(member => string.Join("\u001f", ParameterNames(member.Parameters))),
                        parsed.Select(member => string.Join("\u001f", ParameterNames(member.Parameters))));
                    for (var member = 0; member < list.Count; member++)
                    {
                        Assert.Equal(list[member].GetType(), parsed[member].GetType());
                        if (list[member] is SfInnerList expectedInner && parsed[member] is SfInnerList actualInner)
                        {
                            Assert.Equal(expectedInner.Items.Count, actualInner.Items.Count);
                            Assert.Equal(
                                expectedInner.Items.Select(item => string.Join("\u001f", ParameterNames(item.Parameters))),
                                actualInner.Items.Select(item => string.Join("\u001f", ParameterNames(item.Parameters))));
                        }
                    }

                    break;
                }

                default:
                {
                    var item = new SfItem(RandomBareItem(rng), RandomParameters(rng, 0, 8));
                    var serialized = SfSerializer.Serialize(item);
                    var parsed = SfParser.ParseItem(serialized);
                    var canonical = SfSerializer.Serialize(parsed);

                    Assert.Equal(canonical, SfParser.ReserializeAny(canonical));
                    Assert.Equal(item.Parameters.Count, parsed.Parameters.Count);
                    Assert.Equal(ParameterNames(item.Parameters), ParameterNames(parsed.Parameters));
                    break;
                }
            }
        }
    }

    [Fact]
    public void DuplicateDictionaryKeys_LastWins_AndRejectModeThrows()
    {
        var rng = new Random(0x0D0B1E01);
        var keyPool = new[] { "a", "b", "c", "d", "e" };
        for (var i = 0; i < Cases; i++)
        {
            var distinctCount = rng.Next(1, keyPool.Length + 1);
            var keys = keyPool.Take(distinctCount).ToList();
            var total = rng.Next(distinctCount + 1, distinctCount + 6);
            for (var extra = distinctCount; extra < total; extra++)
            {
                keys.Add(keyPool[rng.Next(distinctCount)]);
            }

            for (var swap = keys.Count - 1; swap > 0; swap--)
            {
                var other = rng.Next(swap + 1);
                (keys[swap], keys[other]) = (keys[other], keys[swap]);
            }

            var members = new List<(string Key, long Value)>();
            foreach (var key in keys)
            {
                members.Add((key, rng.Next(0, 100000)));
            }

            var text = string.Join(", ", members.Select(member => $"{member.Key}={member.Value}"));
            var parsed = SfParser.ParseDictionary(text);
            Assert.Throws<FormatException>(() => SfParser.ParseDictionary(text, rejectDuplicateKeys: true));

            var expectedOrder = new List<string>();
            var expectedValues = new Dictionary<string, long>(StringComparer.Ordinal);
            foreach (var member in members)
            {
                if (!expectedValues.ContainsKey(member.Key))
                {
                    expectedOrder.Add(member.Key);
                }

                expectedValues[member.Key] = member.Value;
            }

            Assert.Equal(expectedOrder, parsed.Select(pair => pair.Key));
            Assert.Equal(expectedValues.Count, parsed.Count);
            foreach (var (key, member) in parsed)
            {
                var item = Assert.IsType<SfItem>(member);
                Assert.Equal(expectedValues[key], Assert.IsType<long>(item.BareItem));
            }
        }
    }

    [Fact]
    public void DeepParentheses_AndHugeTokens_ThrowFormatExceptionWithoutStackOverflow()
    {
        var deep = new string('(', 20_000);
        Assert.Throws<FormatException>(() => SfParser.ParseItem(deep));
        Assert.Throws<FormatException>(() => SfParser.ParseList(deep));
        Assert.Throws<FormatException>(() => SfParser.ParseDictionary(deep));
        Assert.Throws<FormatException>(() => SfParser.ReserializeAny(deep));

        var unterminatedString = "\"" + new string('a', 64 * 1024);
        Assert.Throws<FormatException>(() => SfParser.ParseItem(unterminatedString));
        Assert.Throws<FormatException>(() => SfParser.ReserializeAny(unterminatedString));

        var hugeToken = new string('a', 64 * 1024);
        var token = SfParser.ParseItem(hugeToken);
        var tokenCanonical = SfSerializer.Serialize(token);
        Assert.Equal(tokenCanonical, SfSerializer.Serialize(SfParser.ParseItem(tokenCanonical)));

        var hugeString = "\"" + new string('b', 64 * 1024) + "\"";
        var parsedString = SfParser.ParseItem(hugeString);
        Assert.Equal(hugeString, SfSerializer.Serialize(parsedString));
    }

    [Fact]
    public void JsonWebKeySetParse_ArbitraryStrings_OnlyDocumentedExceptions()
    {
        var rng = new Random(0x1500B001);
        for (var i = 0; i < Cases; i++)
        {
            var input = (i % 4) switch
            {
                0 => RandomString(rng, 0, 2048),
                1 => "{\"keys\":[" + RandomString(rng, 0, 200) + "]}",
                2 => "{\"keys\":[{\"kty\":\"" + RandomString(rng, 0, 20) + "\"}]}",
                _ => "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + RandomString(rng, 0, 60) + "\"}]}",
            };

            try
            {
                _ = JsonWebKeySet.Parse(input);
            }
            catch (JsonException)
            {
            }
            catch (FormatException)
            {
            }
            catch (ArgumentOutOfRangeException)
            {
            }
            catch (Exception ex)
            {
                Assert.Fail($"case {i} threw undocumented {ex.GetType().Name}: {ex.Message}; input {Describe(input)}");
            }
        }
    }

    [Fact]
    public void WebBotAuthAgentUrlsTryCreate_ArbitraryStrings_NeverThrows()
    {
        var fixedInputs = new string?[]
        {
            null,
            string.Empty,
            " ",
            "\t\n",
            "https://example.com",
            "HTTPS://Example.COM:443/a/./b/../c?b=2&a=%7e",
            "https://user:pass@example.com/agent",
            "https://example.com/agent#fragment",
            "https://example.com/%2e%2e/%2F%41?x=%7e",
            "http://example.com/agent",
            "https:///agent",
            "https://" + new string('a', 300) + ".example/path",
            "https://exa mple.com/path",
            "https://example.com/\u00e9\u4e2d",
            "https://[::1]/agent",
            "https://127.0.0.1/agent",
            "https://example.com:99999/x",
            "https://example.com/%",
            "https://example.com/%zz",
            "https://example.com/agent?x=%E2%9C%93",
        };

        foreach (var input in fixedInputs)
        {
            AssertAgentUrlInvariant(input);
        }

        Assert.False(WebBotAuthAgentUrls.TryCreate((Uri?)null, out var nullAgent, out var nullError));
        Assert.Null(nullAgent);
        Assert.False(string.IsNullOrWhiteSpace(nullError));

        var rng = new Random(0x0A6E1701);
        for (var i = 0; i < Cases; i++)
        {
            var input = (i % 4) switch
            {
                0 => RandomString(rng, 0, 512),
                1 => "https://" + RandomString(rng, 0, 256),
                2 => "https://example.com/" + RandomString(rng, 0, 256),
                _ => "https://example.com/path?q=" + RandomString(rng, 0, 256),
            };

            AssertAgentUrlInvariant(input);
        }
    }

    private static void AssertAgentUrlInvariant(string? input)
    {
        try
        {
            var ok = WebBotAuthAgentUrls.TryCreate(input, out var agent, out var error);
            if (ok)
            {
                Assert.NotNull(agent);
                Assert.True(agent!.FetchUri.IsAbsoluteUri, $"accepted input did not yield an absolute URI: {input}");
                Assert.Equal(Uri.UriSchemeHttps, agent.FetchUri.Scheme);
                Assert.Null(error);
            }
            else
            {
                Assert.Null(agent);
                Assert.False(string.IsNullOrWhiteSpace(error));
            }
        }
        catch (Exception ex)
        {
            Assert.Fail($"TryCreate threw {ex.GetType().Name}: {ex.Message} for input \"{input}\"");
        }
    }

    [Fact]
    public async Task Verifier_MalformedSignedHeaders_ReturnsInvalidNotThrows()
    {
        var resolver = new CountingResolver();
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);

        async Task AssertMalformedAsync(string signatureInput, string signature)
        {
            var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
            message.Headers.Set(WebBotAuthConstants.SignatureInputHeader, signatureInput);
            message.Headers.Set(WebBotAuthConstants.SignatureHeader, signature);
            var result = await verifier.VerifyAsync(message);
            Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
            Assert.Equal(WebBotAuthReasonCodes.MalformedHeaders, result.Signatures[0].Code);
        }

        var junk = new string('(', 32 * 1024);
        await AssertMalformedAsync(junk, "sig1=:AAAA:");
        await AssertMalformedAsync("sig1=(\"@authority\");created=1", "sig1=" + new string('A', 32 * 1024));
        await AssertMalformedAsync("sig1=(\"@authority\");created=1, sig1=(\"@authority\");created=2", "sig1=:AAAA:");
        await AssertMalformedAsync("sig1=42", "sig1=:AAAA:");
        await AssertMalformedAsync("sig1=(\"@authority\");created=1", "sig1=\"not-a-byte-sequence\"");
        await AssertMalformedAsync("sig1=(\"@authority\");created=1", "sig1=:AAAA:, sig1=:AAAA:");

        var missingInput = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
        missingInput.Headers.Set(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:");
        var missingInputResult = await verifier.VerifyAsync(missingInput);
        Assert.Equal(WebBotAuthOutcome.Invalid, missingInputResult.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.MalformedHeaders, missingInputResult.Signatures[0].Code);

        var unmatched = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
        unmatched.Headers.Set(WebBotAuthConstants.SignatureInputHeader, "sig1=(\"@authority\")");
        unmatched.Headers.Set(WebBotAuthConstants.SignatureHeader, "sig1=:AAAA:, extra=:AAAA:");
        var unmatchedResult = await verifier.VerifyAsync(unmatched);
        Assert.Equal(WebBotAuthOutcome.Invalid, unmatchedResult.Outcome);
        Assert.Contains(unmatchedResult.Signatures, item => item.Code == WebBotAuthReasonCodes.UnmatchedSignatureValue);

        Assert.Equal(0, resolver.Calls);
    }

    [Fact]
    public async Task Verifier_TooManySignatures_ReturnsInvalidBeforeResolvingKeys()
    {
        var resolver = new CountingResolver();
        var time = new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var options = new WebBotAuthVerificationOptions { MaxSignaturesPerMessage = 2 };
        var verifier = new WebBotAuthVerifier(options, resolver, timeProvider: time);

        const int labelCount = 3; // MaxSignaturesPerMessage + 1
        var inputs = string.Join(
            ", ",
            Enumerable.Range(0, labelCount).Select(index => $"sig{index}=(\"@authority\");created=1;expires=2;keyid=\"k\";tag=\"web-bot-auth\""));
        var signatures = string.Join(
            ", ",
            Enumerable.Range(0, labelCount).Select(index => $"sig{index}=:AAAA:"));

        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/"));
        message.Headers.Set(WebBotAuthConstants.SignatureInputHeader, inputs);
        message.Headers.Set(WebBotAuthConstants.SignatureHeader, signatures);

        var result = await verifier.VerifyAsync(message);
        Assert.Equal(WebBotAuthOutcome.Invalid, result.Outcome);
        var single = Assert.Single(result.Signatures);
        Assert.Equal(WebBotAuthReasonCodes.TooManySignatures, single.Code);
        Assert.Equal(0, resolver.Calls);
    }

    private sealed class CountingResolver : IWebBotAuthKeyResolver
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<WebBotAuthKeyResolution> ResolveAsync(Uri agentUrl, string keyId, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(WebBotAuthKeyResolution.NotFound());
        }
    }
}
