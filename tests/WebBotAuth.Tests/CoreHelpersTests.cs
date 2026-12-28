using System.Text;
using WebBotAuth;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class CoreHelpersTests
{
    // RFC 7638 Section 3.1 example RSA public key.
    private const string Rfc7638N =
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    [Fact]
    public void JwkThumbprint_MatchesRfc7638Example()
    {
        var key = new JsonWebKey { Kty = "RSA", N = Rfc7638N, E = "AQAB" };
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", key.ComputeThumbprint());
    }

    [Fact]
    public void JwkThumbprint_IgnoresMetadataAndPrivateMembers()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var copy = JsonWebKey.Parse(key.ToJson(includePrivate: true));
        copy.Kid = "different";
        copy.Use = "enc";
        copy.Alg = "EdDSA";
        copy.Nbf = 1;
        copy.Exp = 2;
        Assert.Equal(key.ComputeThumbprint(), copy.ComputeThumbprint());
        Assert.Null(key.ToPublic().D);
        Assert.Equal(key.ComputeThumbprint(), key.ToPublic().ComputeThumbprint());
    }

    [Fact]
    public void Jwk_RoundTrip_HidesPrivateMaterialWhenRequested()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicJson = key.ToJson();
        Assert.DoesNotContain("\"d\"", publicJson, StringComparison.Ordinal);
        var parsedPublic = JsonWebKey.Parse(publicJson);
        Assert.False(parsedPublic.HasPrivateMaterial);
        Assert.Equal(key.ComputeThumbprint(), parsedPublic.ComputeThumbprint());

        var privateJson = key.ToJson(includePrivate: true);
        Assert.Contains("\"d\"", privateJson, StringComparison.Ordinal);
        var parsedPrivate = JsonWebKey.Parse(privateJson);
        Assert.Equal(key.D, parsedPrivate.D);

        var lastModified = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var wrapped = JsonWebKey.Parse($"{{ \"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": \"{key.X}\", \"kid\": \"k\", \"nbf\": 10, \"exp\": 20, \"custom\": true }}");
        Assert.Equal("k", wrapped.Kid);
        Assert.Equal(10, wrapped.Nbf);
        Assert.Equal(20, wrapped.Exp);
        _ = lastModified;
    }

    [Fact]
    public void JwkSet_ParsesAndSerializesWithoutPrivateMaterial()
    {
        var ed = WebBotAuthKeyGenerator.GenerateEd25519();
        var ec = WebBotAuthKeyGenerator.GenerateEc();
        var set = new JsonWebKeySet(new[] { ed.ToPublic(), ec.ToPublic() });
        var json = set.ToJson();
        Assert.DoesNotContain("\"d\"", json, StringComparison.Ordinal);

        var parsed = JsonWebKeySet.Parse(json);
        Assert.Equal(2, parsed.Keys.Count);
        Assert.Equal(ed.ComputeThumbprint(), parsed.Keys[0].ComputeThumbprint());
        Assert.Equal("P-256", parsed.Keys[1].Crv);

        // Private members in incoming JSON are ignored when serializing a public set.
        var parsedPrivate = JsonWebKeySet.Parse($"{{\"keys\":[{ed.ToJson(true)}]}}");
        Assert.True(parsedPrivate.Keys[0].HasPrivateMaterial);
        Assert.DoesNotContain("\"d\"", parsedPrivate.ToJson(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("{\"keys\":{}}")]
    [InlineData("{\"keys\":[1]}")]
    [InlineData("{\"keys\":[{\"kty\":\"RSA\"}]}")]
    [InlineData("{\"keys\":[{\"crv\":\"Ed25519\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"short\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-521\",\"x\":\"AA\",\"y\":\"AA\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"oct\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"oct\",\"k\":\"not base64url!\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":123}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\",\"nbf\":\"yesterday\"}]}")]
    public void JwkSet_RejectsInvalidShapes(string json)
    {
        Assert.ThrowsAny<Exception>(() => JsonWebKeySet.Parse(json));
    }

    [Fact]
    public void JwkSet_RejectsTooManyKeys()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519().ToJson();
        var json = "{\"keys\":[" + string.Join(",", Enumerable.Repeat(key, 4)) + "]}";
        var ex = Assert.Throws<FormatException>(() => JsonWebKeySet.Parse(json, maxKeys: 3));
        Assert.Contains("more than", ex.Message, StringComparison.Ordinal);
        Assert.Equal(4, JsonWebKeySet.Parse(json, maxKeys: 4).Keys.Count);
    }

    [Fact]
    public void JsonWebKey_ToPublic_RejectsSymmetricKeys()
    {
        var oct = new JsonWebKey { Kty = "oct", K = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
        Assert.Throws<InvalidOperationException>(() => oct.ToPublic());
    }

    [Fact]
    public void Base64Url_IsCanonicalAndStrict()
    {
        var bytes = new byte[] { 0, 1, 2, 250, 251, 252, 253, 254, 255 };
        var encoded = Base64Url.Encode(bytes);
        Assert.DoesNotContain("=", encoded, StringComparison.Ordinal);
        Assert.DoesNotContain("+", encoded, StringComparison.Ordinal);
        Assert.DoesNotContain("/", encoded, StringComparison.Ordinal);
        Assert.Equal(bytes, Base64Url.Decode(encoded));

        Assert.Throws<FormatException>(() => Base64Url.Decode("AB")); // non-zero trailing bits
        Assert.Throws<FormatException>(() => Base64Url.Decode("abcde")); // length % 4 == 1
        Assert.Throws<FormatException>(() => Base64Url.Decode("ab+/"));
        Assert.Throws<FormatException>(() => Base64Url.Decode("ab=="));
        Assert.Throws<FormatException>(() => Base64Url.Decode(null!));
    }

    [Fact]
    public void ContentDigest_ComputesRfc9421Vectors()
    {
        var requestBody = Encoding.UTF8.GetBytes("{\"hello\": \"world\"}");
        var responseBody = Encoding.UTF8.GetBytes("{\"message\": \"good dog\"}");
        Assert.Equal(
            "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
            ContentDigest.ComputeSha512(requestBody));
        Assert.Equal(
            "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:",
            ContentDigest.ComputeSha512(responseBody));
        Assert.Equal("sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:", ContentDigest.ComputeSha256(Encoding.UTF8.GetBytes("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\",\"use\":\"sig\"}]}")));
        Assert.Equal("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:", ContentDigest.ComputeSha256(ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void ContentDigest_Validation_FollowsRfc9530Rules()
    {
        var body = Encoding.UTF8.GetBytes("{\"hello\": \"world\"}");
        var sha512 = ContentDigest.ComputeSha512(body);
        var sha256 = ContentDigest.ComputeSha256(body);

        Assert.True(ContentDigest.TryValidate(sha512, body, out _));
        Assert.True(ContentDigest.TryValidate($"{sha256}, {sha512}", body, out _));
        Assert.True(ContentDigest.TryValidate($"md5=:AAAA:, {sha256}", body, out _)); // unknown algorithms are ignored when a recognized one matches
        Assert.False(ContentDigest.TryValidate("md5=:AAAA:", body, out var unknownError));
        Assert.Contains("recognized", unknownError, StringComparison.Ordinal);
        Assert.False(ContentDigest.TryValidate($"sha-256=:AAAA:, {sha256}", body, out _));
        Assert.False(ContentDigest.TryValidate($"sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:", body, out _));
        Assert.False(ContentDigest.TryValidate("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:;foo", body, out _));
        Assert.False(ContentDigest.TryValidate("sha-256=\"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\"", body, out _));
        Assert.False(ContentDigest.TryValidate("not a dictionary", body, out _));
        Assert.False(ContentDigest.TryValidate("", body, out _));

        var headers = new HttpHeaderCollection();
        Assert.False(ContentDigest.TryValidate(headers, body, out var missingError));
        Assert.Contains("missing", missingError, StringComparison.OrdinalIgnoreCase);
        headers.Set("Content-Digest", $"{sha256}, {sha512}");
        Assert.True(ContentDigest.TryValidate(headers, body, out _));
    }

    [Theory]
    [InlineData("https://example.com", "https://example.com/.well-known/http-message-signatures-directory", "https://example.com/.well-known/http-message-signatures-directory")]
    [InlineData("https://example.com?x=1", "https://example.com/.well-known/http-message-signatures-directory?x=1", "https://example.com/.well-known/http-message-signatures-directory")]
    [InlineData("https://example.com/", "https://example.com/.well-known/http-message-signatures-directory", "https://example.com/.well-known/http-message-signatures-directory")]
    [InlineData("HTTPS://Example.COM:443/a/./b/../c?b=2&a=%7e", "https://example.com/a/c?b=2&a=~", "https://example.com/a/c")]
    [InlineData("https://example.com:8443/path?x=%2f%41", "https://example.com:8443/path?x=%2FA", "https://example.com:8443/path")]
    [InlineData("https://example.com/a%20b/", "https://example.com/a%20b/", "https://example.com/a%20b/")]
    public void AgentUrls_Normalize(string input, string expectedFetch, string expectedIdentifier)
    {
        Assert.True(WebBotAuthAgentUrls.TryCreate(input, out var agent, out var error), error);
        Assert.NotNull(agent);
        Assert.Equal(expectedFetch, agent!.FetchUri.AbsoluteUri);
        Assert.Equal(expectedIdentifier, agent.Identifier);
    }

    [Theory]
    [InlineData("http://example.com/agent")]
    [InlineData("ftp://example.com/agent")]
    [InlineData("https://user@example.com/agent")]
    [InlineData("https://user:pass@example.com/agent")]
    [InlineData("https://example.com/agent#fragment")]
    [InlineData("https:///agent")]
    [InlineData("/relative/agent")]
    [InlineData("not a url")]
    [InlineData("")]
    [InlineData(null)]
    public void AgentUrls_RejectUnsupportedForms(string? input)
    {
        Assert.False(WebBotAuthAgentUrls.TryCreate(input, out var agent, out var error));
        Assert.Null(agent);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void AgentUrls_DetectWellKnownPath()
    {
        Assert.True(WebBotAuthAgentUrls.TryCreate("https://example.com/.well-known/http-message-signatures-directory", out var wellKnown, out _));
        Assert.True(wellKnown!.IsWellKnown);
        Assert.True(WebBotAuthAgentUrls.TryCreate("https://example.com/.well-known/http-message-signatures-directory?q=1", out var query, out _));
        Assert.True(query!.IsWellKnown);
        Assert.True(WebBotAuthAgentUrls.TryCreate("https://example.com/.well-known/http-message-signatures-directory/", out var trailing, out _));
        Assert.False(trailing!.IsWellKnown);
        Assert.True(WebBotAuthAgentUrls.TryCreate("https://example.com/directory", out var normal, out _));
        Assert.False(normal!.IsWellKnown);
        Assert.True(WebBotAuthAgentUrls.TryCreate("https://example.com", out var origin, out _));
        Assert.True(origin!.IsWellKnown);
        Assert.Equal("https://example.com/.well-known/http-message-signatures-directory", origin.Identifier);
        Assert.Equal("https://example.com/.well-known/http-message-signatures-directory", origin.FetchUri.AbsoluteUri);
    }

    [Fact]
    public void HeaderCollection_IsCaseInsensitiveAndPreservesRepeatedValues()
    {
        var headers = new HttpHeaderCollection();
        headers.Add("X-Test", "one");
        headers.Add("x-test", "two");
        headers.Set("Content-Type", "text/plain");
        Assert.True(headers.TryGetValues("X-TEST", out var values));
        Assert.Equal(new[] { "one", "two" }, values);
        Assert.Equal(new[] { "X-Test", "Content-Type" }, headers.Names);
        Assert.True(headers.Remove("x-test"));
        Assert.False(headers.Contains("X-Test"));
        Assert.True(headers.Contains("content-type"));
        Assert.Throws<ArgumentException>(() => headers.Add("bad name", "x"));
    }

    [Fact]
    public void StructuredFields_ParseAndRoundTripComplexValues()
    {
        var headers = new HttpHeaderCollection();
        headers.Set("Signature-Input", "sig1=(\"@authority\" \"@query-param\";name=\"a b\" \"x-custom\";sf);created=1;expires=2;keyid=\"k\";tag=\"web-bot-auth\"");
        var inputs = HttpSignatureFields.ParseSignatureInputs(headers);
        var input = Assert.Single(inputs);
        Assert.Equal("sig1", input.Label);
        Assert.Equal(3, input.CoveredComponents.Count);
        Assert.Equal("a b", input.CoveredComponents[1].Parameters["name"]);
        Assert.Equal(1L, input.Parameters["created"]);
        Assert.Equal(
            "(\"@authority\" \"@query-param\";name=\"a b\" \"x-custom\";sf);created=1;expires=2;keyid=\"k\";tag=\"web-bot-auth\"",
            input.SerializedValue);

        Assert.Throws<FormatException>(() => SfParser.ParseDictionary("sig1=(;"));
        Assert.Throws<FormatException>(() => SfParser.ParseDictionary("a=1, a=2", rejectDuplicateKeys: true));
        Assert.Equal("a=1, b=2", SfParser.ReserializeAny(" a=1 ,b=2 "));
        Assert.Equal("a=2", SfParser.ReserializeAny(" a=1 ,a=2 "));
        Assert.Single(SfParser.ParseDictionary("a=1, a=2"));
    }
}
