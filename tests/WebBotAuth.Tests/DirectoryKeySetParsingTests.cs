using System.Text;
using System.Text.Json;
using WebBotAuth;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class DirectoryKeySetParsingTests
{
    private static readonly string Ed25519Json = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic().ToJson();
    private const string P521X = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string P384X = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    [Fact]
    public void ParseForDirectory_SkipsUnknownKtyAndKeepsValidEd25519()
    {
        var json = Directory(
            Ed25519Json,
            "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"kid\":\"ml-dsa-1\",\"pub\":\"AAAA\"}");

        var set = JsonWebKeySet.ParseForDirectory(json, 100, out var skipped);

        Assert.Equal(1, skipped);
        var key = Assert.Single(set.Keys);
        Assert.Equal("OKP", key.Kty);
        Assert.Equal("Ed25519", key.Crv);
    }

    [Theory]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-521\",\"kid\":\"p521\",\"x\":\"" + P521X + "\",\"y\":\"" + P521X + "\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"X25519\",\"kid\":\"x25519\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}")]
    public void ParseForDirectory_SkipsUnsupportedCurvesWithValidStructure(string unsupportedEntry)
    {
        var json = Directory(Ed25519Json, unsupportedEntry);

        var set = JsonWebKeySet.ParseForDirectory(json, 100, out var skipped);

        Assert.Equal(1, skipped);
        Assert.Single(set.Keys);
    }

    [Theory]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-521\",\"y\":\"" + P521X + "\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-521\",\"x\":\"" + P521X + "\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-521\",\"x\":\"not-base64!\",\"y\":\"" + P521X + "\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-521\",\"x\":\"" + P521X + "\",\"y\":\"" + P521X + "\",\"d\":\"not-base64!\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"X25519\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"not-base64!\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\",\"d\":\"not-base64!\"}")]
    public void ParseForDirectory_FailsWhenUnsupportedCurveEntryIsStructurallyInvalid(string unsupportedEntry)
    {
        var json = Directory(Ed25519Json, unsupportedEntry);

        Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory(json, 100, out _));
    }

    [Theory]
    [InlineData("{\"kty\":\"EC\",\"x\":\"" + P384X + "\",\"y\":\"" + P384X + "\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"\",\"x\":\"" + P384X + "\",\"y\":\"" + P384X + "\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":5,\"x\":\"" + P384X + "\",\"y\":\"" + P384X + "\"}")]
    [InlineData("{\"kty\":\"OKP\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":5,\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}")]
    public void ParseForDirectory_FailsWhenKnownKeyTypeHasMissingEmptyOrNonStringCrv(string entry)
    {
        var json = Directory(Ed25519Json, entry);

        Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory(json, 100, out _));
    }

    [Fact]
    public void ParseForDirectory_SkipsNonSigningUse()
    {
        var encryptionKey = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        encryptionKey.Use = "enc";
        var signingKey = WebBotAuthKeyGenerator.GenerateEd25519().ToPublic();
        signingKey.Use = "sig";
        var json = Directory(encryptionKey.ToJson(), signingKey.ToJson());

        var set = JsonWebKeySet.ParseForDirectory(json, 100, out var skipped);

        Assert.Equal(1, skipped);
        var key = Assert.Single(set.Keys);
        Assert.Equal("sig", key.Use);
    }

    [Fact]
    public void ParseForDirectory_RejectsOctAloneAndBesideValidKey()
    {
        const string oct = "{\"kty\":\"oct\",\"kid\":\"symmetric\",\"k\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}";

        var alone = Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory(Directory(oct), 100, out _));
        Assert.Contains("symmetric", alone.Message, StringComparison.OrdinalIgnoreCase);
        var beside = Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory(Directory(Ed25519Json, oct), 100, out _));
        Assert.Contains("symmetric", beside.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"not-base64!\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AA\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\"}")]
    [InlineData("{\"kty\":\"RSA\",\"n\":\"not-base64!\",\"e\":\"AQAB\"}")]
    [InlineData("{\"kty\":\"RSA\",\"n\":\"AQAB\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + P384X + "\",\"y\":\"" + P384X + "\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + P384X + "\"}")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"" + P384X + "\",\"y\":\"not-base64!\"}")]
    public void ParseForDirectory_FailsForMalformedKnownKeyTypes(string malformedEntry)
    {
        var json = Directory(Ed25519Json, malformedEntry);

        Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory(json, 100, out _));
    }

    [Theory]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":5,\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"nbf\":\"2026-01-01\"}")]
    [InlineData("{\"kty\":\"OKP\",\"x\":123}")]
    [InlineData("{\"kty\":\"AKP\",\"kid\":5}")]
    [InlineData("{\"kty\":5}")]
    [InlineData("{\"kty\":\"\"}")]
    [InlineData("[]")]
    [InlineData("\"not-an-object\"")]
    public void ParseForDirectory_FailsForWrongMemberTypesMissingKtyAndNonObjectEntries(string entry)
    {
        var json = Directory(Ed25519Json, entry);

        Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory(json, 100, out _));
    }

    [Fact]
    public void ParseForDirectory_MaxKeysCountsSkippedEntries()
    {
        const string unknown = "{\"kty\":\"AKP\",\"kid\":\"ml-dsa-1\",\"pub\":\"AAAA\"}";
        var json = Directory(Ed25519Json, unknown);

        var error = Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory(json, 1, out _));
        Assert.Contains("1", error.Message, StringComparison.Ordinal);

        var set = JsonWebKeySet.ParseForDirectory(json, 2, out var skipped);
        Assert.Equal(1, skipped);
        Assert.Single(set.Keys);
        Assert.Throws<ArgumentOutOfRangeException>(() => JsonWebKeySet.ParseForDirectory(json, 0, out _));
        Assert.Throws<ArgumentNullException>(() => JsonWebKeySet.ParseForDirectory(null!, 100, out _));
    }

    [Theory]
    [InlineData("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-521\",\"x\":\"" + P521X + "\",\"y\":\"" + P521X + "\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"oct\",\"k\":\"not-base64url!\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"AKP\",\"kid\":\"ml-dsa-1\",\"pub\":\"AAAA\"}]}")]
    [InlineData("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"not-base64!\"}]}")]
    public void PublicParse_RemainsStrictForUnsupportedAndMalformedEntries(string json)
    {
        Assert.Throws<FormatException>(() => JsonWebKeySet.Parse(json));
    }

    [Fact]
    public void PublicParse_StillAcceptsValidKeysAndEnforcesRawMaxKeys()
    {
        var json = Directory(Ed25519Json, Ed25519Json);

        Assert.Equal(2, JsonWebKeySet.Parse(json, maxKeys: 2).Keys.Count);
        Assert.Throws<FormatException>(() => JsonWebKeySet.Parse(json, maxKeys: 1));
    }

    [Fact]
    public void ParseForDirectory_RejectsInvalidDirectoryEnvelope()
    {
        Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory("{\"nope\":[]}", 100, out _));
        Assert.Throws<FormatException>(() => JsonWebKeySet.ParseForDirectory("{\"keys\":{}}", 100, out _));
        Assert.ThrowsAny<JsonException>(() => JsonWebKeySet.ParseForDirectory("{not json", 100, out _));
    }

    private static string Directory(params string[] entries)
    {
        var builder = new StringBuilder("{\"keys\":[");
        for (var i = 0; i < entries.Length; i++)
        {
            if (i > 0)
            {
                builder.Append(',');
            }

            builder.Append(entries[i]);
        }

        builder.Append("]}");
        return builder.ToString();
    }
}
