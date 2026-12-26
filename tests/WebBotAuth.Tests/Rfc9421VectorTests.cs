using WebBotAuth;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class Rfc9421VectorTests
{
    private const string B21Base =
        "\"@signature-params\": ();created=1618884473;keyid=\"test-key-rsa-pss\";nonce=\"b3k2pp5k7z-50gnwp.yemd\"";

    private const string B22Base =
        "\"@authority\": example.com\n" +
        "\"content-digest\": sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\n" +
        "\"@query-param\";name=\"Pet\": dog\n" +
        "\"@signature-params\": (\"@authority\" \"content-digest\" \"@query-param\";name=\"Pet\");created=1618884473;keyid=\"test-key-rsa-pss\";tag=\"header-example\"";

    private const string B23Base =
        "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n" +
        "\"@method\": POST\n" +
        "\"@path\": /foo\n" +
        "\"@query\": ?param=Value&Pet=dog\n" +
        "\"@authority\": example.com\n" +
        "\"content-type\": application/json\n" +
        "\"content-digest\": sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\n" +
        "\"content-length\": 18\n" +
        "\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@query\" \"@authority\" \"content-type\" \"content-digest\" \"content-length\");created=1618884473;keyid=\"test-key-rsa-pss\"";

    private const string B24Base =
        "\"@status\": 200\n" +
        "\"content-type\": application/json\n" +
        "\"content-digest\": sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:\n" +
        "\"content-length\": 23\n" +
        "\"@signature-params\": (\"@status\" \"content-type\" \"content-digest\" \"content-length\");created=1618884473;keyid=\"test-key-ecc-p256\"";

    private const string B25Base =
        "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n" +
        "\"@authority\": example.com\n" +
        "\"content-type\": application/json\n" +
        "\"@signature-params\": (\"date\" \"@authority\" \"content-type\");created=1618884473;keyid=\"test-shared-secret\"";

    private const string B26Base =
        "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n" +
        "\"@method\": POST\n" +
        "\"@path\": /foo\n" +
        "\"@authority\": example.com\n" +
        "\"content-type\": application/json\n" +
        "\"content-length\": 18\n" +
        "\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"";

    [Fact]
    public void B21_MinimalRsaPssSignature_Verifies()
    {
        VerifyRequest(
            "sig-b21=();created=1618884473;keyid=\"test-key-rsa-pss\";nonce=\"b3k2pp5k7z-50gnwp.yemd\"",
            "sig-b21=:d2pmTvmbncD3xQm8E9ZV2828BjQWGgiwAaw5bAkgibUopemLJcWDy/lkbbHAve4cRAtx31Iq786U7it++wgGxbtRxf8Udx7zFZsckzXaJMkA7ChG52eSkFxykJeNqsrWH5S+oxNFlD4dzVuwe8DhTSja8xxbR/Z2cOGdCbzR72rgFWhzx2VjBqJzsPLMIQKhO4DGezXehhWwE56YCE+O6c0mKZsfxVrogUvA4HELjVKWmAvtl6UnCh8jYzuVG5WSb/QEVPnP5TmcAnLH1g+s++v6d4s8m0gCw1fV5/SITLq9mhho8K3+7EPYTU8IU1bLhdxO5Nyt8C8ssinQ98Xw9Q==:",
            B21Base,
            "test-key-rsa-pss",
            HttpSignatureAlgorithm.RsaPssSha512,
            signatureCount: 0);
    }

    [Fact]
    public void B22_SelectiveCoveredComponents_Verifies()
    {
        VerifyRequest(
            "sig-b22=(\"@authority\" \"content-digest\" \"@query-param\";name=\"Pet\");created=1618884473;keyid=\"test-key-rsa-pss\";tag=\"header-example\"",
            "sig-b22=:LjbtqUbfmvjj5C5kr1Ugj4PmLYvx9wVjZvD9GsTT4F7GrcQEdJzgI9qHxICagShLRiLMlAJjtq6N4CDfKtjvuJyE5qH7KT8UCMkSowOB4+ECxCmT8rtAmj/0PIXxi0A0nxKyB09RNrCQibbUjsLS/2YyFYXEu4TRJQzRw1rLEuEfY17SARYhpTlaqwZVtR8NV7+4UKkjqpcAoFqWFQh62s7Cl+H2fjBSpqfZUJcsIk4N6wiKYd4je2U/lankenQ99PZfB4jY3I5rSV2DSBVkSFsURIjYErOs0tFTQosMTAoxk//0RoKUqiYY8Bh0aaUEb0rQl3/XaVe4bXTugEjHSw==:",
            B22Base,
            "test-key-rsa-pss",
            HttpSignatureAlgorithm.RsaPssSha512,
            signatureCount: 3);
    }

    [Fact]
    public void B23_FullCoverageRsaPss_Verifies()
    {
        VerifyRequest(
            "sig-b23=(\"date\" \"@method\" \"@path\" \"@query\" \"@authority\" \"content-type\" \"content-digest\" \"content-length\");created=1618884473;keyid=\"test-key-rsa-pss\"",
            "sig-b23=:bbN8oArOxYoyylQQUU6QYwrTuaxLwjAC9fbY2F6SVWvh0yBiMIRGOnMYwZ/5MR6fb0Kh1rIRASVxFkeGt683+qRpRRU5p2voTp768ZrCUb38K0fUxN0O0iC59DzYx8DFll5GmydPxSmme9v6ULbMFkl+V5B1TP/yPViV7KsLNmvKiLJH1pFkh/aYA2HXXZzNBXmIkoQoLd7YfW91kE9o/CCoC1xMy7JA1ipwvKvfrs65ldmlu9bpG6A9BmzhuzF8Eim5f8ui9eH8LZH896+QIF61ka39VBrohr9iyMUJpvRX2Zbhl5ZJzSRxpJyoEZAFL2FUo5fTIztsDZKEgM4cUA==:",
            B23Base,
            "test-key-rsa-pss",
            HttpSignatureAlgorithm.RsaPssSha512,
            signatureCount: 8);
    }

    [Fact]
    public void B24_ResponseEcdsaP256_Verifies()
    {
        var message = TestKeys.CreateTestResponse();
        TestKeys.AddSignature(
            message,
            "sig-b24=(\"@status\" \"content-type\" \"content-digest\" \"content-length\");created=1618884473;keyid=\"test-key-ecc-p256\"",
            "sig-b24=:wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==:");
        AssertBaseAndSignature(message, "sig-b24", B24Base, "test-key-ecc-p256", HttpSignatureAlgorithm.EcdsaP256Sha256, 4);
    }

    [Fact]
    public void B25_RequestHmac_VerifiesInCore()
    {
        VerifyRequest(
            "sig-b25=(\"date\" \"@authority\" \"content-type\");created=1618884473;keyid=\"test-shared-secret\"",
            "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:",
            B25Base,
            "test-shared-secret",
            HttpSignatureAlgorithm.HmacSha256,
            signatureCount: 3);
    }

    [Fact]
    public void B26_RequestEd25519_Verifies()
    {
        VerifyRequest(
            "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"",
            "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
            B26Base,
            "test-key-ed25519",
            HttpSignatureAlgorithm.Ed25519,
            signatureCount: 6);
    }

    [Fact]
    public void KnownTestKeyThumbprints_MatchDraftVectors()
    {
        var rsaPss = TestKeys.RfcKey("test-key-rsa-pss");
        var ed25519 = TestKeys.RfcKey("test-key-ed25519");
        Assert.Equal("oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA", rsaPss.ComputeThumbprint());
        Assert.Equal("poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U", ed25519.ComputeThumbprint());
        Assert.True(KnownTestKeys.IsKnownTestKey(rsaPss));
        Assert.True(KnownTestKeys.IsKnownTestKey(ed25519));
        Assert.True(KnownTestKeys.IsKnownTestKey(TestKeys.RfcKey("test-key-ecc-p256")));
        Assert.True(KnownTestKeys.IsKnownTestKey(TestKeys.RfcKey("test-shared-secret")));
    }

    [Fact]
    public void RfcVectors_TamperedBaseOrWrongKey_Fail()
    {
        var message = TestKeys.CreateTestRequest();
        TestKeys.AddSignature(
            message,
            "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"",
            "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:");
        var input = HttpSignatureFields.ParseSignatureInputs(message.Headers).Single();
        var signature = HttpSignatureFields.ParseSignatures(message.Headers).Single();

        var otherBase = B26Base.Replace("POST", "GET", StringComparison.Ordinal);
        Assert.False(HttpSignatureCrypto.VerifySignatureBase(otherBase, TestKeys.RfcKey("test-key-ed25519"), HttpSignatureAlgorithm.Ed25519, signature.Value));
        Assert.False(HttpSignatureCrypto.VerifySignatureBase(B26Base, TestKeys.RfcKey("test-key-ed25519"), HttpSignatureAlgorithm.EcdsaP256Sha256, signature.Value));
        Assert.False(HttpSignatureCrypto.VerifySignatureBase(B26Base, TestKeys.RfcKey("test-key-ed25519"), HttpSignatureAlgorithm.Ed25519, signature.Value.Concat(new byte[] { 0 }).ToArray()));
        Assert.True(HttpSignatureCrypto.Verify(message, input, TestKeys.RfcKey("test-key-ed25519"), HttpSignatureAlgorithm.Ed25519, signature.Value));
    }

    private static void VerifyRequest(
        string signatureInput,
        string signature,
        string expectedBase,
        string kid,
        HttpSignatureAlgorithm algorithm,
        int signatureCount)
    {
        var message = TestKeys.CreateTestRequest();
        TestKeys.AddSignature(message, signatureInput, signature);
        var label = signatureInput[..signatureInput.IndexOf('=')];
        AssertBaseAndSignature(message, label, expectedBase, kid, algorithm, signatureCount);
    }

    private static void AssertBaseAndSignature(
        HttpSignatureMessage message,
        string label,
        string expectedBase,
        string kid,
        HttpSignatureAlgorithm algorithm,
        int signatureCount)
    {
        var inputs = HttpSignatureFields.ParseSignatureInputs(message.Headers);
        var input = inputs.Single(entry => entry.Label == label);
        Assert.Equal(signatureCount, input.CoveredComponents.Count);
        var signature = HttpSignatureFields.ParseSignatures(message.Headers).Single(entry => entry.Label == label);

        var actualBase = HttpSignatureBase.Create(message, input);
        Assert.Equal(expectedBase, actualBase);
        Assert.EndsWith("\"@signature-params\": " + input.SerializedValue, actualBase, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", actualBase, StringComparison.Ordinal);
        Assert.DoesNotContain("\n\n", actualBase, StringComparison.Ordinal);
        Assert.False(actualBase.EndsWith('\n'));

        var key = TestKeys.RfcKey(kid);
        Assert.True(HttpSignatureCrypto.Verify(message, input, key, algorithm, signature.Value));
        Assert.False(HttpSignatureCrypto.Verify(message, input, key, algorithm, signature.Value.Concat(new byte[] { 1 }).ToArray()));
    }
}
