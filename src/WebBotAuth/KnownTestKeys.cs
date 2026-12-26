namespace WebBotAuth;

/// <summary>Well-known test and demonstration keys from RFC 9421 Appendix B.1 that must not be used in production.</summary>
public static class KnownTestKeys
{
    private static readonly JsonWebKey[] Keys =
    {
        new()
        {
            Kty = "OKP",
            Crv = "Ed25519",
            Kid = "test-key-ed25519",
            X = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
        },
        new()
        {
            Kty = "EC",
            Crv = "P-256",
            Kid = "test-key-ecc-p256",
            X = "qIVYZVLCrPZHGHjP17CTW0_-D9Lfw0EkjqF7xB4FivA",
            Y = "Mc4nN9LTDOBhfoUeg8Ye9WedFRhnZXZJA12Qp0zZ6F0",
        },
        new()
        {
            Kty = "RSA",
            Kid = "test-key-rsa-pss",
            E = "AQAB",
            N = "r4tmm3r20Wd_PbqvP1s2-QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct-Lh1GH45x28Rw3Ry53mm-oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHqgDsznjPFmTOtCEcN2Z1FpWgchwuYLPL-Wokqltd11nqqzi-bJ9cvSKADYdUAAN5WUtzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4aOT9v6d-nb4bnNkQVklLQ3fVAvJm-xdDOp9LCNCN48V2pnDOkFV6-U9nV5oyc6XI2w",
        },
        new()
        {
            Kty = "RSA",
            Kid = "test-key-rsa",
            E = "AQAB",
            N = "hAKYdtoeoy8zcAcR874L8cnZxKzAGwd7v36APp7Pv6Q2jdsPBRrwWEBnez6d0UDKDwGbc6nxfEXAy5mbhgajzrw3MOEt8uA5txSKobBpKDeBLOsdJKFqMGmXCQvEG7YemcxDTRPxAleIAgYYRjTSd_QBwVW9OwNFhekro3RtlinV0a75jfZgkne_YiktSvLG34lw2zqXBDTC5NHROUqGTlML4PlNZS5Ri2U4aCNx2rUPRcKIlE0PuKxI4T-HIaFpv8-rdV6eUgOrB2xeI1dSFFn_nnv5OoZJEIB-VmuKn3DCUcCZSFlQPSXSfBDiUGhwOw76WuSSsf1D4b_vLoJ10w",
        },
        new()
        {
            Kty = "oct",
            Kid = "test-shared-secret",
            K = "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ",
        },
    };

    private static readonly HashSet<string> Thumbprints = new(Keys.Select(key => key.ComputeThumbprint()), StringComparer.Ordinal);

    public static IReadOnlyList<JsonWebKey> TestKeys => Keys;

    public static IReadOnlyCollection<string> TestThumbprints => Thumbprints;

    public static bool IsKnownTestKey(JsonWebKey? key)
    {
        if (key is null)
        {
            return false;
        }

        try
        {
            return Thumbprints.Contains(key.ComputeThumbprint());
        }
        catch (Exception)
        {
            return false;
        }
    }
}
