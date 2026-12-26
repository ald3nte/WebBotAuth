using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace WebBotAuth;

/// <summary>Signing and verification primitives for RFC 9421 HTTP Message Signature algorithms.</summary>
public static class HttpSignatureCrypto
{
    public static byte[] Sign(HttpSignatureMessage message, SignatureInput input, JsonWebKey key, HttpSignatureAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(input);
        return SignSignatureBase(HttpSignatureBase.Create(message, input), key, algorithm);
    }

    public static bool Verify(
        HttpSignatureMessage message,
        SignatureInput input,
        JsonWebKey key,
        HttpSignatureAlgorithm algorithm,
        ReadOnlySpan<byte> signature)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(input);
        string signatureBase;
        try
        {
            signatureBase = HttpSignatureBase.Create(message, input);
        }
        catch (SignatureBaseException)
        {
            return false;
        }

        return VerifySignatureBase(signatureBase, key, algorithm, signature);
    }

    public static byte[] SignSignatureBase(string signatureBase, JsonWebKey key, HttpSignatureAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(signatureBase);
        ArgumentNullException.ThrowIfNull(key);
        if (!IsCompatible(key, algorithm))
        {
            throw new InvalidOperationException($"The {key.Kty} key is not compatible with algorithm '{HttpSignatureAlgorithms.GetName(algorithm)}'.");
        }

        var data = Encoding.ASCII.GetBytes(signatureBase);
        switch (algorithm)
        {
            case HttpSignatureAlgorithm.RsaPssSha512:
            {
                using var rsa = RSA.Create();
                rsa.ImportParameters(ToRsaParameters(key, includePrivate: true));
                return rsa.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pss);
            }

            case HttpSignatureAlgorithm.RsaV15Sha256:
            {
                using var rsa = RSA.Create();
                rsa.ImportParameters(ToRsaParameters(key, includePrivate: true));
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            case HttpSignatureAlgorithm.EcdsaP256Sha256:
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportParameters(ToEcParameters(key, includePrivate: true));
                return ecdsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            case HttpSignatureAlgorithm.EcdsaP384Sha384:
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportParameters(ToEcParameters(key, includePrivate: true));
                return ecdsa.SignData(data, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            case HttpSignatureAlgorithm.Ed25519:
            {
                if (string.IsNullOrEmpty(key.D))
                {
                    throw new CryptographicException("An Ed25519 private key is required for signing.");
                }

                var privateKey = new Ed25519PrivateKeyParameters(Base64Url.Decode(key.D), 0);
                var signer = new Ed25519Signer();
                signer.Init(true, privateKey);
                signer.BlockUpdate(data, 0, data.Length);
                return signer.GenerateSignature();
            }

            case HttpSignatureAlgorithm.HmacSha256:
            {
                if (string.IsNullOrEmpty(key.K))
                {
                    throw new CryptographicException("A symmetric JWK ('oct') is required for HMAC signing.");
                }

                return HMACSHA256.HashData(Base64Url.Decode(key.K), data);
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm));
        }
    }

    public static bool VerifySignatureBase(string signatureBase, JsonWebKey key, HttpSignatureAlgorithm algorithm, ReadOnlySpan<byte> signature)
    {
        ArgumentNullException.ThrowIfNull(signatureBase);
        if (key is null || !IsCompatible(key, algorithm))
        {
            return false;
        }

        try
        {
            var data = Encoding.ASCII.GetBytes(signatureBase);
            switch (algorithm)
            {
                case HttpSignatureAlgorithm.RsaPssSha512:
                {
                    using var rsa = RSA.Create();
                    rsa.ImportParameters(ToRsaParameters(key, includePrivate: false));
                    return rsa.VerifyData(data, signature.ToArray(), HashAlgorithmName.SHA512, RSASignaturePadding.Pss);
                }

                case HttpSignatureAlgorithm.RsaV15Sha256:
                {
                    using var rsa = RSA.Create();
                    rsa.ImportParameters(ToRsaParameters(key, includePrivate: false));
                    return rsa.VerifyData(data, signature.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }

                case HttpSignatureAlgorithm.EcdsaP256Sha256:
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportParameters(ToEcParameters(key, includePrivate: false));
                    return ecdsa.VerifyData(data, signature.ToArray(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                }

                case HttpSignatureAlgorithm.EcdsaP384Sha384:
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportParameters(ToEcParameters(key, includePrivate: false));
                    return ecdsa.VerifyData(data, signature.ToArray(), HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                }

                case HttpSignatureAlgorithm.Ed25519:
                {
                    if (signature.Length != 64 || string.IsNullOrEmpty(key.X))
                    {
                        return false;
                    }

                    var publicKey = new Ed25519PublicKeyParameters(Base64Url.Decode(key.X), 0);
                    var verifier = new Ed25519Signer();
                    verifier.Init(false, publicKey);
                    verifier.BlockUpdate(data, 0, data.Length);
                    return verifier.VerifySignature(signature.ToArray());
                }

                case HttpSignatureAlgorithm.HmacSha256:
                {
                    if (string.IsNullOrEmpty(key.K))
                    {
                        return false;
                    }

                    var expected = HMACSHA256.HashData(Base64Url.Decode(key.K), data);
                    return expected.Length == signature.Length && CryptographicOperations.FixedTimeEquals(expected, signature);
                }

                default:
                    return false;
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Resolves the algorithm from the explicit alg parameter, JWK alg member, key type or caller fallback.</summary>
    public static bool TryResolveAlgorithm(
        string? explicitAlgorithm,
        JsonWebKey key,
        HttpSignatureAlgorithm? fallback,
        out HttpSignatureAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (explicitAlgorithm is not null)
        {
            return HttpSignatureAlgorithms.TryParseName(explicitAlgorithm, out algorithm);
        }

        if (!string.IsNullOrEmpty(key.Alg) && HttpSignatureAlgorithms.TryParseName(key.Alg, out algorithm))
        {
            return true;
        }

        switch (key.Kty)
        {
            case "OKP" when key.Crv == "Ed25519":
                algorithm = HttpSignatureAlgorithm.Ed25519;
                return true;
            case "EC" when key.Crv == "P-256":
                algorithm = HttpSignatureAlgorithm.EcdsaP256Sha256;
                return true;
            case "EC" when key.Crv == "P-384":
                algorithm = HttpSignatureAlgorithm.EcdsaP384Sha384;
                return true;
            case "oct":
                algorithm = HttpSignatureAlgorithm.HmacSha256;
                return true;
            case "RSA" when fallback.HasValue:
                algorithm = fallback.Value;
                return true;
            default:
                algorithm = default;
                return false;
        }
    }

    public static bool IsCompatible(JsonWebKey key, HttpSignatureAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(key);
        return algorithm switch
        {
            HttpSignatureAlgorithm.RsaPssSha512 or HttpSignatureAlgorithm.RsaV15Sha256 => key.Kty == "RSA",
            HttpSignatureAlgorithm.EcdsaP256Sha256 => key.Kty == "EC" && key.Crv == "P-256",
            HttpSignatureAlgorithm.EcdsaP384Sha384 => key.Kty == "EC" && key.Crv == "P-384",
            HttpSignatureAlgorithm.Ed25519 => key.Kty == "OKP" && key.Crv == "Ed25519",
            HttpSignatureAlgorithm.HmacSha256 => key.Kty == "oct",
            _ => false,
        };
    }

    private static RSAParameters ToRsaParameters(JsonWebKey key, bool includePrivate)
    {
        var parameters = new RSAParameters
        {
            Modulus = Base64Url.Decode(key.N ?? throw new CryptographicException("RSA JWK is missing 'n'.")),
            Exponent = Base64Url.Decode(key.E ?? throw new CryptographicException("RSA JWK is missing 'e'.")),
        };

        if (includePrivate && !string.IsNullOrEmpty(key.D))
        {
            parameters.D = Base64Url.Decode(key.D);
            if (!string.IsNullOrEmpty(key.P))
            {
                parameters.P = Base64Url.Decode(key.P);
            }

            if (!string.IsNullOrEmpty(key.Q))
            {
                parameters.Q = Base64Url.Decode(key.Q);
            }

            if (!string.IsNullOrEmpty(key.Dp))
            {
                parameters.DP = Base64Url.Decode(key.Dp);
            }

            if (!string.IsNullOrEmpty(key.Dq))
            {
                parameters.DQ = Base64Url.Decode(key.Dq);
            }

            if (!string.IsNullOrEmpty(key.Qi))
            {
                parameters.InverseQ = Base64Url.Decode(key.Qi);
            }
        }

        return parameters;
    }

    private static ECParameters ToEcParameters(JsonWebKey key, bool includePrivate)
    {
        if (string.IsNullOrEmpty(key.X) || string.IsNullOrEmpty(key.Y))
        {
            throw new CryptographicException("EC JWK is missing 'x' or 'y'.");
        }

        var parameters = new ECParameters
        {
            Curve = key.Crv == "P-256" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
            Q = new ECPoint
            {
                X = Base64Url.Decode(key.X),
                Y = Base64Url.Decode(key.Y),
            },
        };

        if (includePrivate)
        {
            if (string.IsNullOrEmpty(key.D))
            {
                throw new CryptographicException("An EC private key is required for signing.");
            }

            parameters.D = Base64Url.Decode(key.D);
        }

        return parameters;
    }
}
