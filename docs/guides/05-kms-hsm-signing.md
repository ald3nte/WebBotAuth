# 05 — KMS/HSM signing

For production bots, keep the private key in a vault or HSM. `IWebBotAuthAsyncSigner` signs the RFC 9421 signature base without exporting private key material into a JWK.

## 1. Interface

```csharp
public interface IWebBotAuthAsyncSigner
{
    HttpSignatureAlgorithm Algorithm { get; }
    string? KeyId { get; }              // optional; if set, must equal PublicKey.ComputeThumbprint()
    JsonWebKey PublicKey { get; }       // public JWK only (no D, P, Q, K)
    ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default);
}
```

`SignAsync` receives the **UTF-8 bytes of the RFC 9421 signature base** and must return the raw signature bytes expected by the algorithm:

| Algorithm | Hash/signature format |
| --- | --- |
| `ecdsa-p256-sha256` | ECDSA P-256 over SHA-256; signature in **IEEE P1363** fixed-width `r \|\| s` (32 + 32 bytes), not ASN.1 DER |
| `ecdsa-p384-sha384` | ECDSA P-384 over SHA-384; P1363 `r \|\| s` (48 + 48 bytes) |
| `rsa-pss-sha512` | RSASSA-PSS with SHA-512 and salt length 64 |
| `rsa-v1_5-sha256` | RSASSA-PKCS1-v1_5 with SHA-256 |
| `ed25519` | Pure Ed25519 over the raw bytes |

The signature base is already built; do **not** canonicalize or hash it again before passing it to an HSM that hashes internally.

## 2. Use an async signer

```csharp
var signer = new MyKmsSigner(...);

var signed = await WebBotAuthSigner.SignRequestAsync(message, signer);

// or with the HttpClient handler:
using var handler = new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
{
    Signer = signer,
    SignatureAgent = new Uri("https://bot.example/.well-known/http-message-signatures-directory"),
});
```

The signer's `PublicKey` must match the key used inside the KMS. If `Signer.KeyId` or `Signing.KeyId` is set, it must equal `PublicKey.ComputeThumbprint()`; the library throws otherwise.

## 3. Local simulator (works without a cloud account)

This uses `ECDsa` as a stand-in for an HSM. It shows the exact shape of a signer, including P1363 conversion rules (`.NET`'s `SignData` with `DSASignatureFormat.IeeeP1363FixedFieldConcatenation` returns P1363):

```csharp
using System.Security.Cryptography;
using WebBotAuth;

public sealed class LocalP256Signer : IWebBotAuthAsyncSigner
{
    private readonly ECDsa _key;
    private readonly JsonWebKey _publicKey;

    public LocalP256Signer()
    {
        _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = _key.ExportParameters(includePrivateParameters: false);
        _publicKey = new JsonWebKey
        {
            Kty = "EC",
            Crv = "P-256",
            X = ToBase64Url(p.Q.X!),
            Y = ToBase64Url(p.Q.Y!),
            Use = "sig",
        };
        _publicKey.Kid = _publicKey.ComputeThumbprint();
    }

    private static string ToBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public HttpSignatureAlgorithm Algorithm => HttpSignatureAlgorithm.EcdsaP256Sha256;
    public string? KeyId => _publicKey.Kid;
    public JsonWebKey PublicKey => _publicKey;

    public ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var signature = _key.SignData(signatureBaseUtf8.Span, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return ValueTask.FromResult(signature);
    }
}
```

Test it with an in-memory resolver, just like `EnterpriseFeaturesTests` in this repository:

```csharp
var signer = new LocalP256Signer();
var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, signer.PublicKey);
var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver);
var result = await verifier.VerifyAsync(message);
```

## 4. Azure Key Vault — implementation notes

This outline uses the Azure Key Vault `CryptographyClient` (`ES256`). Azure signing APIs sign a digest; confirm in the current Azure SDK/provider documentation whether the returned `SignResult.Signature` for your key type and SDK version is IEEE P1363 (`r||s`) or ASN.1 DER. The library requires IEEE P1363 for ECDSA, so convert DER if your SDK returns it. Outline:

```csharp
public sealed class AzureKeyVaultP256Signer : IWebBotAuthAsyncSigner
{
    private readonly CryptographyClient _client;
    private readonly JsonWebKey _publicKey;

    public AzureKeyVaultP256Signer(CryptographyClient client, JsonWebKey publicKey)
    {
        _client = client;
        _publicKey = publicKey;
        _publicKey.Kid = _publicKey.ComputeThumbprint();
    }

    public HttpSignatureAlgorithm Algorithm => HttpSignatureAlgorithm.EcdsaP256Sha256;
    public string? KeyId => _publicKey.Kid;
    public JsonWebKey PublicKey => _publicKey;

    public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
    {
        using var sha256 = SHA256.Create();
        var digest = sha256.ComputeHash(signatureBaseUtf8.ToArray());
        var result = await _client.SignAsync(SignatureAlgorithm.ES256, digest, cancellationToken);
        // Confirm the returned format for your key type/SDK version; convert DER to fixed-width r||s if needed.
        return result.Signature;
    }
}
```

Construct `_publicKey` from the Key Vault key's public parameters (`kty=EC`, `crv=P-256`, `x`, `y`); do not fetch or export the private key. Grant the identity only `Microsoft.KeyVault/vaults/keys/sign/action` (and read key metadata if needed).

## 5. AWS KMS — implementation notes

According to AWS KMS documentation, `Sign` with `KeySpec=ECC_NIST_P256` and `SigningAlgorithm=ECDSA_SHA_256` returns an **ASN.1 DER** signature; confirm this for your SDK/API version. The library requires IEEE P1363 `r||s` (32 bytes each), so convert DER to P1363 before returning. Pseudo-code (AWS SDK for .NET):

```csharp
public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
{
    // MessageType = RAW: KMS hashes the raw bytes with SHA-256 for ECDSA_SHA_256.
    var response = await _kms.SignAsync(new SignRequest
    {
        KeyId = _keyId,
        Message = new MemoryStream(signatureBaseUtf8.ToArray()),
        MessageType = MessageType.RAW,
        SigningAlgorithm = SigningAlgorithmSpec.ECDSA_SHA_256,
    }, cancellationToken);

    return ConvertDerEcdsaToP1363(response.Signature.ToArray(), fieldSizeBytes: 32);
}
```

Write and unit-test `ConvertDerEcdsaToP1363` (parse the DER SEQUENCE of two INTEGERs, strip leading zero padding, left-pad each to the curve field size). For RSA keys use `RSASSA_PSS_SHA_512` (the library requires PSS with SHA-512 and salt length 64; confirm the KMS signature matches) or `RSASSA_PKCS1_V1_5_SHA_256`; check the current AWS KMS documentation and confirm the returned signature bytes with a verification test.

## 6. Operational guidance

- **Key id:** `keyid` in signatures is always the public JWK thumbprint, not the KMS key name/ARN/version. Publish the public JWK in your directory under that `kid`.
- **Rotation:** create a new KMS key, publish its public JWK in the directory, switch the signer, retire the old key after cache expiry.
- **Permissions:** signing identity should have sign permission only; no export/delete permissions unless required for rotation automation.
- **Timeouts and retries:** add bounded retries around KMS calls; do not retry indefinitely inside `SignAsync`. If the KMS is unavailable, the request fails rather than signing with stale keys.
- **Testing:** test the KMS integration in a staging account and keep a local simulator (`LocalP256Signer`, or the Ed25519/ECDSA generator) for unit tests. `WebBotAuthSigner.SignRequestAsync` validates `PublicKey`, algorithm compatibility and `KeyId` consistency before calling the signer.
- **Format pitfalls:** DER signatures returned where P1363 is required fail verification (`signature_mismatch`). Always verify a signed test request with `WebBotAuthVerifier` against the published public key.
