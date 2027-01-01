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

The signature base is already built; do **not** canonicalize it again. The local hash and the KMS input differ by provider — see the table below.

### Cloud KMS fact table (provider behaviour per Azure Key Vault and AWS KMS documentation, checked 2026-12-30)

| Provider / algorithm | Local hash | KMS input | KMS signature format | Library expectation |
| --- | --- | --- | --- | --- |
| Azure Key Vault `ES256` → `ecdsa-p256-sha256` | SHA-256 | Key Vault signs the **digest** (it does not hash) | IEEE P1363 `r \|\| s`, 64 bytes | Return unchanged — **no** DER→P1363 step |
| Azure Key Vault `ES384` → `ecdsa-p384-sha384` | SHA-384 | Digest | IEEE P1363 `r \|\| s`, 96 bytes | Return unchanged |
| Azure Key Vault `PS512` → `rsa-pss-sha512` | SHA-512 | Digest | RSA-PSS with salt length = hash length = 64 bytes | Return unchanged; matches .NET `RSASignaturePadding.Pss` |
| Azure Key Vault `RS256` → `rsa-v1_5-sha256` | SHA-256 | Digest | RSA PKCS#1 v1.5 | Return unchanged |
| Azure Key Vault unsupported | — | — | P-521, P-256K, `ES256K`, `ES512`, `PS256`, `PS384` have no WebBotAuth mapping; Key Vault has **no Ed25519** | Reject at construction |
| AWS KMS `ECDSA_SHA_256` / `ECDSA_SHA_384` → `ecdsa-p256-sha256` / `ecdsa-p384-sha384` | SHA-256 / SHA-384 | `MessageType=DIGEST` (or `RAW` only up to 4,096 bytes) | ASN.1 **DER** | Strict DER→P1363 conversion (32 / 48-byte components) |
| AWS KMS `RSASSA_PSS_SHA_512` → `rsa-pss-sha512` | SHA-512 | `MessageType=DIGEST` | RSA-PSS with salt = hash length = 64 bytes | Return unchanged; matches .NET `RSASignaturePadding.Pss` |
| AWS KMS `RSASSA_PKCS1_V1_5_SHA_256` → `rsa-v1_5-sha256` | SHA-256 | `MessageType=DIGEST` | RSA PKCS#1 v1.5 | Return unchanged |
| AWS KMS `RSASSA_PSS_SHA_256` / `RSASSA_PSS_SHA_384` | SHA-256 / SHA-384 | Digest | Salt length 32 / 48 bytes | **Unusable** — the library's only PSS algorithm is `rsa-pss-sha512` (SHA-512, 64-byte salt) |
| AWS KMS `ED25519_SHA_512` → `ed25519` | None (pure EdDSA) | `MessageType=RAW` only; at most 4,096 bytes | 64-byte pure Ed25519 signature | Return unchanged; reject bases > 4,096 bytes with a clear error |
| AWS KMS `ED25519_PH_SHA_512` | None in library | `DIGEST` only (prehash variant) | Prehash Ed25519 (`HashEdDSA`) | **Reject** — does not verify as pure Ed25519; China regions offer only `ED25519_PH_SHA_512` |

Key points that apply to both providers:

- **AWS KMS `Sign` accepts at most 4,096 bytes in `MessageType=RAW`.** A long signature base (long URL, many covered headers or query parameters) can exceed that. For EC and RSA keys hash locally and send `MessageType=DIGEST` so the limit never applies. Pure Ed25519 (`ED25519_SHA_512`) supports only `RAW`, so reject bases larger than 4,096 bytes with a clear error instead of truncating or hashing.
- **RSA-PSS salt length is not a KMS parameter.** AWS and Azure fix the salt at the hash length for the chosen algorithm (`RSASSA_PSS_SHA_512` / `PS512` = 64 bytes), which matches .NET's `RSASignaturePadding.Pss` used by the library. HSMs configured with maximum salt length are incompatible with the current verifier.
- **Ed25519:** Azure Key Vault has no Ed25519 keys. AWS KMS offers pure `ED25519_SHA_512` and prehash `ED25519_PH_SHA_512`; never select the prehash variant for Web Bot Auth.

## 2. Use an async signer

```csharp
var signer = new MyKmsSigner(...);

var signed = await WebBotAuthSigner.SignRequestAsync(message, signer);

// or with the HttpClient handler:
using var handler = new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
{
    Signer = signer,
    SignatureAgent = new Uri("https://bot.example/.well-known/http-message-signatures-directory"),
    // LicenseId = "WBA-2026-0001", // commercial license holders: required configuration step, not validated at runtime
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

### Boot-time self-test

Sign a fixed probe with the real KMS signer and verify it locally before the bot serves traffic. This catches DER/P1363, salt, curve and hash mismatch at startup instead of on the first request:

```csharp
public static async Task SelfTestAsync(IWebBotAuthAsyncSigner signer, CancellationToken cancellationToken = default)
{
    const string probe =
        "\"@method\": GET\n" +
        "\"@authority\": example.com\n" +
        "\"@signature-params\": (\"@method\" \"@authority\")";

    var signature = await signer.SignAsync(
        System.Text.Encoding.UTF8.GetBytes(probe), cancellationToken);

    if (!HttpSignatureCrypto.VerifySignatureBase(probe, signer.PublicKey, signer.Algorithm, signature))
    {
        throw new InvalidOperationException(
            "KMS signer self-test failed: the signature does not verify against PublicKey.");
    }
}
```

Call `await SelfTestAsync(signer)` during startup (for example in the signer factory or before `builder.Build()`); fail startup on mismatch. Also run it against a disposable key in a staging account, or cover the same probe in a unit test with the local simulator.

## 4. Azure Key Vault — implementation notes

> **Outline only** — not compiled in this repository. No Azure SDK package is referenced in 1.2.0; the KMS sample is deferred to a future release (1.2.0 is the licensing-model release). These notes describe the required shape so you can implement and test the adapter in your own solution.

Azure Key Vault signs a **digest** — it does not hash content as part of signature creation. Hash the signature base locally (SHA-256 for `ES256`, SHA-384 for `ES384`, SHA-512 for `PS512`, SHA-256 for `RS256`), call `SignAsync` with that digest, and return the Key Vault signature bytes unchanged: Key Vault returns IEEE P1363 `r||s` for ECDSA (64 bytes for P-256, 96 bytes for P-384), so there is **no** DER→P1363 conversion step.

Construct the public JWK from the key's public parameters (`kty`, `crv`, `x`, `y`, or `n`, `e`) only; never request or export private key material. Set `kid` to `ComputeThumbprint()`, never the vault key name or version. Reject unsupported key types/curves/algorithms at construction: only P-256 (`ES256`), P-384 (`ES384`), RSA `PS512` and `RS256` map to Web Bot Auth. P-521, P-256K, `ES256K`, `ES512`, `PS256`, `PS384` have no library mapping, and Key Vault does not offer Ed25519.

```csharp
// Outline only (Azure.Security.KeyVault.Keys.Cryptography is not referenced by this repo).
public sealed class AzureKeyVaultP256Signer : IWebBotAuthAsyncSigner
{
    private readonly CryptographyClient _client;
    private readonly JsonWebKey _publicKey;

    public AzureKeyVaultP256Signer(CryptographyClient client, JsonWebKey publicKey)
    {
        // Validate kty=EC, crv=P-256 and that the configured vault key uses ES256 before accepting it.
        _client = client;
        _publicKey = publicKey;
        _publicKey.Kid = _publicKey.ComputeThumbprint();
    }

    public HttpSignatureAlgorithm Algorithm => HttpSignatureAlgorithm.EcdsaP256Sha256;
    public string? KeyId => _publicKey.Kid;
    public JsonWebKey PublicKey => _publicKey;

    public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
    {
        // Key Vault signs the digest; it does not hash. ES256 expects a 32-byte SHA-256 digest.
        var digest = SHA256.HashData(signatureBaseUtf8.Span);
        var result = await _client.SignAsync(SignatureAlgorithm.ES256, digest, cancellationToken);
        // Key Vault returns IEEE P1363 r||s (64 bytes for P-256). Return it unchanged.
        return result.Signature;
    }
}
```

- **Authentication and configuration:** use `DefaultAzureCredential` or a managed identity; take the vault URI, key name and optional key version from configuration. Do not embed secrets or account keys.
- **Key versions and rotation:** a new Azure key version has a new public key and therefore a new thumbprint. Publish the new public JWK in your directory before switching the signer; `kid` is never the vault key name or version. See [04 — Publish a signed key directory](04-publish-key-directory.md#3-key-rotation).
- **Calls and failures:** make exactly one `SignAsync` call per request; do not add an unbounded retry loop inside `SignAsync`. Exceptions propagate, and `WebBotAuthSigningHandler` aborts the request without forwarding it unsigned.
- **Permissions:** least privilege — the signing identity needs `sign` (`Microsoft.KeyVault/vaults/keys/sign/action`) plus read access to the public key metadata (for example `Microsoft.KeyVault/vaults/keys/read`); no export, delete or backup permissions unless rotation automation separately requires them.

## 5. AWS KMS — implementation notes

> **Outline only** — not compiled in this repository. No AWS SDK package is referenced in 1.2.0; the KMS sample is deferred to a future release (1.2.0 is the licensing-model release).

### EC and RSA: hash locally, send `MessageType=DIGEST`

AWS KMS `Sign` accepts at most **4,096 bytes** with `MessageType=RAW`. Hash the signature base locally and send the digest (`MessageType.DIGEST`) for EC and RSA keys so longer bases never hit the limit.

```csharp
public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
{
    // ECDSA_SHA_256: hash locally (SHA-256) and send DIGEST; KMS returns ASN.1 DER.
    var digest = SHA256.HashData(signatureBaseUtf8.Span);
    var response = await _kms.SignAsync(new SignRequest
    {
        KeyId = _keyId,
        Message = new MemoryStream(digest),
        MessageType = MessageType.DIGEST,
        SigningAlgorithm = SigningAlgorithmSpec.ECDSA_SHA_256,
    }, cancellationToken);

    return ConvertDerEcdsaToP1363(response.Signature.ToArray(), fieldSizeBytes: 32);
}
```

For P-384 use `SHA384.HashData` and `SigningAlgorithmSpec.ECDSA_SHA_384` with `fieldSizeBytes: 48`. For RSA keys:

- `rsa-pss-sha512`: local `SHA512.HashData`, `SigningAlgorithmSpec.RSASSA_PSS_SHA_512`, return `response.Signature` unchanged. KMS fixes the PSS salt at the hash length (64 bytes), matching the library's `RSASignaturePadding.Pss`. `RSASSA_PSS_SHA_256` and `RSASSA_PSS_SHA_384` are unusable (the library only verifies SHA-512 PSS), and HSMs configured with maximum salt length are incompatible.
- `rsa-v1_5-sha256`: local `SHA256.HashData`, `SigningAlgorithmSpec.RSASSA_PKCS1_V1_5_SHA_256`, return `response.Signature` unchanged.

### Strict DER→P1363 conversion

AWS KMS EC signatures are ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`); the library requires fixed-width IEEE P1363 `r||s`. Convert strictly and unit-test the edge cases. User-code helper:

```csharp
using System.Security.Cryptography;

internal static class EcdsaDer
{
    public static byte[] ToP1363(ReadOnlySpan<byte> der, int fieldSizeBytes)
    {
        if (der.Length < 8 || der[0] != 0x30)
        {
            throw new CryptographicException("Invalid DER ECDSA signature.");
        }

        var seqLength = der[1];
        if ((seqLength & 0x80) != 0 || der.Length != 2 + seqLength)
        {
            throw new CryptographicException("Invalid DER ECDSA sequence length or trailing bytes.");
        }

        var offset = 2;
        var r = ReadPositiveInteger(der, ref offset, fieldSizeBytes);
        var s = ReadPositiveInteger(der, ref offset, fieldSizeBytes);
        if (offset != der.Length)
        {
            throw new CryptographicException("Trailing bytes after DER ECDSA signature.");
        }

        var signature = new byte[fieldSizeBytes * 2];
        r.CopyTo(signature, 0);
        s.CopyTo(signature, fieldSizeBytes);
        return signature;
    }

    private static byte[] ReadPositiveInteger(ReadOnlySpan<byte> der, ref int offset, int fieldSizeBytes)
    {
        if (offset + 2 > der.Length || der[offset] != 0x02)
        {
            throw new CryptographicException("Expected a DER INTEGER.");
        }

        var length = der[offset + 1];
        offset += 2;
        if ((length & 0x80) != 0 || length == 0 || offset + length > der.Length)
        {
            throw new CryptographicException("Invalid DER INTEGER length.");
        }

        var value = der.Slice(offset, length);
        offset += length;
        if ((value[0] & 0x80) != 0)
        {
            throw new CryptographicException("DER INTEGER must be positive.");
        }

        // Strip leading zero padding (DER adds 0x00 when the high bit is set).
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0)
        {
            start++;
        }

        value = value[start..];
        if (value.Length > fieldSizeBytes)
        {
            throw new CryptographicException("DER INTEGER exceeds the curve field size.");
        }

        // Left-pad / right-align to the curve field size.
        var padded = new byte[fieldSizeBytes];
        value.CopyTo(padded.AsSpan(fieldSizeBytes - value.Length));
        return padded;
    }
}
```

Validate: `SEQUENCE` with exactly two `INTEGER`s, no trailing bytes, positive values only (reject a high-bit first byte without a leading `0x00`), values no longer than the field size (reject 33-byte P-256 components), strip leading `0x00` padding, left-pad short components to 32 (P-256) or 48 (P-384) bytes. Test high-bit `r`/`s` with leading `0x00`, short components, 33-byte components, P-384, and truncated/malformed/trailing-garbage DER (all must be rejected).

### Ed25519: pure `ED25519_SHA_512` only

AWS KMS `ED25519_SHA_512` is pure EdDSA and requires `MessageType=RAW`; it does not accept `DIGEST`. The library verifies pure Ed25519 (64-byte signature), so:

```csharp
public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> signatureBaseUtf8, CancellationToken cancellationToken = default)
{
    if (signatureBaseUtf8.Length > 4096)
    {
        throw new InvalidOperationException(
            $"AWS KMS ED25519_SHA_512 accepts at most 4,096 bytes in RAW mode; the signature base is {signatureBaseUtf8.Length} bytes.");
    }

    var response = await _kms.SignAsync(new SignRequest
    {
        KeyId = _keyId,
        Message = new MemoryStream(signatureBaseUtf8.ToArray()),
        MessageType = MessageType.RAW,
        SigningAlgorithm = SigningAlgorithmSpec.ED25519_SHA_512,
    }, cancellationToken);

    return response.Signature.ToArray();
}
```

Never select `ED25519_PH_SHA_512`: it produces a prehash Ed25519 signature that deliberately does not verify as pure Ed25519 (it fails with `signature_mismatch`). In China regions only the prehash variant is offered, so Ed25519 is not usable there.

### Public key and permissions

- Build the public JWK from `GetPublicKey` (DER SubjectPublicKeyInfo): import with `ECDsa.ImportSubjectPublicKeyInfo` or `RSA.ImportSubjectPublicKeyInfo`, export the public parameters, and map them to `x`/`y` (`crv=P-256` or `P-384`) or `n`/`e` (`kty=RSA`). Verify that the key spec and algorithm match the signer's requested algorithm; set `kid = publicKey.ComputeThumbprint()`.
- IAM permissions: only `kms:Sign` and `kms:GetPublicKey` on the signing key; no export, schedule-delete or policy permissions unless rotation automation separately requires them.
- Make one `Sign` call per request; do not retry indefinitely inside `SignAsync`. Exceptions propagate and the request is not forwarded unsigned.

## 6. Directory proofs and KMS-only agents

There is a gap in 1.2.0: **request signing works with a KMS key, but the built-in directory endpoint cannot sign its possession proofs with `IWebBotAuthAsyncSigner`.**

- Request signing accepts an async signer through `WebBotAuthSigningHandlerOptions.Signer` and `WebBotAuthSigner.SignRequestAsync`.
- `WebBotAuthDirectoryEndpoint` requires private JWK `SigningKeys` with `D` present (`WebBotAuthDirectoryEndpoint.cs:17-18`, validated at `:47-50`) and signs each proof synchronously with `HttpSignatureCrypto.SignSignatureBase` using that private key (`:159-167`).

A KMS-only agent therefore **cannot serve a proof-signed directory** with the built-in endpoint, and the built-in endpoint only publishes keys listed in `SigningKeys` (each with its own proof). Your options are:

1. **Split key (recommended for 1.2.0):** keep a second, in-process private key for the directory proof and sign requests with the KMS key. Note two constraints:
   - If you use the built-in `WebBotAuthDirectoryEndpoint` with `SigningKeys = new[] { proofKey }`, the directory publishes only the in-process proof key, so the KMS public key is not in that directory. Either sign requests with the in-process key as well (the KMS key is then unused for Web Bot Auth), or serve a directory that publishes both keys.
   - Under the default `WebBotAuthDirectorySignaturePolicy.ValidatePresent`, an unsigned or separately proven directory still lets the KMS key verify (with `DirectoryResponseSigned == false`). Under `RequireProofForUse`, only keys whose own thumbprint carries a valid proof are usable, so the KMS key needs its own proof — which brings you back to the async gap below or to option 2.
2. **Hand-rolled directory endpoint (not recommended):** build the response yourself with `HttpSignatureMessage.CreateResponse`, `SignatureInput.Create` and `HttpSignatureBase.Create`, sign the proof base with your async KMS signer, and implement `Content-Digest`, `ETag`/`304`, CORS and proof parameters yourself. This is the only way in 1.2.0 to publish a KMS public key with a valid proof signed by that KMS key; it must track protocol changes and is easy to get subtly wrong.

In short: with the built-in endpoint, an agent whose **only** signing key is in KMS cannot produce a directory proof; under `RequireProofForUse` it is unusable. Async directory-proof signing (`IWebBotAuthAsyncSigner` for the directory endpoint) is tracked for a future release and is not part of 1.2.0, which is the licensing-model release with no API or behavior changes. See [04 — Publish a signed key directory](04-publish-key-directory.md) for the directory format and proof rules.

## 7. Operational guidance

- **Key id:** this library's own signer (`WebBotAuthSigner`) always emits `keyid` as the public JWK thumbprint and rejects an explicit `KeyId` that differs from `PublicKey.ComputeThumbprint()`; it is never the KMS key name/ARN/Azure key name/version. (Non-strict verification still accepts operator `kid` labels from deployed agents; this statement is about what our signer emits and what your directory should publish.) Publish the public JWK in your directory under that `kid`. When exposing the signer, set `KeyId` to `PublicKey.ComputeThumbprint()`.
- **Rotation:** create a new KMS key (or new Azure key version), publish its public JWK in the directory alongside the old one, switch the signer, and retire the old key after cache expiry. In Azure, a new key version changes the thumbprint, so publish the new JWK before switching. See [04 — Publish a signed key directory](04-publish-key-directory.md#3-key-rotation).
- **Permissions:** the signing identity should have sign permission plus public-key read/metadata only. Grant delete/export permissions only if rotation automation separately requires them.
- **Timeouts and retries:** use bounded per-call timeouts; do not retry indefinitely inside `SignAsync`. A signer exception aborts the request and is never forwarded unsigned.
- **Directory proofs:** plan for the split-key option in section 6 unless you are on a version with async directory-proof signing.
- **Self-test:** run the boot-time self-test from section 3 at startup and keep a staging-account or local-simulator verification test.
- **Format pitfalls:** DER signatures returned where P1363 is required fail verification with `signature_mismatch`; so does hashing twice or sending the wrong digest length. Always verify a signed test request with `WebBotAuthVerifier` against the published public key.
- **Testing locally:** use the section 3 simulator and the recipes in [11 — Testing WebBotAuth integrations](11-testing.md) (manual clock, handler-injected fake directory, scenario table); no cloud account is needed for unit tests.
