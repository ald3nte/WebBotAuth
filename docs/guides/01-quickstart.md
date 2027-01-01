# 01 — Quickstart

This guide runs entirely offline and takes about five minutes. You will sign a request, verify it, see four attack scenarios rejected, and round-trip a signed key directory.

New to Web Bot Auth, or looking for a live provider's key directory URL / `AllowedAgentHosts` value? Read [00 — Start here](00-start-here.md) first for the plain-language brief, live directory table and current compatibility notes.

## Prerequisites

- .NET SDK 10 (builds the `net8.0`, `net9.0` and `net10.0` targets; the samples target `net10.0`).
- Windows, Linux or macOS.

```bash
git clone https://github.com/ald3nte/WebBotAuth.git
cd WebBotAuth
dotnet --version
```

## Step 1: run the offline demo

```bash
dotnet run --project samples/WebBotAuth.LocalDemo
```

Expected output (signatures and key ids vary on every run):

```text
[1] The bot generates an Ed25519 private key and publishes the public key.
    kid = ...

[2] The bot sent a signed POST to https://origin.example/api/orders?page=2
    Signature-Input: sig1=("@authority" "@method" "@path" ... );created=...;keyid="...";alg="ed25519";...;tag="web-bot-auth"
    Signature: sig1=:... (base64)
    Signature-Agent: sig1="https://bot.example/.well-known/http-message-signatures-directory"
    Content-Digest: sha-256=:...:

3. Valid request:
    Outcome = Verified, Code = verified
4. Someone changed the request body (signature unchanged):
    Outcome = Invalid, Code = content_digest_invalid
5. Someone changed the method from POST to PUT:
    Outcome = Invalid, Code = signature_mismatch
6. The same signed request is sent again (replay):
    Outcome = Invalid, Code = replay_detected
7. Signature is valid, but bot.example is not on the trusted list:
    Outcome = Invalid, Code = untrusted_signature_agent

[8] Signed well-known key directory /.well-known/http-message-signatures-directory
    Status: Found, directory response signature verified: True

Done. Everything ran locally - no network requests were made.
```

What each result means:

| Result | Meaning |
| --- | --- |
| `Verified` | The signature matched the request, profile rules passed, nonce consumed |
| `content_digest_invalid` | The body changed after signing; `Content-Digest` no longer matches |
| `signature_mismatch` | A covered request part (here: `@method`) no longer matches the signature |
| `replay_detected` | The same nonce was already consumed by an earlier verified request |
| `untrusted_signature_agent` | Cryptographically valid, but the agent is not on the configured trust list |
| `Found` + verified directory | The directory response carried a valid possession proof and passed `RequireProofForUse` |

## Step 2: install the packages in your project

```bash
dotnet add package WebBotAuth --version 1.2.0
dotnet add package WebBotAuth.HttpClient --version 1.2.0
dotnet add package WebBotAuth.AspNetCore --version 1.2.0
```

Pick only what you need:

| You are building | Install |
| --- | --- |
| An origin / API that verifies bots | `WebBotAuth.AspNetCore` (brings `WebBotAuth`) |
| A bot / agent that signs requests | `WebBotAuth.HttpClient` (brings `WebBotAuth`) |
| A directory endpoint or custom integration | `WebBotAuth.AspNetCore` / `WebBotAuth` |

Current version: `1.2.0`. Packages target `net8.0`, `net9.0` and `net10.0`. .NET 8 and .NET 9 applications select the `net8.0` and `net9.0` assets; .NET 10 and .NET 11 applications select the `net10.0` assets. The samples target `net10.0`. The `net8.0` and `net9.0` assets are best-effort only (out of support upstream since 2026-11-10); see the [runtime support and retirement policy](../../README.md#compatibility) in the README.

## Step 3: choose your path

- **Verifying incoming bot requests:** [02 — Verify requests in ASP.NET Core](02-verify-aspnetcore.md)
- **Signing outgoing requests:** [03 — Sign requests with HttpClient](03-sign-httpclient.md)
- **Publishing your own key directory:** [04 — Publish a signed key directory](04-publish-key-directory.md)

## The three moving parts

```text
Bot (private key)                                   Origin
   |  POST /api/orders                                  |
   |  Signature-Input: sig1=(...);keyid="...";...       |
   |  Signature: sig1=:...:                             |
   |  Signature-Agent: sig1="https://bot.example/..."   |
   |  Content-Digest: sha-256=:...:                     |
   +--------------------------------------------------->|
                                                        | 1. Fetch JWKS from Signature-Agent (HTTPS, bounded, SSRF-safe)
                                                        | 2. Verify signature, profile params, timestamp, digest, nonce
                                                        | 3. Apply trust policy (allowlist / custom validator)
                                                        v
                                              Verified / Invalid / Unverified / NotSigned
```

## Configure your Commercial License ID in code (required for Commercial deployments)

Commercial License holders must configure their certificate's License ID (for example `WBA-2026-0001`) in the WebBotAuth options they use. This is a required configuration step for Commercial deployments. WebBotAuth does not validate or enforce `LicenseId` at runtime, does not read or transmit it, and there is no license key, activation or DRM. The Small Business License is free and has no certificate and no License ID, so free Small Business users do not configure `LicenseId`. See the [README license section](../../README.md#license) for the Small Business / Commercial licensing model. 1.2.0 is a licensing-only release: there are no public API or runtime behavior changes.

**ASP.NET Core — verification middleware (`UseWebBotAuth`):**

```csharp
app.UseWebBotAuth(options =>
{
    options.LicenseId = "WBA-2026-0001"; // from your Commercial License certificate
    options.Policy = WebBotAuthRequestPolicy.RequireVerified;
});
```

**HttpClient — signing handler (`WebBotAuthSigningHandlerOptions`):**

```csharp
using var signingHandler = new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
{
    LicenseId = "WBA-2026-0001", // Commercial License holders: from your license certificate
    Key = privateKey,
    SignatureAgent = agentUrl,
});
```

The same property is available on `WebBotAuthDirectoryOptions` (resolver), `WebBotAuthDirectoryEndpointOptions`, `WebBotAuthSigningOptions` and `WebBotAuthVerificationOptions`. It is configuration metadata required for Commercial deployments only; it is not a license key and is not validated at runtime.

## Next steps

- [Security model and limitations](10-security-model-and-compatibility.md) — what this does and does not guarantee.
- [Trust policy](07-trust-policy.md) — cryptographic validity is not the same as trust.
- Full runnable examples: [`samples/`](../../samples/README.md).
