# Samples

All samples target .NET 10 and are not published as NuGet packages. Building or running them requires the .NET 10 SDK.

## WebBotAuth.LocalDemo — start here

An in-process demo that requires no network, certificates or setup. It signs a POST request, prints the generated headers, verifies it, shows the failure codes for body tampering, method tampering, replay and an untrusted agent URL, and round-trips a signed well-known directory through the resolver.

```bash
dotnet run --project samples/WebBotAuth.LocalDemo
```

Expected highlights: `Verified`, `content_digest_invalid`, `signature_mismatch`, `replay_detected`, `untrusted_signature_agent`, and `directory response signature verified: True`. The process exits with code 0 when everything works.

## WebBotAuth.MinimalBot — signed outgoing requests

A console app that:

1. Loads a private JWK from `WEBBOTAUTH_KEY_FILE` (or generates an ephemeral demo key and warns you).
2. Prints the public JWKS to publish at your directory URL.
3. Sends a signed POST using `WebBotAuthSigningHandler`.

```bash
# optional: persist a demo key to a file outside the repository
dotnet run --project samples/WebBotAuth.MinimalBot -- https://your-origin.example/api/hello
```

Environment variables:

| Variable | Meaning |
| --- | --- |
| `WEBBOTAUTH_KEY_FILE` | Path to a private JWK JSON file. In production use a secret store or KMS/HSM instead (see `docs/guides/05-kms-hsm-signing.md`). |
| `WEBBOTAUTH_SIGNATURE_AGENT` | HTTPS URL of your directory (default `https://bot.example/.well-known/http-message-signatures-directory`). |

The default target `https://origin.example/api/hello` is a placeholder and is not reachable. Pass a real origin URL as the first argument.

## WebBotAuth.MinimalOrigin — signed directory and verification middleware

An ASP.NET Core app that:

- serves a signed directory at `/.well-known/http-message-signatures-directory`,
- protects `/protected` with `WebBotAuthMiddleware` (`RequireVerified`),
- loads a private key from `WEBBOTAUTH_KEY_FILE` (or generates an ephemeral one),
- applies an optional allowlist from `WEBBOTAUTH_ALLOWED_AGENT_HOSTS` (comma-separated; without it, any well-known agent directory is accepted).

```bash
dotnet run --project samples/WebBotAuth.MinimalOrigin
curl -i http://localhost:5000/protected
# 403 Forbidden, WebBotAuth-Outcome: NotSigned, Accept-Signature: ...
```

Environment variables:

| Variable | Meaning |
| --- | --- |
| `WEBBOTAUTH_KEY_FILE` | Path to a private JWK JSON file. |
| `WEBBOTAUTH_ALLOWED_AGENT_HOSTS` | Comma-separated host allowlist, e.g. `openai.com,google.com,.partner.example`. |
| `WEBBOTAUTH_ALLOW_PRIVATE_NETWORK` | Set `true` only for local loopback tests; never in production. |

To test a complete browser/tunnel flow, expose the origin over HTTPS (so the directory URL is HTTPS), point the bot's `WEBBOTAUTH_SIGNATURE_AGENT` at that public URL, and publish the printed public JWKS through the origin's directory endpoint.

## WebBotAuth.ProviderCheck — live provider directory check

Fetches the 11 live provider key directories listed in [`providers/providers.json`](../providers/providers.json) and reports whether each resolves for the default resolver, the stricter `RequireProofForUse` policy, and an origin-only `Signature-Agent` URL.

```bash
dotnet run --project samples/WebBotAuth.ProviderCheck -- --providers providers/providers.json
```

Options:

- `--providers <path>` — registry file to use. Default: the copied `providers/providers.json` next to the binary, else the nearest `providers/providers.json` found walking up from the binary directory or the current directory.
- `-h`, `--help` — print usage and exit.

Columns:

| Column | What it checks |
| --- | --- |
| `Default` | `ValidatePresent` against the registry `directoryUrl`. |
| `RequireProof` | `RequireProofForUse` against the registry `directoryUrl`. Shown for information; it does not affect the exit code. |
| `Origin` | `ValidatePresent` against `https://<host>` (origin-only, canonicalized to the well-known directory). |
| `KeyId` | The directory proof key id when present, else the first key's `kid` or thumbprint (truncated to 24 characters). |

Each provider makes 4 HTTP GETs: one direct directory read (20 second timeout, no redirects, `WebBotAuth.Net/1.0` user agent) and three fresh resolver checks (no cache reuse, default SSRF-protected resolver handler, `StrictDraft01 = false`). A row succeeds when the directory is readable and both `Default` and `Origin` resolve; `RequireProof` differences are informational.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | All providers succeeded. |
| `1` | At least one provider failed. |
| `2` | Usage or registry configuration error. |

This tool checks directory reachability and resolver compatibility; it is **not** a trust policy — pick `AllowedAgentHosts`/`AllowedAgentIdentifiers` from the provider's official documentation. The sample's unit and registry consistency tests are offline; CI only runs the offline `--help` smoke check, never live directory requests.

See `docs/guides/` for production guidance, security model, reverse proxy notes and error codes.
