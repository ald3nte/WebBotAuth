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

See `docs/guides/` for production guidance, security model, reverse proxy notes and error codes.
