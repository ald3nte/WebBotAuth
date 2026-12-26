# Samples

## WebBotAuth.LocalDemo

An in-process demo that requires no network, certificates or setup. It signs a
POST request, prints the generated headers, verifies it, then shows the failure
codes for body tampering, method tampering, replay and an untrusted agent URL,
and finally round-trips a signed well-known directory through the resolver.

```powershell
dotnet run --project samples\WebBotAuth.LocalDemo
```

Expected highlights: `Verified`, `content_digest_invalid`, `signature_mismatch`,
`replay_detected`, `untrusted_signature_agent`, and
`podpis odpowiedzi zweryfikowany: True`.

## WebBotAuth.MinimalBot

A console app that generates an Ed25519 key, prints the public JWKS to publish at
`https://bot.example/.well-known/http-message-signatures-directory`, and sends a
signed POST using `WebBotAuthSigningHandler`.

```powershell
dotnet run --project samples\WebBotAuth.MinimalBot -- https://origin.example/api/hello
```

## WebBotAuth.MinimalOrigin

An ASP.NET Core app that serves a signed directory and protects `/protected` with
`WebBotAuthMiddleware`.

```powershell
dotnet run --project samples\WebBotAuth.MinimalOrigin
```

For a local loopback test, add `options.AllowPrivateNetwork = true;` in
`AddWebBotAuthDirectoryResolver` and use `WebBotAuthDirectoryKeyResolver` with a
`WebBotAuthAgentUrl` pointing at the local origin. Never enable
`AllowPrivateNetwork` when directory URLs come from untrusted input in production.
