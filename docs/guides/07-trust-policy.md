# 07 — Trust policy and allowlists

## Cryptographically valid is not the same as trusted

`WebBotAuthVerifier` answers: *is this signature valid for the agent URL and key it names?* It does **not** decide whether that agent is welcome. Anyone can generate a key, host a directory and sign a request. Your origin needs a policy layer.

WebBotAuth runs trust checks **before any outbound directory fetch**:

```csharp
options.Verification.AllowedAgentHosts = new[] { "chatgpt.com", ".trusted-partner.example" };
options.Verification.AllowedAgentIdentifiers = new[]
{
    "https://chatgpt.com/.well-known/http-message-signatures-directory",
};
options.Verification.AgentTrustValidator = agent => agent.IsWellKnown;
```

All configured checks must pass (logical AND). A rejected agent gets `Outcome = Invalid`, `Code = untrusted_signature_agent`, and **no network request** is made to its directory.

## Options

| Option | Value | Meaning |
| --- | --- | --- |
| `AllowedAgentIdentifiers` | collection of URLs or `null` | Exact normalized agent identifier (lowercase scheme/host, default port removed, path normalized, **query removed**). Query is part of the fetch URL but not the identifier. Empty collection denies all. |
| `AllowedAgentHosts` | collection of hostnames or `null` | Entry without leading dot: exact host match (case-insensitive, trailing dot ignored). Entry starting with `.`: any strict subdomain (`eu.openai.com` matches `.openai.com`, but `openai.com` and `evilopenai.com` do not). Empty collection denies all. |
| `AgentTrustValidator` | `Func<WebBotAuthAgentUrl, bool>` | Custom predicate on the normalized `WebBotAuthAgentUrl` (`FetchUri`, `Identifier`, `IsWellKnown`). Return `false` to reject. |

`WebBotAuthAgentUrl.IsWellKnown` is true when the path is exactly `/.well-known/http-message-signatures-directory` and there is no trailing slash, or when an origin-only `Signature-Agent` value (for example `https://chatgpt.com`) is canonicalized to that path. Query parameters on that URL (e.g. `?tenant=eu`) still count as well-known.

## Where do the host values come from?

Use the operator's official documentation, not a guess. For `AllowedAgentHosts` take only the hostname — no `https://`, no path, no wildcard:

```csharp
// Examples of hosts that published a directory on 2026-12-28:
options.Verification.AllowedAgentHosts = new[] { "chatgpt.com", "www.meta.com", "agent.bot.goog" };
```

The live key-directory table (with exact directory URLs, `curl` checks, providers without a directory, and built-in live interoperability notes) is in [00 — Start here](00-start-here.md#where-do-i-get-an-agents-key-directory). Remember that a host matching the allowlist is only permission to *try* verification; the directory fetch, key lookup, signature and directory-proof rules must still succeed.

## Recommended patterns

### 1. Known operators + signed directory proofs

```csharp
builder.Services.AddWebBotAuthDirectoryResolver(options =>
{
    options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse;
});

app.UseWebBotAuth(options =>
{
    options.Policy = WebBotAuthRequestPolicy.RequireVerified;
    options.Verification.AllowedAgentHosts = new[] { "chatgpt.com" };
    options.Verification.AgentTrustValidator = agent => agent.IsWellKnown;
});
```

`RequireProofForUse` validates possession proofs and refuses keys without one. It works with the deployed proof variants too, but some providers sign only specific keys in a multi-key directory; the default `ValidatePresent` is more compatible when you do not control which key the agent signs with. Combine with `DirectoryResponseSigned` when you want to know whether the specific key had a proof.

### 2. Allowlist exact agent identifiers

Pin the full well-known URL rather than the whole domain when only one deployment is trusted:

```csharp
options.Verification.AllowedAgentIdentifiers = new[]
{
    "https://chatgpt.com/.well-known/http-message-signatures-directory",
    "https://assistant.example/.well-known/http-message-signatures-directory",
};
```

### 3. Custom validator for partner-specific rules

```csharp
options.Verification.AgentTrustValidator = agent =>
    agent.IsWellKnown
    && agent.FetchUri.Host.EndsWith(".partner.example", StringComparison.OrdinalIgnoreCase);
```

### 4. Treat `Unverified` and `NotSigned` separately

Do not grant "verified bot" privileges to `Unverified` (key could not be resolved, directory down, timeout, SSRF policy block). In `PassThrough` mode inspect the result yourself:

```csharp
var result = context.GetWebBotAuthResult();
if (result?.Outcome == WebBotAuthOutcome.Verified)
{
    // trusted verified agent
}
else if (result?.Outcome == WebBotAuthOutcome.Unverified)
{
    // key resolution failed: degrade gracefully, do not treat as verified
}
```

## Semantic details

- Host patterns use the **normalized identifier host**, not the original raw header string. A trailing dot is normalised away; Unicode/punycode is handled by `System.Uri`.
- An `.example` suffix pattern intentionally does **not** match the apex `example`; add both entries if you want both.
- `AllowedAgentIdentifiers` cannot be used to trust a different host; the fetch URL is derived from the same `Signature-Agent` URL.
- Multiple signatures: each signature is checked against its own `Signature-Agent` member and trust decision. Overall result is `Verified` if at least one signature is fully verified (cryptography + trust + replay).
- If `AllowedAgent...` is `null` (default), only cryptographic validity is checked. That is safe for observing traffic, but not a production trust policy.
- `AgentTrustValidator` is called for each signature that passes label/coverage checks, before any fetch. It must be cheap and thread-safe.

## What not to do

- Do not trust a signature merely because the header `Signature-Agent` looks like a big brand; the signature and the published key must verify.
- Do not disable SSRF protection (`AllowPrivateNetwork`) for convenience in production.
- Do not rely on public "verified bot" lists from CDNs as your only trust policy. They change; keep your own explicit list of trusted agents or identifiers.
- Do not expose `Unverified` as fully verified to downstream authorization.
- Do not use `AllowedAgentHosts = new[] { ".com" }` or similarly broad suffixes.

## Checklist

- [ ] Explicit `AllowedAgentHosts`, `AllowedAgentIdentifiers`, or `AgentTrustValidator` configured.
- [ ] Tested that an unknown but validly signed agent returns `untrusted_signature_agent` and does not cause a directory fetch.
- [ ] `Unverified` handled separately from `Verified`.
- [ ] Decision about `SignaturePolicy.RequireProofForUse` / `DirectoryResponseSigned`.
- [ ] Logs include `AgentIdentifier`, `KeyId`, `Outcome` and `Code` for audit.
