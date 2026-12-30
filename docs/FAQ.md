# WebBotAuth FAQ

**WebBotAuth is for .NET origins verifying signed agents and .NET agent operators publishing signed key directories.** It works only for agents that sign requests and publish keys; unsigned traffic — ordinary `ChatGPT-User`, API clients, DataForSEO, OpenCode and ordinary bots — is `NotSigned` and is not detected.

This FAQ summarizes the public licenses and product behaviour for convenience. It is not legal advice; the license texts and Terms of Service govern.

<a id="when-not-to-use-web-botauth"></a>

## When not to use WebBotAuth

WebBotAuth verifies a cryptographic signature against a key published at an agent's HTTPS directory. It is not a universal bot detector. Do not use it as:

- **An unsigned-bot detector, WAF or CAPTCHA replacement.** Requests without a Web Bot Auth signature are `NotSigned`. Unsigned traffic such as ordinary `ChatGPT-User`, API clients, DataForSEO, OpenCode and ordinary bots is not detected by WebBotAuth. Keep WAF, CAPTCHA, rate limits, IP/User-Agent checks or authentication for unsigned traffic.
- **Human-versus-bot or model-name identification.** A valid signature proves control of a key published at the agent directory URL. The model name (GPT, Claude, Gemini and so on) does not sign requests; the client or operator does.
- **Authorization or authentication by itself.** `Verified` means "signed by a key published at this URL", not "allowed to read this data" or "exempt from quotas". Keep authentication, permissions and rate limits.
- **Confidentiality.** Signatures authenticate requests; they do not encrypt headers or bodies. Use TLS.
- **Replay protection without a nonce or without a shared cache across instances.** Built-in signing emits a nonce, but `RequireNonce` is off by default and the default replay cache is in-process. Enable `RequireNonce = true` where policy requires it and implement `IWebBotAuthReplayCache` over a shared atomic store for multi-instance deployments.
- **Protection against a compromised signer host or leaked private key.** A stolen key still produces valid signatures.
- **Formal audit, SOC 2, ISO 27001 or penetration-test procurement today.** There has been no independent security audit or third-party penetration test, and the project is not SOC 2 or ISO 27001 certified. See [Security and procurement](#security-procurement).
- **NativeAOT or trimmed/AOT-verified builds.** NativeAOT and trimming are not verified.
- **Agents that do not publish a key directory.** If a provider has no published directory, it cannot be verified; use the operator's documented fallback (IP ranges, tokens, User-Agent checks) and your normal controls. See [00 — Start here](guides/00-start-here.md).
- **Default no-allowlist operation.** When `AllowedAgentHosts`/`AllowedAgentIdentifiers` are unset, any HTTPS agent URL that passes cryptography is accepted. Configure an explicit trust policy in production.

## License fit

The Community License is free for individuals for personal, educational, hobby and non-commercial open-source use, and includes a 30-day evaluation in any organization (including a production pilot). Commercial and organizational use requires a Commercial License: Commercial Standard is $199 per year per legal entity; Commercial Enterprise starts from $899 per year. See the [README license section](../README.md#license), [LICENSE-COMMUNITY.md](../LICENSE-COMMUNITY.md), [LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md) and the [pricing page](../site/pricing.html).

### Agency or consultancy work and client deliverables

Each legal entity that benefits from WebBotAuth needs a Commercial License. A Commercial Standard license covers the agency's own Licensed Entity (its employees and contractors working for it) and does not cover the agency's clients. For arrangements involving several client entities, contact `sales@codeblinders.dev` before relying on any multi-entity coverage; additional entities are covered only if expressly listed in an Enterprise Order Form.

### JDG or sole proprietor

A JDG (sole proprietor) using WebBotAuth in connection with its business or professional activity is a business use and needs a Commercial License for that legal entity. Commercial Standard is $199 per year per legal entity. An individual's separate personal, hobby or non-commercial open-source project can use the Community License.

### Employee using WebBotAuth for an employer

The employer's Commercial License covers employees and contractors working solely for the benefit of the Licensed Entity. An employee cannot use the Community License for work done for their employer or client; that use is commercial use by the employer.

### Development, test, staging, CI versus production

Commercial and organizational use is not limited to production. After the 30-day evaluation period, continued business use in development, testing, staging, CI or production requires a Commercial License; there is no separate free business development exception. Personal, non-commercial evaluation by an individual remains covered by the Community License.

### When the evaluation starts and how it extends

The free 30-day evaluation in any organization starts with the organization's first use of WebBotAuth and runs for 30 calendar days; it may include production use or a production pilot. After 30 days, continued organizational use requires a Commercial License. Any extension must be agreed in writing by the Licensor; no extension is promised or implied.

### Multiple entities and affiliates

Commercial Standard covers one Licensed Entity (the person or legal entity identified in the certificate). Affiliates, subsidiaries and other group entities are not covered unless expressly listed in an Enterprise Order Form or certificate. Contact `sales@codeblinders.dev` for multi-entity Enterprise coverage.

### Company-backed open source

A project backed or used by a company or other organization in connection with its business is organizational/commercial use and requires a Commercial License. Contact `sales@codeblinders.dev` to discuss the use; there is no separate open-source exception beyond the Community License for individuals' non-commercial open-source work.

### Paddle invoice, refund and cancellation

Paddle is the merchant of record for purchases completed through Paddle checkout; Paddle calculates applicable taxes and issues the invoice/receipt. The first Commercial purchase can be refunded within 14 days under the [Refund Policy](../site/refunds.html). Renewal fees are generally non-refundable except where Paddle's Refund Policy or applicable law provides otherwise. Cancel future renewals at any time in Paddle through the link in your receipt or the Paddle customer portal; cancellation takes effect at the end of the current paid term, and the perpetual fallback right applies to versions delivered during the paid term. For Enterprise quotes or purchase orders, contact `sales@codeblinders.dev` before checkout. See the [Terms of Service](../site/terms.html) and [Refund Policy](../site/refunds.html).

### Discounts

The launch offer gives the first five Standard customers 50% off the first year with code `LAUNCH50` (valid for 30 days after launch). For startups, non-profits or multi-year/Enterprise deals, contact `sales@codeblinders.dev`.

<a id="security-procurement"></a>

## Security and procurement

### How does WebBotAuth run and what does it contact?

WebBotAuth is an in-process .NET library. There is no vendor service, no telemetry, no phone-home and no analytics. The only outbound network call is the HTTPS directory GET performed during key resolution (or when you call the resolver explicitly), subject to your configured timeout, size limits and SSRF protections. The library ships no analytics or cookies.

### Is there a license key, DRM or activation?

No. There is no license key, activation server, DRM or phone-home check in the library. Commercial license holders must configure their certificate's License ID (`LicenseId`) in the WebBotAuth options they use. This is a required configuration step for licensed deployments; WebBotAuth does not validate or enforce `LicenseId` at runtime, and `LicenseId` is not a license key. See [README: Commercial License ID in code](../README.md#commercial-license-id-in-code) and the [quickstart](guides/01-quickstart.md).

### What are the runtime dependencies?

The only third-party runtime dependency is `BouncyCastle.Cryptography` 2.7.0 (MIT license) for Ed25519; all other cryptography uses `System.Security.Cryptography`. See [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md). `WebBotAuth.AspNetCore` uses the `Microsoft.AspNetCore.App` shared framework.

### How do I report a vulnerability?

Use GitHub **private vulnerability reporting** in the repository (Security → Report a vulnerability) or email `security@codeblinders.dev`. Do not open a public issue for security vulnerabilities. The process and response targets are in [SECURITY.md](../SECURITY.md). The structured threat model is in [docs/security/threat-model.md](security/threat-model.md).

### What is the current assurance status?

Be aware of the project's actual stage:

- There has been no independent security audit and no third-party penetration test report at this time.
- The project does not hold SOC 2, ISO 27001 or other third-party certifications.
- No cyber liability insurance is in place, and we do not provide 24/7 phone support.
- A separate DPA is not offered by default; any additional security terms must be agreed in writing in an Enterprise Order Form.
- These statements match the [Enterprise page](../site/enterprise.html), [SECURITY.md](../SECURITY.md), [guide 10](guides/10-security-model-and-compatibility.md) and the [threat model](security/threat-model.md).

### What about SBOM and release provenance?

GitHub Releases attach the CycloneDX 1.6 JSON SBOM (`webbotauth-X.Y.Z.cdx.json`), the packages and `SHA256SUMS.txt`. Build provenance attestations are created for the `.nupkg` and `.snupkg` packages and can be verified with `gh attestation verify <file> --repo ald3nte/WebBotAuth --signer-workflow ald3nte/WebBotAuth/.github/workflows/release.yml`. NuGet author package signing is not configured; the attestations are stored in GitHub's attestation store, not inside the packages.

### What about data processing, KMS and hosting?

The library runs in your process and sends no data to us. For KMS/HSM signing, `IWebBotAuthAsyncSigner` keeps private keys in your vault or HSM; note the 1.1.0 directory-proof gap for KMS-only agents described in [guide 05](guides/05-kms-hsm-signing.md). For reverse proxies, forwarded headers and egress, see [guide 09](guides/09-reverse-proxy-and-hosting.md) and [guide 12](guides/12-aspnetcore-authorization-rate-limiting.md).

<a id="compatibility-matrix"></a>

## Compatibility matrix

| Area | Status |
| --- | --- |
| Package assets / target frameworks | `net8.0`, `net9.0` and `net10.0` for all three packages; no .NET Framework or .NET Standard 2.0 build |
| Consumable runtimes | .NET 8, 9, 10 and 11 applications consume the `net8.0`, `net9.0` and `net10.0` assets; .NET 10 and .NET 11 use `net10.0` |
| Supported vs best effort | `net10.0` is supported (LTS, upstream support to 2028-11-14); `net8.0` and `net9.0` are best-effort only (out of support upstream since 2026-11-10, removal planned in 2.0.0) |
| Default mode vs strict mode | Default interoperable mode (`StrictDraft01 = false`) accepts origin-only `Signature-Agent`, legacy directory-proof shapes and operator `kid` labels; `StrictDraft01 = true` requires thumbprint `keyid` values and strict draft-01 directory-proof coverage (origin-only canonicalization remains enabled; legacy bare String is controlled by `AcceptLegacySignatureAgentString`) |
| Provider directory snapshot | Live directories checked 2026-12-28 are maintained in [00 — Start here](guides/00-start-here.md); that snapshot is guidance, not endorsement — providers can change or remove directories |
| CI and platform coverage | GitHub Actions `ubuntu-latest`: build, test and package verification on `net8.0`, `net9.0` and `net10.0`; separate non-blocking `net11.0` forward-compat test target; no Windows or macOS CI |
| Unverified / open items | NativeAOT and trimming are not verified; fuzzing and an independent security audit are not complete — see [SECURITY.md](../SECURITY.md), the [threat model](security/threat-model.md) and [CHANGELOG.md](../CHANGELOG.md) |

The canonical runtime support and retirement policy is in the [README compatibility section](../README.md#compatibility).

## Related documentation

- [00 — Start here](guides/00-start-here.md): plain-language brief, live directories, missing-directory fallbacks
- [10 — Security model and compatibility](guides/10-security-model-and-compatibility.md): what the library does and does not do
- [07 — Trust policy and allowlists](guides/07-trust-policy.md): deciding which verified agents you trust
- [Security policy](../SECURITY.md) · [Threat model](security/threat-model.md) · [Observability](observability.md)
- [Pricing](../site/pricing.html) · [Enterprise](../site/enterprise.html)
