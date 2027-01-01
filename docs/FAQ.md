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

WebBotAuth 1.2.0 and later use a **Small Business / Commercial dual-license** model (source-available; not OSI-approved open source). The **Small Business License** is free for (a) natural persons for personal, educational, hobby, non-commercial research and non-commercial open-source work, and (b) any company or organization (including a sole proprietorship/JDG, partnership, non-profit, university, public entity or other legal entity), together with its Affiliates, whose **Annual Gross Revenue is strictly below USD 1,000,000** — including commercial production use. It also covers a **30-day evaluation** in any organization, regardless of revenue, including a production pilot; the evaluation is available once for each organization. The **Commercial License** is required for any organization (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue; it is available to any person or entity and is optional for smaller organizations that want a certificate, support, updates or Enterprise terms. Prices are unchanged: Commercial Standard is $199 per year per legal entity; Commercial Enterprise starts from $899 per year. See the [README license section](../README.md#license), [`LICENSE-SMALL-BUSINESS.md`](../LICENSE-SMALL-BUSINESS.md), [`LICENSE-COMMERCIAL.md`](../LICENSE-COMMERCIAL.md), the [pricing page](../site/pricing.html) and the [site FAQ](../site/faq.html#license-fit). WebBotAuth 1.1.0 and earlier remain under the license terms that applied when they were released.

### How is the USD 1,000,000 threshold measured?

- **Annual Gross Revenue** is the consolidated gross revenue of the Licensee **and all of its Affiliates**, before deduction of costs, expenses, interest and taxes (after returns, credits and chargebacks in the ordinary course of business), for the most recent 12-month period (or since formation, if shorter).
- **Affiliates** are entities that control, are controlled by, or are under common control with the Licensee, where control means more than 50% of the voting rights or capital, or effective control.
- Amounts in currencies other than USD are converted to USD using the **European Central Bank (ECB) average reference rate** for the relevant period.
- The boundary is strict: **strictly below USD 1,000,000 is free; equal to or above USD 1,000,000 requires a Commercial License.**

### Is commercial production use free below the threshold?

Yes. An organization (with its Affiliates) strictly below USD 1,000,000 Annual Gross Revenue may use WebBotAuth free of charge under the Small Business License, including in commercial production, its own products or services, hosted services/SaaS and revenue-generating projects. Where the organization acts as an agency or contractor building, hosting or operating a solution for a client, the end-client revenue rule applies instead (see below). There is no separate non-commercial restriction below the threshold.

### JDG or sole proprietor

A JDG (sole proprietor) or other legal entity below USD 1,000,000 Annual Gross Revenue — consolidated with its Affiliates — can use WebBotAuth free under the Small Business License. Commercial or business activity by a natural person or JDG for their own products or services, freelancing or a revenue-generating side project is assessed on their own Annual Gross Revenue (consolidated with Affiliates) against the USD 1,000,000 threshold; the personal/hobby limb is not an exemption from the threshold for such use. At or above USD 1,000,000, a Commercial License is required ($199 per year per legal entity for Commercial Standard). Where the JDG acts as an agency or contractor for a client, the end client's Annual Gross Revenue rule applies instead (see below). A natural person's separate personal, hobby or non-commercial open-source project is also free under the Small Business License.

### Agency or consultancy work and client deliverables

Where you build, host or operate a solution incorporating WebBotAuth for a client, the **end client's (beneficiary's) Annual Gross Revenue** determines whether that deployment is free — not the agency's or contractor's own revenue. If the end client is at or above USD 1,000,000, the deployment needs a Commercial License; if the end client is below USD 1,000,000, the deployment can use the Small Business License. You are responsible for confirming which revenue measure applies and obtaining a Commercial License where required. A Licensee's own product, hosted service or SaaS offering is assessed by the Licensee's own Annual Gross Revenue (consolidated with Affiliates), not by the revenue of its customers. When WebBotAuth is used for your own internal purposes, your own Annual Gross Revenue (consolidated with Affiliates) applies. A Commercial License covers only the Licensed Entity named in the certificate or Order Form; the agency's clients and other entities are covered only if expressly listed in an Enterprise Order Form.

### Employee using WebBotAuth for an employer

The eligibility of the entity that benefits from the use governs. An employee or contractor working for an employer or end client at or above USD 1,000,000 cannot claim Small Business eligibility based on their own individual status; the employer needs a Commercial License. A Commercial License covers employees and contractors working solely for the benefit of the Licensed Entity.

### Development, test, staging, CI versus production

Usage stage does not change the threshold. An organization below USD 1,000,000 Annual Gross Revenue may use WebBotAuth free in development, testing, staging, CI and production under the Small Business License. An organization at or above USD 1,000,000 may use the 30-day evaluation (available once for each organization, including development or a production pilot); after that, continued use in development, testing, staging, CI or production requires a Commercial License — there is no separate free business development exception.

### 30-day evaluation: when does it start and can it be extended?

Every organization, regardless of revenue, may evaluate WebBotAuth free for up to 30 calendar days. The evaluation starts with the organization's first use and may include a production pilot or production environment. The evaluation is available once for each organization. After 30 days, an organization at or above USD 1,000,000 needs a Commercial License for continued use, while an organization below USD 1,000,000 may continue under the Small Business License. There is no automatic extension; contact `sales@codeblinders.dev` if you need more time (any longer evaluation is at the Licensor's discretion and is not guaranteed).

### What happens if revenue crosses USD 1,000,000?

If the Annual Gross Revenue of the Licensee and its Affiliates reaches or exceeds USD 1,000,000 during a measurement period, you must obtain a Commercial License within **30 days from the end of that measurement period**. Existing deployments may continue to operate during that 30-day period. After it, continued use requires a Commercial License. You have an ongoing obligation to monitor revenue and obtain a Commercial License when required; failure to do so is a breach of the Small Business License.

### Non-profit, university, public entity and open-source organizations

There is **no separate exception** for non-profits, universities, public entities or open-source organizations. Such an organization at or above USD 1,000,000 Annual Gross Revenue (consolidated with Affiliates) requires a Commercial License after the 30-day evaluation period; below the threshold it can use the Small Business License free, like any other organization. A company-backed open-source project is measured by the revenue of the company and its Affiliates. Contact `sales@codeblinders.dev` to discuss the use.

### Optional Commercial License below the threshold

Any person or entity, including one below USD 1,000,000 Annual Gross Revenue, may choose a Commercial License if it wants a paid certificate, email support, updates during the paid term or Enterprise terms. Commercial Standard is $199 per year per legal entity and includes unlimited developers within the Licensed Entity, updates and email support; Commercial Enterprise starts from $899 per year with priority support, multi-entity coverage, integration support and custom terms.

### Multiple entities and affiliates

Commercial Standard covers one Licensed Entity (the person or legal entity identified in the certificate or Order Form). Affiliates, subsidiaries and other group entities are not covered unless expressly listed in an Enterprise Order Form or certificate. Contact `sales@codeblinders.dev` for multi-entity Enterprise coverage. Under the Small Business License, the revenue of the Licensee and all Affiliates is consolidated for the threshold test.

### How is compliance verified? Is there telemetry or DRM?

The Small Business License operates on an honor-system and self-certification basis. WebBotAuth does not check, report or verify Annual Gross Revenue; there is no telemetry, DRM, activation, license key or phone-home in the software. The Licensor may request a written certification, signed by an authorized representative, confirming the Licensee's and its Affiliates' Annual Gross Revenue and compliance with the Small Business License; it must be provided within 30 days of the written request and will not be requested more than once per 12 months. Failure to provide it within that period, or any inaccuracy, is a material breach. The Commercial License likewise contains no revenue check, telemetry, DRM, activation, license key or phone-home: compliance is based on self-certification and the Commercial License's records and verification clause (reasonable prior notice during normal business hours, not more than once per 12-month period). Threshold eligibility for free use is governed by the Small Business License, and the Commercial License is available regardless of revenue.

### Paddle invoice, refund and cancellation

Paddle is the merchant of record for purchases completed through Paddle checkout; Paddle calculates applicable taxes and issues the invoice/receipt. The first Commercial purchase can be refunded within 14 days under the [Refund Policy](../site/refunds.html). Renewal fees are generally non-refundable except where Paddle's Refund Policy or applicable law provides otherwise. Cancel future renewals at any time in Paddle through the link in your receipt or the Paddle customer portal; cancellation takes effect at the end of the current paid term, and the perpetual fallback right applies to versions delivered during the paid term. For Enterprise quotes or purchase orders, contact `sales@codeblinders.dev` before checkout. See the [Terms of Service](../site/terms.html) and [Refund Policy](../site/refunds.html).

### Discounts

The launch offer is unchanged: the first five Standard customers get 50% off the first year with code `LAUNCH50` (valid for 30 days after launch). For startups, non-profits or multi-year/Enterprise deals, contact `sales@codeblinders.dev`.

<a id="security-procurement"></a>

## Security and procurement

### How does WebBotAuth run and what does it contact?

WebBotAuth is an in-process .NET library. There is no vendor service, no telemetry, no phone-home and no analytics. The only outbound network call is the HTTPS directory GET performed during key resolution (or when you call the resolver explicitly), subject to your configured timeout, size limits and SSRF protections. The library ships no analytics or cookies. Licensing does not add any network call: Small Business eligibility is self-certified and the library sends no usage or revenue data.

### Is there a license key, DRM, activation or revenue check?

No. There is no license key, activation server, DRM, revenue check, license telemetry or phone-home check in the library. Small Business License use is free under an honor-system and self-certification model and has no certificate or License ID, so Small Business users do not configure `LicenseId`. Commercial license holders must configure their certificate's License ID (`LicenseId`) in the WebBotAuth options they use. This is a required configuration step for Commercial deployments; WebBotAuth does not validate or enforce `LicenseId` at runtime, does not read or transmit it, and `LicenseId` is not a license key. See [README: Commercial License ID in code](../README.md#commercial-license-id-in-code) and the [quickstart](guides/01-quickstart.md).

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

The library runs in your process and sends no data to us. For KMS/HSM signing, `IWebBotAuthAsyncSigner` keeps private keys in your vault or HSM; note the 1.2.0 directory-proof gap for KMS-only agents described in [guide 05](guides/05-kms-hsm-signing.md). For reverse proxies, forwarded headers and egress, see [guide 09](guides/09-reverse-proxy-and-hosting.md) and [guide 12](guides/12-aspnetcore-authorization-rate-limiting.md).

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
- [Pricing](../site/pricing.html) · [Enterprise](../site/enterprise.html) · [Small Business License](../LICENSE-SMALL-BUSINESS.md) · [Commercial License](../LICENSE-COMMERCIAL.md)
