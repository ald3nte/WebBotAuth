# Security Policy

WebBotAuth is a security-critical library. Please report vulnerabilities privately and give us a reasonable opportunity to fix them before public disclosure.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x (latest minor) | Yes — security fixes |
| older versions | Best effort; upgrade to the latest 1.x |

## Runtime and target framework support

| Target framework | Status |
| --- | --- |
| `net10.0` | Supported (recommended) |
| .NET 11 | Supported upstream; uses the `net10.0` assets (exercised by the forward-compat CI job; no `net11.0` package asset) |
| `net8.0` | Best effort only — out of support upstream since 2026-11-10; removal planned for 2.0.0; upgrade to .NET 10 |
| `net9.0` | Best effort only — out of support upstream since 2026-11-10; removal planned for 2.0.0; upgrade to .NET 10 |

The `net8.0` and `net9.0` assets carry no support commitment. See the
[runtime support and retirement policy](README.md#compatibility) in the README
for the canonical policy, notice mechanism and triggers.

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Preferred: use GitHub **private vulnerability reporting** in this repository: **Security → Report a vulnerability**. This creates a private advisory visible only to you and the maintainers.

If private reporting is unavailable, email **`security@codeblinders.dev`** with the subject `WebBotAuth security report`. Never send private keys, production secrets or customer data.

Please include:

- affected package(s) and version(s),
- .NET version and operating system,
- a minimal reproduction or proof of concept,
- impact assessment and any suggested fix,
- whether you plan to publish a write-up.

## What to expect

- Initial acknowledgement: within **2 business days**.
- Triage and severity assessment: within **5 business days**.
- Own code, high/critical: mitigation or workaround within **3 business days**; patched release within **30 days**.
- Third-party dependency (e.g. `BouncyCastle.Cryptography`): patched release within **2 business days after the upstream project publishes a fixed release**; interim mitigation where feasible before that.
- Lower-severity reports and anything depending on upstream/complexity: best effort.
- These are response targets, not contractual SLAs, and may vary with complexity.
- Coordinated disclosure: we will agree a disclosure date with you and credit reporters unless you prefer to remain anonymous. We may request a CVE through GitHub Security Advisories.

## Scope

In scope: the `WebBotAuth`, `WebBotAuth.HttpClient` and `WebBotAuth.AspNetCore` packages and source code in this repository — signature verification bypasses, canonicalization errors, SSRF in the directory resolver, replay protection failures, unsafe defaults, parsing bugs, and denial-of-service issues with realistic impact.

Out of scope: vulnerabilities in third-party services (GitHub, NuGet, Paddle), issues requiring a compromised host or leaked private key, missing allowlists or other documented configuration choices, and reports without a plausible security impact.

## Safe harbour

We welcome good-faith research that follows this policy, avoids privacy violations, data destruction and disruption of services, and does not test against third-party systems without authorization. We will not pursue legal action for research conducted in accordance with this policy.

## Threat model

The structured threat model — assets, adversaries and assumptions, trust boundaries, per-threat mitigations mapped to code and tests, residual risks, secure defaults, SBOM/build provenance and open items — is published in [`docs/security/threat-model.md`](docs/security/threat-model.md). It records honestly that no independent review or certification has been completed.

## Security model and defaults

- SSRF protection blocks loopback, private, link-local, CGNAT, multicast, reserved and transition addresses by default (literal IPs and DNS results).
- Redirects are not followed; directory responses are bounded in time, concurrency, key count and bytes (after decompression).
- Nonces of cryptographically valid signatures are consumed atomically; invalid signatures never consume nonces.
- Published RFC 9421 test keys are rejected by default.
- `hmac-sha256` is rejected by the Web Bot Auth profile.
- Signature lifetime and clock skew are enforced (defaults: 24 h lifetime, 60 s skew).

See `docs/guides/10-security-model-and-compatibility.md` for the full model and limitations.
