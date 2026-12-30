# WebBotAuth Guides

Practical, copy-paste guides for Web Bot Auth in .NET.

**New here?** Start with **[00 — Start here](00-start-here.md)**. It explains in plain language what Web Bot Auth is, how it works, where to find agent key directories (with a live list checked 2026-12-28), what to do when an agent does not publish one, and and how the built-in interoperability handles live providers (origin-only headers, legacy directory proofs, short key IDs). Then run the five-minute offline [quickstart](01-quickstart.md).

| Guide | What it covers |
| --- | --- |
| [00 — Start here: brief and agent key directories](00-start-here.md) | Why it exists, how it works, where to get key directory URLs and `AllowedAgentHosts` values, live provider status, missing-directory fallbacks, built-in live compatibility |
| [01 — Quickstart](01-quickstart.md) | Run the offline demo, install packages, understand the moving parts |
| [02 — Verify requests in ASP.NET Core](02-verify-aspnetcore.md) | Middleware, trust policy, result handling, body limits, production checklist |
| [03 — Sign requests with HttpClient](03-sign-httpclient.md) | `WebBotAuthSigningHandler`, Content-Digest, retries, key rotation, chained signatures |
| [04 — Publish a signed key directory](04-publish-key-directory.md) | Well-known endpoint, signed proofs, caching, common mistakes |
| [05 — KMS/HSM signing](05-kms-hsm-signing.md) | Implement `IWebBotAuthAsyncSigner`, local simulator and self-test, Azure Key Vault / AWS KMS facts, directory-proof gap |
| [06 — Distributed replay cache](06-distributed-replay-cache.md) | Redis `SET NX`, TTL, failure policy and DI |
| [07 — Trust policy and allowlists](07-trust-policy.md) | Agent identifiers, host patterns, custom validators, Appendix B proofs |
| [08 — Content-Digest and error codes](08-content-digest-and-errors.md) | Body buffering limits, complete reason-code table and troubleshooting |
| [09 — Reverse proxy and hosting](09-reverse-proxy-and-hosting.md) | Forwarded headers, CDNs, egress, directory caching |
| [10 — Security model and compatibility](10-security-model-and-compatibility.md) | Threat model, defaults, limitations, versions, support policy |
| [11 — Testing WebBotAuth integrations](11-testing.md) | Manual clock, signing handler tests, `WebApplicationFactory`, fake directory without network, scenario table |
| [12 — ASP.NET Core: verified-agent authorization and rate limiting](12-aspnetcore-authorization-rate-limiting.md) | Resource-based policies over the verification result, status codes, per-agent rate limiting, forwarded headers and YARP |
| [FAQ](../FAQ.md) | When not to use WebBotAuth, license fit, security and procurement, compatibility matrix |
