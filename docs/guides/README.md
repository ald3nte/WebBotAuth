# WebBotAuth Guides

Practical, copy-paste guides for Web Bot Auth in .NET.

| Guide | What it covers |
| --- | --- |
| [01 — Quickstart](01-quickstart.md) | Run the offline demo, install packages, understand the moving parts |
| [02 — Verify requests in ASP.NET Core](02-verify-aspnetcore.md) | Middleware, trust policy, result handling, body limits, production checklist |
| [03 — Sign requests with HttpClient](03-sign-httpclient.md) | `WebBotAuthSigningHandler`, Content-Digest, retries, key rotation, chained signatures |
| [04 — Publish a signed key directory](04-publish-key-directory.md) | Well-known endpoint, key rotation, caching, common mistakes |
| [05 — KMS/HSM signing](05-kms-hsm-signing.md) | Implement `IWebBotAuthAsyncSigner`, signature formats, test with a simulator |
| [06 — Distributed replay cache](06-distributed-replay-cache.md) | Redis `SET NX` implementation, TTL, failure policy, DI |
| [07 — Trust policy and allowlists](07-trust-policy.md) | Agent identifiers, host patterns, custom validators, Appendix B proofs |
| [08 — Content-Digest and error codes](08-content-digest-and-errors.md) | Body buffering limits, full reason-code table, troubleshooting |
| [09 — Reverse proxy and hosting](09-reverse-proxy-and-hosting.md) | Forwarded headers, CDNs, egress, directory caching |
| [10 — Security model and compatibility](10-security-model-and-compatibility.md) | Threat model, defaults, limitations, versions, support policy |

**New here?** Start with [01 — Quickstart](01-quickstart.md). It takes about five minutes and runs entirely offline.
