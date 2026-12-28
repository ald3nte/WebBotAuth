# 08 — Content-Digest, request bodies and error codes

## Content-Digest and bodies

The Web Bot Auth profile does not sign the body directly. To bind the body, the agent sends `Content-Digest` (RFC 9530) and covers `content-digest` in the signature. `WebBotAuthSigningHandler` does this automatically for requests with content (`IncludeContentDigest = true`, default); for a body of `{"order":42}`:

```http
Content-Digest: sha-256=:VJhdw8EvraehsdtTzyPTy9S8vmThzvlQceIHPizv9O0=:
```

Rules and behaviour:

- `Content-Digest` is a Dictionary of algorithm → Byte Sequence Item without parameters, e.g. `sha-256=:...:` or `sha-256=:...:, sha-512=:...:`. `ContentDigest.TryValidate` requires at least one recognized algorithm (`sha-256` or `sha-512`), checks every recognized digest against the content (all must match), and ignores unrecognized algorithm names; a missing/malformed field, a member with parameters, or only unknown algorithms fails with `content_digest_invalid`.
- `WebBotAuthSigner` adds a `sha-256` digest if the message has a body and no `Content-Digest` header, and covers it. If you set a `Content-Digest` yourself before signing, it is used and covered.
- Requests without content (GET/HEAD/DELETE) do not need a digest. `IncludeEmptyContentDigest = true` on the signing handler adds and covers a digest of the empty body.
- In `WebBotAuthMiddleware`, the body is buffered up to `MaxBufferedBodyBytes` (default 1 MiB) and then rewound so downstream handlers can read it. Larger bodies are not buffered; if the signature covers `content-digest`, verification fails with `content_digest_body_missing`. A request without a covered digest is unaffected (body is left to the application).
- Raise `MaxBufferedBodyBytes` only after estimating memory under load (one buffer per concurrent request). For large uploads, design a dedicated endpoint or accept the limit.
- `content-digest` must be covered from the request headers — parameters `req` or `tr` on a request signature are rejected with `content_digest_usage_invalid`.
- Validate that no middleware re-serializes or compresses the request body after the digest is computed.

## Reason codes

`WebBotAuthReasonCodes` values appear in `result.Signatures[i].Code`. Malformed-header and too-many-signatures errors produce a single synthetic signature entry with an empty label. Key material is never included in `Detail`.

| Code | Meaning | Typical cause and fix |
| --- | --- | --- |
| `verified` | Signature valid and policy passed | Success |
| `not_signed` | No `Signature-Input` or `Signature` header | Unsigned traffic (browsers, `ChatGPT-User` search fetcher, third-party/API clients); handle with normal web policy |
| `malformed_headers` | Invalid Structured Field syntax in signature headers | Typos, non-canonical base64, duplicate labels, wrong field type |
| `too_many_signatures` | More signatures than `MaxSignaturesPerMessage` | Reduce signatures or raise limit deliberately |
| `missing_signature_value` | `Signature-Input` label has no `Signature` value | Incomplete headers (proxy truncation, broken client) |
| `unmatched_signature_value` | `Signature` label has no matching `Signature-Input` | Remove extra signature or add matching input |
| `unsupported_message_kind` | A response was signed instead of a request | This profile verifies requests only |
| `missing_required_parameter` | Missing or wrong-typed `created`, `expires`, `keyid` or `tag` | Profile requires integer `created`/`expires` and string `keyid`/`tag` |
| `invalid_parameter` | `created >= expires`, out-of-range timestamp, non-string `alg`, etc. | Fix clock/signing options/parameter types |
| `invalid_keyid` | `keyid` is empty/too long, or not a 43-character base64url SHA-256 thumbprint when `StrictDraft01 = true` | Use a thumbprint or an operator key label (`kid`); strict mode requires a thumbprint |
| `invalid_tag` | `tag` is not `web-bot-auth` | Signer sets the correct tag by default |
| `signature_created_in_future` | `created` is later than `now + AllowedClockSkew` | Synchronize clocks (NTP); check time zones |
| `signature_expired` | `now > expires + AllowedClockSkew` | Generate a fresh signature; check clock skew |
| `lifetime_exceeded` | `expires - created` exceeds `MaxSignatureLifetime` (default 24 h) | Shorten lifetime or raise the limit deliberately |
| `unsupported_algorithm` | Unknown `alg` or algorithm cannot be inferred from key | Use `ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512` or `rsa-v1_5-sha256` |
| `algorithm_not_allowed` | Algorithm forbidden by profile (`hmac-sha256`) or by `AllowedAlgorithms` | Do not use HMAC; adjust allowlist |
| `invalid_nonce` | `nonce` is not a non-empty string or is longer than 1024 characters | Fix nonce generation |
| `nonce_required` | `RequireNonce = true` and no `nonce` in signature | Enable nonce generation on the signer or relax policy |
| `missing_authority_coverage` | Neither `@authority` nor `@target-uri` is covered | Add `@authority` (recommended) to covered components |
| `invalid_signature_agent` | Missing/invalid `Signature-Agent` (not HTTPS, wrong member, parameters, malformed) | Use `sig1="https://bot.example/..."` Dictionary syntax; HTTPS only; no parameters on the member |
| `signature_agent_not_covered` | Signature does not cover its own `signature-agent;key="<label>"` member | Cover `signature-agent;key="label"` (signer does this automatically) |
| `untrusted_signature_agent` | Agent rejected by `AllowedAgentHosts`, `AllowedAgentIdentifiers` or `AgentTrustValidator` | Add the agent to your trust policy if appropriate |
| `invalid_signature_chain` | Signature covering `"signature";key="X"` omits `"signature-input";key="X"` or inner covered components | Use `AdditionalComponents` with `"signature";key="X"` (the signer expands the rest) |
| `content_digest_body_missing` | `content-digest` is covered but the body is unavailable (or exceeded the buffering limit) | Ensure body is present; raise `MaxBufferedBodyBytes` consciously |
| `content_digest_invalid` | `Content-Digest` header missing/malformed or does not match the body | Do not modify the body after signing; recompute digest |
| `content_digest_usage_invalid` | `content-digest` covered with `req` or `tr` on a request | Cover `content-digest` without those parameters |
| `signature_base_error` | Signature base cannot be derived (missing covered header, invalid component parameter, duplicate equivalent component, etc.) | Align covered components with the actual request; duplicate identifier with reordered parameters is rejected per RFC 9421 |
| `key_resolution_failed` | Directory fetch or validation failed (DNS, TLS, timeout, redirect, media type, SSRF block, invalid directory signature) | Check `Signature-Agent` URL, public HTTPS, egress, content type, directory proof |
| `key_not_found` | Directory fetched but no valid key for `keyid` (or key filtered by `use`/`nbf`/`exp`; strict well-known directories require thumbprint `kid`; ambiguous `kid` labels are rejected) | Publish the key; check thumbprint/`kid` and key validity |
| `invalid_key` | Key malformed or resolved key thumbprint/`kid` does not match `keyid` | Fix JWK; use the thumbprint or the exact key label |
| `test_key_rejected` | Key matches a published RFC 9421 test key | Do not use published test keys in production; disable rejection only in tests |
| `incompatible_key` | Key type/curve does not match algorithm | Match key and algorithm (e.g. EC P-256 → `ecdsa-p256-sha256`) |
| `signature_mismatch` | Cryptographic verification failed | Do not modify covered fields after signing; check key and proxy/canonicalization |
| `replay_detected` | Nonce already consumed for this `keyid` | Generate a new nonce/signature per request |
| `replay_cache_unavailable` | Replay cache threw (e.g. Redis down) | Fix store; fail-closed policy rejects the request |

## Troubleshooting workflow

1. **Check HTTP headers first:** `Signature-Input`, `Signature`, `Signature-Agent`, `Content-Digest` exist and are not altered by a proxy.
2. **Run the offline demo** (`docs/guides/01-quickstart.md`) to confirm the library works locally.
3. **Inspect `Outcome` + `Code` + `Detail`** in logs; `Detail` is written for humans and safe to log (it never contains key material).
4. **Map the code:**
   - `NotSigned` → client bug or unsigned traffic;
   - `Invalid` + `invalid_signature_agent`/`signature_agent_not_covered`/`untrusted_signature_agent` → header/trust issue, no fetch needed;
   - `Unverified` + `key_resolution_failed` → directory unreachable or rejected; test fetching the `Signature-Agent` URL from the origin host with `curl -v`;
   - `Unverified` + `key_not_found` → directory fetched, key missing/expired/thumbprint mismatch;
   - `Invalid` + `signature_mismatch` → compare exact method/URI/headers between signer and verifier (reverse proxy, forwarded headers);
   - `Invalid` + `content_digest_*` → body buffering or body mutation issue;
   - `Invalid` + `replay_detected` → same nonce reused; generate new signature.
5. **Reproduce with minimal code** using `HttpSignatureMessage` and `WebBotAuthVerifier` or add a failing test.

## Quick tips

- `HttpSignatureMessage.GetFieldValue(name)` shows the canonicalized field value used by the signature base.
- Header names in covered components must be lowercase (`"content-digest"`, not `"Content-Digest"`).
- Do not cover hop-by-hop headers that proxies rewrite (`connection`, `transfer-encoding`, etc.).
- `@query-param` must occur at most once in the request query to be covered individually; the built-in signer covers only uniquely occurring names by default.
