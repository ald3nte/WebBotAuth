# Observability and diagnostics

WebBotAuth ships telemetry-free, opt-in diagnostics built on the .NET BCL
`System.Diagnostics.ActivitySource` and `System.Diagnostics.Metrics.Meter`, plus
structured `Debug` logging in `WebBotAuth.AspNetCore`. The library sends no
telemetry anywhere and adds no OpenTelemetry or logging package references;
exporting data is entirely up to your application.

## Stable names

```csharp
public static class WebBotAuthDiagnostics
{
    public const string ActivitySourceName = "WebBotAuth";
    public const string MeterName = "WebBotAuth";
}
```

The `ActivitySource` and `Meter` (and all instruments) are rooted for the
process lifetime and carry the library's informational version. Instrument
names, tag keys and bounded values below are a tested contract — treat renames
as breaking changes.

## Activities

All activities use `ActivityKind.Internal`, have no events or links, and only
write tags/status when `Activity.IsAllDataRequested` is true.

| Activity | Started | Tags (exact key : type) | Status |
| --- | --- | --- | --- |
| `WebBotAuth.Verify` | Top of `WebBotAuthVerifier.VerifyAsync`, after argument/cancellation guards, including `NotSigned` | `webbotauth.outcome` : string; `webbotauth.code` : string; `webbotauth.policy` : string; `webbotauth.signature_count` : int; `webbotauth.agent.identifier` : string **only when `outcome=verified`** (normalized identifier, query removed) | Unset for `verified`/`not_signed`; `Error` with fixed description `verification failed` for `invalid`/`unverified` |
| `WebBotAuth.DirectoryFetch` | First line of a real directory fetch, before waiting for a fetch slot; never on cache hits, negative-cache hits or coalesced waiters | `webbotauth.directory.result` : string; `webbotauth.directory.conditional` : bool; `webbotauth.directory.http_status_code` : int (only when an HTTP response exists); `webbotauth.directory.key_count` : int (only `result=ok`); `webbotauth.directory.failure` : string (only `result=failed`) | Unset for `ok`/`not_modified`; `Error` with fixed description `directory fetch failed` for `failed` |

Coalesced directory waiters share one fetch task started by one caller: that
caller's `DirectoryFetch` span is a child of its `Verify` span; the other
waiters get their own `Verify` span and no `DirectoryFetch` span.

## Metrics

Instruments live on `Meter("WebBotAuth")` with unit conventions matching
OpenTelemetry.

| Instrument | Type / unit | Tags | Emission |
| --- | --- | --- | --- |
| `webbotauth.verification.outcomes` | `Counter<long>` `{verification}` | `outcome`, `code`, `policy` | +1 per normal `VerifyAsync` return; +1 for each middleware-synthesized `signature_base_error` result (never both for one request); cancellations/exceptions emit none |
| `webbotauth.verification.duration` | `Histogram<double>` `s` | `outcome` | Once per normal `VerifyAsync` return |
| `webbotauth.replay` | `Counter<long>` `{check}` | `result` | Only when replay protection is consulted (nonce present, protection enabled, signature valid): `accepted`, `replayed`, or `unavailable` |
| `webbotauth.directory.cache` | `Counter<long>` `{lookup}` | `state` | `hit` (fresh entry), `negative` (unexpired negative entry), `stale_on_error` (stale key returned as fallback, can accompany `negative`/`miss`), `miss` (network path including literal-IP precheck and coalesced waiters). Early invalid URL/key-id returns emit none |
| `webbotauth.directory.fetches` | `Counter<long>` `{fetch}` | `result`; `failure` only when `failed`; `http_status_code` (int) only when `failure=http_status` | Once per completing directory fetch; plus `failed/blocked_address` for the literal-IP precheck and `failed/other` for the resolver outer catch (those two have no span/histogram) |
| `webbotauth.directory.fetch.duration` | `Histogram<double>` `s` | `result` only | Once per completing directory fetch, including `slot_timeout`; count matches `fetches` except the `blocked_address` and outer-catch `other` cases |

### Bounded values

| Field | Values |
| --- | --- |
| `outcome` / `webbotauth.outcome` | `not_signed`, `verified`, `invalid`, `unverified` |
| `code` / `webbotauth.code` | `verified` when verified, `not_signed` when `NotSigned`, otherwise the first signature result matching the aggregate outcome — one of the public `WebBotAuthReasonCodes` constants |
| `policy` / `webbotauth.policy` | `direct` (public verifier constructor), `pass_through`, `require_verified` (middleware) |
| directory `result` | `ok`, `not_modified`, `failed` |
| cache `state` | `hit`, `negative`, `stale_on_error`, `miss` |
| replay `result` | `accepted`, `replayed`, `unavailable` |
| directory `failure` | `http_status`, `timeout`, `slot_timeout`, `content_type`, `too_large`, `invalid_json`, `invalid_key`, `proof_invalid`, `blocked_address`, `network`, `other` |

## Redaction guarantees

Diagnostics never tag, record or log headers, bodies, signature/signature-input,
nonces, labels, key ids, full URLs/queries, `Detail`, resolver `Error` text,
exception objects/messages, or unverified agent identifiers. Status
descriptions are fixed strings.

- A verified agent identifier appears only as `webbotauth.agent.identifier` on
  the `WebBotAuth.Verify` activity and as the `AgentIdentifier` field of the
  ASP.NET Core `Debug` log. It is never placed on the directory fetch activity
  or on any metric tag.
- When no `ActivityListener` is attached, `StartActivity` returns `null` and no
  activity is created. When an instrument is disabled, no tag list is built.
- Diagnostics are side-effect free: outcomes, ordering, cryptography and error
  text are unchanged by listeners or logging.

## ASP.NET Core logging

`WebBotAuthMiddleware` writes at most one log entry per request, at `Debug`
level, with a fixed template and EventId `1000`:

```text
WebBotAuth verification completed: outcome={Outcome} code={Code} policy={Policy} signatures={SignatureCount} agent={AgentIdentifier}
```

- Category: `WebBotAuth.AspNetCore.WebBotAuthMiddleware` (`ILoggerFactory`
  resolved from application services; no extra registration is needed).
- `AgentIdentifier` is set only when the outcome is `verified`; otherwise it is
  `null`. `KeyId`, `Detail`, headers, bodies, nonces and exceptions are never
  logged.
- With the default `Information` filter nothing is formatted or written. To
  opt in:

```csharp
builder.Logging.AddFilter("WebBotAuth.AspNetCore.WebBotAuthMiddleware", LogLevel.Debug);
```

There are no directory-endpoint logs; directory behavior is covered by traces
and metrics.

## OpenTelemetry wiring (copy-paste)

Add the OpenTelemetry packages to your application (not to WebBotAuth) and
subscribe to the source and meter names:

```csharp
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using WebBotAuth;

builder.Services.AddOpenTelemetry()
    .WithTracing(tracing => tracing
        .AddSource(WebBotAuthDiagnostics.ActivitySourceName)
        .AddOtlpExporter())
    .WithMetrics(metrics => metrics
        .AddMeter(WebBotAuthDiagnostics.MeterName)
        .AddOtlpExporter());
```

Any `ActivityListener`/`MeterListener` or OpenTelemetry configuration works
the same way; no SDK, exporter, or sample package is shipped by this repository.
