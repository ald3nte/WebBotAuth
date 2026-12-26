# 06 — Distributed replay cache

The default `InMemoryWebBotAuthReplayCache` protects a single process only. With multiple instances, restarts or a load balancer, implement `IWebBotAuthReplayCache` on a shared atomic store.

## 1. Interface

```csharp
public interface IWebBotAuthReplayCache
{
    /// <summary>
    /// Atomically records key until expiresAt. Returns true only for the first caller;
    /// false when the key is already present and unexpired.
    /// </summary>
    ValueTask<bool> TryUseAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);
}
```

The verifier calls `TryUseAsync` only **after** the signature is cryptographically valid and all profile checks pass. Invalid signatures and failed key resolution never consume a nonce.

`key` is already namespaced by the library (`webbotauth:nonce:<keyid>\n<nonce>`); do not re-hash or alter it. If your Redis instance is shared, pass your own deployment-specific `prefix` (for example `"myapp:"`), but do not prepend `webbotauth:` again — the library key already starts with it.

## 2. Redis implementation (StackExchange.Redis)

```bash
dotnet add package StackExchange.Redis
```

```csharp
using StackExchange.Redis;
using WebBotAuth;

public sealed class RedisReplayCache : IWebBotAuthReplayCache
{
    private static readonly TimeSpan MaxTtl = TimeSpan.FromDays(31);
    private readonly IConnectionMultiplexer _redis;
    private readonly TimeProvider _time;
    private readonly string _prefix;

    public RedisReplayCache(IConnectionMultiplexer redis, TimeProvider time, string prefix = "")
    {
        _redis = redis;
        _time = time;
        _prefix = prefix; // optional app-specific namespace; the library key already starts with "webbotauth:nonce:"
    }

    public async ValueTask<bool> TryUseAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var ttl = expiresAt - _time.GetUtcNow();
        if (ttl <= TimeSpan.Zero)
        {
            return false;
        }

        if (ttl > MaxTtl)
        {
            // Defensive guard: align MaxSignatureLifetime/AllowedClockSkew with this bound.
            ttl = MaxTtl;
        }

        var db = _redis.GetDatabase();
        // SET key "1" NX PX <ttl>: atomic, returns true only if the key did not exist.
        return await db.StringSetAsync(_prefix + key, "1", ttl, When.NotExists).ConfigureAwait(false);
    }
}
```

Register it so `UseWebBotAuth` picks it up from DI:

```csharp
using StackExchange.Redis;
using WebBotAuth;

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IConnectionMultiplexer>(
    _ => ConnectionMultiplexer.Connect(builder.Configuration.GetConnectionString("Redis")!));
builder.Services.AddSingleton<IWebBotAuthReplayCache, RedisReplayCache>();

// Later:
app.UseWebBotAuth(options => options.Policy = WebBotAuthRequestPolicy.RequireVerified);
```

`UseWebBotAuth(configure)` resolves `IWebBotAuthKeyResolver`, `IWebBotAuthReplayCache` (and `TimeProvider`, if registered) from `app.ApplicationServices` when the middleware pipeline is built, not per request from `HttpContext.RequestServices`, and passes the resolved cache to the `WebBotAuthMiddleware` constructor. Register the cache as a singleton before calling `UseWebBotAuth`. When constructing `WebBotAuthMiddleware` manually, pass the cache instance to the constructor.

## 3. Correctness and failure policy

- **Atomic NX is required.** Do not implement this as `EXISTS` followed by `SET`; two concurrent requests would both succeed.
- **TTL** must cover the whole period in which the signature could be accepted: the library passes `expiresAt = expires + AllowedClockSkew + 1s`.
- **Failure = fail closed.** If Redis is unavailable, let the exception propagate: the verifier translates it into `replay_cache_unavailable` (`Invalid`). Never catch the exception and return `true` — that silently disables replay protection.
- **Eviction policy:** choose Redis eviction deliberately. With `allkeys-lru`, nonce keys could be evicted early and allow replay. Prefer `noeviction` or `volatile-ttl` with enough memory for the signature lifetime window.
- **Clock:** `TimeProvider` on the API side determines TTL. Ensure NTP/clock sync across app instances; a badly skewed clock shortens or lengthens TTL.
- **Capacity:** estimate `peak requests/second × signature lifetime` for nonce count. For example 100 rps with a 5-minute signature lifetime ≈ 30,000 keys.
- **Multi-region:** use a single authoritative Redis or a strongly consistent store per replay-protection scope; replication lag can allow duplicates.

## 4. Testing

- Two concurrent requests with the same nonce must yield one `Verified` and one `replay_detected`.
- A failed store must yield `replay_cache_unavailable`, never `Verified`.
- A forged request with a stolen nonce but invalid signature must not consume the nonce.

The repository tests include concurrent replay (`Verify_ReplayProtection_ConsumesValidNoncesAtomically_AndIgnoresInvalidAttempts`) and a throwing cache (`ReplayCacheUnavailable`). Add an integration test against your Redis instance before relying on it in production.

## 5. When you do not need nonces

Replay protection is enabled by default (`EnableReplayProtection = true`) and only triggers when the signature carries a nonce (the built-in signer generates one by default). If your agents do not send nonces, signatures remain replayable until `expires`; keep lifetimes short and consider `RequireNonce = true` for stricter policy.
