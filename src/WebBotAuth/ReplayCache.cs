namespace WebBotAuth;

/// <summary>Atomic store for nonces already used by verified signatures.</summary>
public interface IWebBotAuthReplayCache
{
    /// <summary>
    /// Atomically records <paramref name="key"/> until <paramref name="expiresAt"/>.
    /// Returns true only for the first caller; false when the key is already present and unexpired.
    /// </summary>
    ValueTask<bool> TryUseAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);
}

/// <summary>Process-local atomic replay cache. Distributed deployments must supply a shared atomic implementation.</summary>
public sealed class InMemoryWebBotAuthReplayCache : IWebBotAuthReplayCache
{
    private readonly object _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;
    private readonly int _maxEntries;
    private int _admissionsSinceCleanup;

    public InMemoryWebBotAuthReplayCache(int maxEntries = 100_000, TimeProvider? timeProvider = null)
    {
        if (maxEntries < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxEntries));
        }

        _maxEntries = maxEntries;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    public ValueTask<bool> TryUseAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        cancellationToken.ThrowIfCancellationRequested();
        var now = _timeProvider.GetUtcNow();
        if (expiresAt <= now)
        {
            // There is no unexpired signature left to protect. Keep the storage bounded and do not reject.
            return ValueTask.FromResult(true);
        }

        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var existing))
            {
                if (existing > now)
                {
                    return ValueTask.FromResult(false);
                }

                _entries.Remove(key);
            }

            if (_entries.Count >= _maxEntries || ++_admissionsSinceCleanup >= 256)
            {
                _admissionsSinceCleanup = 0;
                RemoveExpired(now);
                if (_entries.Count >= _maxEntries)
                {
                    RemoveSoonestExpiry();
                }
            }

            _entries[key] = expiresAt;
            return ValueTask.FromResult(true);
        }
    }

    private void RemoveExpired(DateTimeOffset now)
    {
        List<string>? expired = null;
        foreach (var (key, expiry) in _entries)
        {
            if (expiry <= now)
            {
                (expired ??= new List<string>()).Add(key);
            }
        }

        if (expired is null)
        {
            return;
        }

        foreach (var key in expired)
        {
            _entries.Remove(key);
        }
    }

    private void RemoveSoonestExpiry()
    {
        string? victim = null;
        var earliest = DateTimeOffset.MaxValue;
        foreach (var (key, expiry) in _entries)
        {
            if (expiry < earliest)
            {
                earliest = expiry;
                victim = key;
            }
        }

        if (victim is not null)
        {
            _entries.Remove(victim);
        }
    }
}
