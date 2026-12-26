using System.Collections;

namespace WebBotAuth.StructuredFields;

/// <summary>Token bare item from RFC 9651 Structured Field Values.</summary>
public readonly record struct SfToken(string Value);

/// <summary>Date bare item from RFC 9651, represented as whole UNIX seconds.</summary>
public readonly record struct SfDate(long UnixSeconds);

/// <summary>Ordered parameters of an Item, Inner List or Dictionary member.</summary>
public sealed class SfParameters : IEnumerable<KeyValuePair<string, object?>>
{
    private readonly List<KeyValuePair<string, object?>> _items = new();

    public int Count => _items.Count;

    public object? this[string key]
    {
        get => TryGetValue(key, out var value) ? value : throw new KeyNotFoundException($"Parameter '{key}' was not found.");
        set => Set(key, value);
    }

    public void Add(string key, object? value)
    {
        if (ContainsKey(key))
        {
            throw new ArgumentException($"Parameter '{key}' already exists.", nameof(key));
        }

        _items.Add(new KeyValuePair<string, object?>(key, value));
    }

    public void Set(string key, object? value)
    {
        for (var i = 0; i < _items.Count; i++)
        {
            if (string.Equals(_items[i].Key, key, StringComparison.Ordinal))
            {
                _items[i] = new KeyValuePair<string, object?>(key, value);
                return;
            }
        }

        _items.Add(new KeyValuePair<string, object?>(key, value));
    }

    public bool TryGetValue(string key, out object? value)
    {
        foreach (var item in _items)
        {
            if (string.Equals(item.Key, key, StringComparison.Ordinal))
            {
                value = item.Value;
                return true;
            }
        }

        value = null;
        return false;
    }

    public bool ContainsKey(string key) => TryGetValue(key, out _);

    public bool Remove(string key)
    {
        for (var i = 0; i < _items.Count; i++)
        {
            if (string.Equals(_items[i].Key, key, StringComparison.Ordinal))
            {
                _items.RemoveAt(i);
                return true;
            }
        }

        return false;
    }

    public SfParameters Clone()
    {
        var copy = new SfParameters();
        foreach (var item in _items)
        {
            copy._items.Add(item);
        }

        return copy;
    }

    public IEnumerator<KeyValuePair<string, object?>> GetEnumerator() => _items.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>Base type for a Dictionary member value: an Item or an Inner List.</summary>
public abstract class SfMember
{
    protected SfMember(SfParameters? parameters = null)
    {
        Parameters = parameters ?? new SfParameters();
    }

    public SfParameters Parameters { get; }
}

/// <summary>A bare item with parameters.</summary>
public sealed class SfItem : SfMember
{
    public SfItem(object? bareItem, SfParameters? parameters = null)
        : base(parameters)
    {
        BareItem = bareItem;
    }

    public object? BareItem { get; }
}

/// <summary>An Inner List of Items with parameters.</summary>
public sealed class SfInnerList : SfMember
{
    public SfInnerList(IEnumerable<SfItem> items, SfParameters? parameters = null)
        : base(parameters)
    {
        Items = items.ToArray();
    }

    public IReadOnlyList<SfItem> Items { get; }
}

/// <summary>An ordered Dictionary Structured Field.</summary>
public sealed class SfDictionary : IEnumerable<KeyValuePair<string, SfMember>>
{
    private readonly List<KeyValuePair<string, SfMember>> _members = new();

    public int Count => _members.Count;

    public SfMember this[string key]
    {
        get => TryGetValue(key, out var value) ? value! : throw new KeyNotFoundException($"Dictionary member '{key}' was not found.");
        set => Set(key, value);
    }

    public void Add(string key, SfMember value)
    {
        if (ContainsKey(key))
        {
            throw new ArgumentException($"Dictionary member '{key}' already exists.", nameof(key));
        }

        _members.Add(new KeyValuePair<string, SfMember>(key, value));
    }

    public void Set(string key, SfMember value)
    {
        for (var i = 0; i < _members.Count; i++)
        {
            if (string.Equals(_members[i].Key, key, StringComparison.Ordinal))
            {
                _members[i] = new KeyValuePair<string, SfMember>(key, value);
                return;
            }
        }

        _members.Add(new KeyValuePair<string, SfMember>(key, value));
    }

    public bool TryGetValue(string key, out SfMember? value)
    {
        foreach (var member in _members)
        {
            if (string.Equals(member.Key, key, StringComparison.Ordinal))
            {
                value = member.Value;
                return true;
            }
        }

        value = null;
        return false;
    }

    public bool ContainsKey(string key) => TryGetValue(key, out _);

    public bool Remove(string key)
    {
        for (var i = 0; i < _members.Count; i++)
        {
            if (string.Equals(_members[i].Key, key, StringComparison.Ordinal))
            {
                _members.RemoveAt(i);
                return true;
            }
        }

        return false;
    }

    public IEnumerator<KeyValuePair<string, SfMember>> GetEnumerator() => _members.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
