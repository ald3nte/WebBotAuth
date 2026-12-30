using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace WebBotAuth.ProviderCheck;

public sealed record ProviderDefinition
{
    public string Id { get; init; } = string.Empty;

    public string Name { get; init; } = string.Empty;

    public string Host { get; init; } = string.Empty;

    public string DirectoryUrl { get; init; } = string.Empty;

    public string DocsUrl { get; init; } = string.Empty;

    public string Status { get; init; } = string.Empty;

    public IReadOnlyList<string> Aliases { get; init; } = Array.Empty<string>();

    public string Notes { get; init; } = string.Empty;
}

public sealed class ProviderCatalog
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
    };

    private static readonly Regex IdPattern = new(
        "^[a-z0-9]+(-[a-z0-9]+)*$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public int SchemaVersion { get; init; }

    public string CheckedOn { get; init; } = string.Empty;

    public IReadOnlyList<ProviderDefinition> Providers { get; init; } = Array.Empty<ProviderDefinition>();

    public static ProviderCatalog Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var catalog = JsonSerializer.Deserialize<ProviderCatalog>(json, SerializerOptions);
        if (catalog is null)
        {
            throw new JsonException("The provider registry root must be a JSON object.");
        }

        return catalog;
    }

    public static ProviderCatalog Load(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("A provider registry path is required.", nameof(path));
        }

        var catalog = Parse(File.ReadAllText(path));
        var errors = catalog.Validate();
        if (errors.Count > 0)
        {
            throw new InvalidDataException("Invalid provider registry: " + string.Join("; ", errors));
        }

        return catalog;
    }

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();

        if (SchemaVersion != 1)
        {
            errors.Add($"schemaVersion must be 1 (was {SchemaVersion}).");
        }

        if (string.IsNullOrWhiteSpace(CheckedOn)
            || !DateOnly.TryParseExact(CheckedOn, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
        {
            errors.Add("checkedOn must be a YYYY-MM-DD date.");
        }

        if (Providers is null || Providers.Count == 0)
        {
            errors.Add("providers must be a non-empty array.");
            return errors;
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var directoryUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var index = 0; index < Providers.Count; index++)
        {
            var provider = Providers[index];
            if (provider is null)
            {
                errors.Add($"providers[{index}] must be an object.");
                continue;
            }

            var label = $"providers[{index}] ('{provider.Id}')";

            if (string.IsNullOrWhiteSpace(provider.Id) || !IdPattern.IsMatch(provider.Id))
            {
                errors.Add($"{label}: id must match ^[a-z0-9]+(-[a-z0-9]+)*$.");
            }
            else if (!ids.Add(provider.Id))
            {
                errors.Add($"{label}: duplicate id '{provider.Id}'.");
            }

            if (string.IsNullOrWhiteSpace(provider.Name))
            {
                errors.Add($"{label}: name is required.");
            }

            if (string.IsNullOrWhiteSpace(provider.Host) || !IsBareDnsHost(provider.Host))
            {
                errors.Add($"{label}: host must be a bare DNS host.");
            }
            else if (!hosts.Add(provider.Host))
            {
                errors.Add($"{label}: duplicate host '{provider.Host}'.");
            }

            if (string.IsNullOrWhiteSpace(provider.DirectoryUrl))
            {
                errors.Add($"{label}: directoryUrl is required.");
            }
            else if (!IsHttpsUrl(provider.DirectoryUrl))
            {
                errors.Add($"{label}: directoryUrl must be an absolute https URL.");
            }
            else if (!directoryUrls.Add(provider.DirectoryUrl))
            {
                errors.Add($"{label}: duplicate directoryUrl '{provider.DirectoryUrl}'.");
            }

            if (string.IsNullOrWhiteSpace(provider.DocsUrl))
            {
                errors.Add($"{label}: docsUrl is required.");
            }
            else if (!IsHttpsUrl(provider.DocsUrl))
            {
                errors.Add($"{label}: docsUrl must be an absolute https URL.");
            }

            if (!string.Equals(provider.Status, "directory", StringComparison.Ordinal))
            {
                errors.Add($"{label}: status must be 'directory'.");
            }

            if (string.IsNullOrWhiteSpace(provider.Notes))
            {
                errors.Add($"{label}: notes is required.");
            }

            if (provider.Aliases is null)
            {
                errors.Add($"{label}: aliases must be an array of non-empty strings.");
            }
            else
            {
                var aliases = new HashSet<string>(StringComparer.Ordinal);
                foreach (var alias in provider.Aliases)
                {
                    if (string.IsNullOrWhiteSpace(alias))
                    {
                        errors.Add($"{label}: aliases must contain non-empty strings.");
                        continue;
                    }

                    if (!aliases.Add(alias))
                    {
                        errors.Add($"{label}: duplicate alias '{alias}'.");
                    }
                }
            }
        }

        return errors;
    }

    private static bool IsHttpsUrl(string value)
    {
        return Uri.TryCreate(value, UriKind.Absolute, out var uri)
            && string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrEmpty(uri.Host);
    }

    private static bool IsBareDnsHost(string value)
    {
        if (value.Length > 253 || value[0] == '.' || value[^1] == '.')
        {
            return false;
        }

        var labels = value.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                return false;
            }

            foreach (var character in label)
            {
                if (!(character is >= 'a' and <= 'z'
                    or >= 'A' and <= 'Z'
                    or >= '0' and <= '9'
                    or '-'))
                {
                    return false;
                }
            }
        }

        return true;
    }
}
