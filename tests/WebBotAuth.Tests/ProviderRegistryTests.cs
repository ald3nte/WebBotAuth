using System.Text.Json;
using System.Text.RegularExpressions;
using WebBotAuth.ProviderCheck;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class ProviderRegistryTests
{
    [Fact]
    public void Registry_LoadsElevenDirectoryProviders_WithNoValidationErrors()
    {
        var catalog = ProviderCatalog.Load(ProviderCheckTestSupport.ProvidersJsonPath);

        Assert.Equal(1, catalog.SchemaVersion);
        Assert.Equal("2026-12-28", catalog.CheckedOn);
        Assert.Equal(11, catalog.Providers.Count);
        Assert.Empty(catalog.Validate());
        Assert.All(catalog.Providers, provider => Assert.Equal("directory", provider.Status));
    }

    [Fact]
    public void Registry_ExpectedIdsAndHosts_MatchCurrentEcosystem()
    {
        var expected = new (string Id, string Host)[]
        {
            ("chatgpt", "chatgpt.com"),
            ("google-agent", "agent.bot.goog"),
            ("meta", "www.meta.com"),
            ("duckduckgo", "assistbot.duckduckgo.com"),
            ("exa", "crawler.exa.ai"),
            ("parallel", "shapbot.parallel.ai"),
            ("you", "you.com"),
            ("browserbase", "www.browserbase.com"),
            ("muse", "muse.ai"),
            ("fossick", "fossick.bot"),
            ("enfilade", "enfilade.guide"),
        };

        var catalog = ProviderCatalog.Load(ProviderCheckTestSupport.ProvidersJsonPath);
        var actual = catalog.Providers.Select(provider => (provider.Id, provider.Host)).ToArray();

        Assert.Equal(expected, actual);
        Assert.All(
            catalog.Providers,
            provider => Assert.Equal(
                $"https://{provider.Host}/.well-known/http-message-signatures-directory",
                provider.DirectoryUrl));
    }

    public static TheoryData<string, string> InvalidDocuments => new()
    {
        { "bad-schema", BuildRegistry(new[] { ValidProvider() }, schemaVersion: 2) },
        { "bad-date", BuildRegistry(new[] { ValidProvider() }, checkedOn: "2026-13-40") },
        { "empty-providers", BuildRegistry(Array.Empty<Dictionary<string, object?>>()) },
        {
            "duplicate-id",
            BuildRegistry(new[]
            {
                ValidProvider(),
                ValidProvider(id: "demo", host: "two.example", directoryUrl: "https://two.example/.well-known/http-message-signatures-directory"),
            })
        },
        {
            "duplicate-host",
            BuildRegistry(new[]
            {
                ValidProvider(),
                ValidProvider(id: "two", host: "demo.example", directoryUrl: "https://demo.example/other-directory"),
            })
        },
        {
            "duplicate-url",
            BuildRegistry(new[]
            {
                ValidProvider(),
                ValidProvider(id: "two", host: "two.example", docsUrl: "https://two.example/docs"),
            })
        },
        { "http-docs-url", BuildRegistry(new[] { ValidProvider(docsUrl: "http://demo.example/docs") }) },
        { "missing-docs-url", BuildRegistry(new[] { ValidProvider(includeDocsUrl: false) }) },
        { "empty-name", BuildRegistry(new[] { ValidProvider(name: string.Empty) }) },
        { "unknown-status", BuildRegistry(new[] { ValidProvider(status: "none") }) },
        {
            "non-https-directory-url",
            BuildRegistry(new[] { ValidProvider(directoryUrl: "http://demo.example/.well-known/http-message-signatures-directory") })
        },
        { "unknown-json-property", BuildRegistry(new[] { ValidProvider(extra: ("unexpected", "value")) }) },
    };

    [Theory]
    [MemberData(nameof(InvalidDocuments))]
    public void Registry_Validation_RejectsInvalidDocuments(string caseName, string json)
    {
        Assert.False(string.IsNullOrWhiteSpace(caseName));

        if (caseName == "unknown-json-property")
        {
            var exception = Assert.ThrowsAny<JsonException>(() => ProviderCatalog.Parse(json));
            Assert.Contains("unexpected", exception.Message, StringComparison.OrdinalIgnoreCase);
            return;
        }

        var catalog = ProviderCatalog.Parse(json);
        var errors = catalog.Validate();

        Assert.NotEmpty(errors);
    }

    [Fact]
    public void Guide00_ProviderTable_MatchesRegistryBidirectionally()
    {
        var catalog = ProviderCatalog.Load(ProviderCheckTestSupport.ProvidersJsonPath);
        var guidePath = Path.Combine(ProviderCheckTestSupport.FindRepoRoot(), "docs", "guides", "00-start-here.md");
        var table = GuideProviderTableParser.Parse(File.ReadAllText(guidePath));

        Assert.Equal(catalog.CheckedOn, table.CheckedOn);
        Assert.Equal(11, table.Rows.Count);
        Assert.Equal(11, table.Rows.Select(row => row.Host).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Equal(11, table.Rows.Select(row => row.DirectoryUrl).Distinct(StringComparer.OrdinalIgnoreCase).Count());

        var directoryProviders = catalog.Providers.Where(provider => provider.Status == "directory").ToArray();
        Assert.Equal(11, directoryProviders.Length);

        foreach (var provider in directoryProviders)
        {
            var row = Assert.Single(table.Rows, candidate => candidate.Host == provider.Host);
            Assert.Equal(provider.DirectoryUrl, row.DirectoryUrl);
        }

        var registryByHost = catalog.Providers.ToDictionary(provider => provider.Host, StringComparer.Ordinal);
        foreach (var row in table.Rows)
        {
            Assert.True(registryByHost.TryGetValue(row.Host, out var provider), $"Guide host '{row.Host}' is missing from providers.json.");
            Assert.Equal(provider!.DirectoryUrl, row.DirectoryUrl);
            Assert.Equal("directory", provider.Status);
        }
    }

    [Fact]
    public void GuideTableParser_ReadsOnlyPositiveTable_AndStripsCodeTicks()
    {
        var markdown = string.Join(
            "\r\n",
            new[]
            {
                "# Guide",
                string.Empty,
                "### Live directories checked on 2026-12-28",
                string.Empty,
                "| Provider / agent | Directory URL | Host for `AllowedAgentHosts` | What we saw |",
                "| --- | --- | --- | --- |",
                "| **OpenAI — ChatGPT cloud browser** | `https://chatgpt.com/.well-known/http-message-signatures-directory` | `chatgpt.com` | Ed25519 keys |",
                "| Plain Provider | https://plain.example/.well-known/http-message-signatures-directory | plain.example | Signed |",
                string.Empty,
                "Some prose between the tables.",
                string.Empty,
                "### Live directories checked — no directory found at these hosts",
                string.Empty,
                "| Operator / agent | Hosts checked | Result |",
                "| --- | --- | --- |",
                "| **Anthropic** | `claude.ai` | No directory |",
                "| **OpenAI crawlers** | `openai.com` | No directory |",
            });

        var table = GuideProviderTableParser.Parse(markdown);

        Assert.Equal("2026-12-28", table.CheckedOn);
        Assert.Equal(2, table.Rows.Count);
        Assert.Equal("**OpenAI — ChatGPT cloud browser**", table.Rows[0].Provider);
        Assert.Equal("https://chatgpt.com/.well-known/http-message-signatures-directory", table.Rows[0].DirectoryUrl);
        Assert.Equal("chatgpt.com", table.Rows[0].Host);
        Assert.Equal("https://plain.example/.well-known/http-message-signatures-directory", table.Rows[1].DirectoryUrl);
        Assert.Equal("plain.example", table.Rows[1].Host);
        Assert.DoesNotContain(table.Rows, row => row.Host == "claude.ai" || row.Host == "openai.com");
        Assert.DoesNotContain(table.Rows, row => row.Provider.Contains("Anthropic", StringComparison.Ordinal));
    }

    [Fact]
    public void SourceTree_DoesNotReferenceProviderRegistry()
    {
        var srcRoot = Path.Combine(ProviderCheckTestSupport.FindRepoRoot(), "src");
        var files = Directory.EnumerateFiles(srcRoot, "*", SearchOption.AllDirectories)
            .Where(IsSourceFile)
            .Where(file => !IsBuildOutput(file))
            .ToArray();

        Assert.NotEmpty(files);
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("providers.json", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static bool IsSourceFile(string path) =>
        path.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase);

    private static bool IsBuildOutput(string path)
    {
        var segments = path.Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries);
        return segments.Any(segment => segment is "bin" or "obj");
    }

    private static string BuildRegistry(
        IEnumerable<Dictionary<string, object?>> providers,
        int schemaVersion = 1,
        string checkedOn = "2026-12-28")
    {
        return JsonSerializer.Serialize(
            new Dictionary<string, object?>
            {
                ["schemaVersion"] = schemaVersion,
                ["checkedOn"] = checkedOn,
                ["providers"] = providers.ToArray(),
            });
    }

    private static Dictionary<string, object?> ValidProvider(
        string id = "demo",
        string name = "Demo",
        string host = "demo.example",
        string directoryUrl = "https://demo.example/.well-known/http-message-signatures-directory",
        string docsUrl = "https://demo.example/docs",
        string status = "directory",
        string notes = "Demo provider.",
        string[]? aliases = null,
        bool includeDocsUrl = true,
        (string Name, object? Value)? extra = null)
    {
        var provider = new Dictionary<string, object?>
        {
            ["id"] = id,
            ["name"] = name,
            ["host"] = host,
            ["directoryUrl"] = directoryUrl,
            ["status"] = status,
            ["aliases"] = aliases ?? new[] { "Demo" },
            ["notes"] = notes,
        };

        if (includeDocsUrl)
        {
            provider["docsUrl"] = docsUrl;
        }

        if (extra is { } additional)
        {
            provider[additional.Name] = additional.Value;
        }

        return provider;
    }
}

internal sealed record GuideProviderRow(string Provider, string DirectoryUrl, string Host, string WhatWeSaw);

internal sealed record GuideProviderTable(string CheckedOn, IReadOnlyList<GuideProviderRow> Rows);

internal static class GuideProviderTableParser
{
    private static readonly Regex HeadingPattern = new(
        @"^###\s+Live directories checked on\s+(\d{4}-\d{2}-\d{2})\s*$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static GuideProviderTable Parse(string markdown)
    {
        ArgumentNullException.ThrowIfNull(markdown);
        var lines = markdown.Split('\n').Select(line => line.TrimEnd('\r')).ToArray();

        var headingIndex = -1;
        string? checkedOn = null;
        for (var index = 0; index < lines.Length; index++)
        {
            var match = HeadingPattern.Match(lines[index]);
            if (match.Success)
            {
                headingIndex = index;
                checkedOn = match.Groups[1].Value;
                break;
            }
        }

        if (headingIndex < 0)
        {
            throw new FormatException("Heading '### Live directories checked on YYYY-MM-DD' was not found.");
        }

        var tableStart = -1;
        for (var index = headingIndex + 1; index < lines.Length; index++)
        {
            if (IsTableRow(lines[index]))
            {
                tableStart = index;
                break;
            }
        }

        if (tableStart < 0)
        {
            throw new FormatException("No provider table was found after the live-directories heading.");
        }

        var header = SplitRow(lines[tableStart]);
        if (header.Count != 4)
        {
            throw new FormatException("The provider table header must have 4 cells.");
        }

        if (tableStart + 1 >= lines.Length || !IsSeparatorRow(lines[tableStart + 1]))
        {
            throw new FormatException("The provider table separator row is missing.");
        }

        var rows = new List<GuideProviderRow>();
        for (var index = tableStart + 2; index < lines.Length && IsTableRow(lines[index]); index++)
        {
            var cells = SplitRow(lines[index]);
            if (cells.Count != 4)
            {
                throw new FormatException($"The provider table row must have 4 cells: {lines[index]}");
            }

            rows.Add(new GuideProviderRow(
                cells[0],
                StripEnclosingBackticks(cells[1]),
                StripEnclosingBackticks(cells[2]),
                cells[3]));
        }

        return new GuideProviderTable(checkedOn!, rows);
    }

    private static bool IsTableRow(string line)
    {
        var trimmed = line.Trim();
        return trimmed.Length > 0 && trimmed.StartsWith('|');
    }

    private static bool IsSeparatorRow(string line)
    {
        if (!IsTableRow(line))
        {
            return false;
        }

        var cells = SplitRow(line);
        return cells.Count > 0 && cells.All(cell => cell.Length > 0 && cell.All(character => character is '-' or ':' or ' '));
    }

    private static List<string> SplitRow(string line)
    {
        if (line.Contains("\\|", StringComparison.Ordinal))
        {
            throw new FormatException("Escaped pipes are not supported in provider table rows.");
        }

        var trimmed = line.Trim();
        if (!trimmed.StartsWith('|'))
        {
            throw new FormatException($"Not a table row: {line}");
        }

        trimmed = trimmed[1..];
        if (trimmed.EndsWith('|'))
        {
            trimmed = trimmed[..^1];
        }

        return trimmed.Split('|').Select(cell => cell.Trim()).ToList();
    }

    private static string StripEnclosingBackticks(string value)
    {
        return value.Length >= 2 && value[0] == '`' && value[^1] == '`' ? value[1..^1] : value;
    }
}
