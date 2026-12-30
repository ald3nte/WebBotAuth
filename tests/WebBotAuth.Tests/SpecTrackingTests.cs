using System.Reflection;
using System.Text.RegularExpressions;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class SpecTrackingTests
{
    private static readonly Regex BacktickPattern = new("`([^`]+)`", RegexOptions.Compiled);
    private static readonly Regex AnchorPattern = new("^[A-Za-z_][A-Za-z0-9_]*\\.[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.Compiled);

    [Fact]
    public void Matrix_AllTestAnchorsExist()
    {
        var lines = ReadSpecTracking().Split('\n').Select(line => line.TrimEnd('\r')).ToArray();
        var anchoredRows = 0;

        for (var i = 0; i + 1 < lines.Length; i++)
        {
            if (!IsTableRow(lines[i]) || !IsSeparatorRow(lines[i + 1]))
            {
                continue;
            }

            var header = SplitCells(lines[i]);
            var testColumn = Array.IndexOf(header, "Test anchor");
            if (testColumn < 0)
            {
                continue;
            }

            var implementationColumn = Array.IndexOf(header, "Implementation anchor");
            var statusColumn = Array.IndexOf(header, "Status");
            for (var rowIndex = i + 2; rowIndex < lines.Length && IsTableRow(lines[rowIndex]); rowIndex++)
            {
                if (IsSeparatorRow(lines[rowIndex]))
                {
                    continue;
                }

                var cells = SplitCells(lines[rowIndex]);
                Assert.True(cells.Length > testColumn, $"Malformed matrix row: {lines[rowIndex]}");
                var status = statusColumn >= 0 ? cells[statusColumn] : "Conformant";
                var tokens = BacktickPattern.Matches(cells[testColumn]).Select(match => match.Groups[1].Value).ToArray();
                if (!status.Contains("N/A", StringComparison.Ordinal))
                {
                    Assert.True(tokens.Length > 0, $"Matrix row with status '{status}' has no test anchor: {lines[rowIndex]}");
                }

                foreach (var token in tokens)
                {
                    Assert.True(AnchorPattern.IsMatch(token), $"Test anchor '{token}' is not Class.Method: {lines[rowIndex]}");
                    AssertTestMethodExists(token);
                    anchoredRows++;
                }

                Assert.True(implementationColumn < 0 || cells[implementationColumn].Length > 0, $"Matrix row has an empty implementation anchor: {lines[rowIndex]}");
            }
        }

        Assert.True(anchoredRows > 0, "No test anchors were found in the spec-tracking matrix.");
    }

    [Fact]
    public void DraftVectorTests_AllListedInSpecTracking()
    {
        var document = ReadSpecTracking();
        var vectorMethods = typeof(WebBotAuthDraftVectorTests)
            .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
            .Where(method => method.GetCustomAttributes().Any(attribute => attribute.GetType().Name is "FactAttribute" or "TheoryAttribute"))
            .ToArray();

        Assert.NotEmpty(vectorMethods);
        foreach (var method in vectorMethods)
        {
            var anchor = "WebBotAuthDraftVectorTests." + method.Name;
            Assert.True(
                document.Contains("`" + anchor + "`", StringComparison.Ordinal),
                $"Draft vector test '{anchor}' is not listed in docs/spec-tracking.md.");
        }
    }

    [Fact]
    public void ToleranceTable_DocumentsOriginCanonicalizationAsNotDisabledByStrictDraft01()
    {
        var document = ReadSpecTracking();
        var section = ExtractSection(document, "## Tolerances and deviations");

        Assert.Contains("Origin-only", section, StringComparison.Ordinal);
        Assert.Contains("not disabled by `StrictDraft01`", section, StringComparison.Ordinal);
        Assert.Contains("AcceptLegacySignatureAgentString", section, StringComparison.Ordinal);
        Assert.Contains("60 days", section, StringComparison.Ordinal);
        Assert.Contains("weekly", document, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("14 days", document, StringComparison.Ordinal);
    }

    private static void AssertTestMethodExists(string anchor)
    {
        var separator = anchor.IndexOf('.');
        var className = anchor[..separator];
        var methodName = anchor[(separator + 1)..];
        var testClass = typeof(SpecTrackingTests).Assembly.GetType("WebBotAuth.Tests." + className, throwOnError: false);
        Assert.NotNull(testClass);
        var method = testClass!
            .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static)
            .SingleOrDefault(candidate => string.Equals(candidate.Name, methodName, StringComparison.Ordinal));
        Assert.True(method is not null, $"Test anchor '{anchor}' does not exist.");
    }

    private static bool IsTableRow(string line) => line.TrimStart().StartsWith('|');

    private static bool IsSeparatorRow(string line)
    {
        if (!IsTableRow(line))
        {
            return false;
        }

        return SplitCells(line).All(cell => cell.Length > 0 && cell.All(character => character is '-' or ':' or ' '));
    }

    private static string[] SplitCells(string line) => line.Trim().Trim('|').Split('|').Select(cell => cell.Trim()).ToArray();

    private static string ExtractSection(string document, string heading)
    {
        var start = document.IndexOf(heading, StringComparison.Ordinal);
        Assert.True(start >= 0, $"Section '{heading}' was not found in docs/spec-tracking.md.");
        var contentStart = start + heading.Length;
        var nextHeading = document.IndexOf("\n## ", contentStart, StringComparison.Ordinal);
        return nextHeading < 0 ? document[contentStart..] : document[contentStart..nextHeading];
    }

    private static string ReadSpecTracking()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "WebBotAuth.sln")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        var path = Path.Combine(directory!.FullName, "docs", "spec-tracking.md");
        Assert.True(File.Exists(path), $"Expected spec tracking document at '{path}'.");
        return File.ReadAllText(path);
    }
}
