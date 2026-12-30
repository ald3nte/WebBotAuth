using System.Diagnostics;
using System.Text;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

/// <summary>
/// Regression guard for the quadratic Structured Fields parser. SfDictionary and SfParameters are
/// list-backed with linear TryGetValue/Set scans (src/WebBotAuth/StructuredFields/SfTypes.cs), and
/// ParseDictionary calls ContainsKey then Add/Set while ParseParameters calls Set per parameter, so
/// parse time grows quadratically with member/parameter count. R9A records a generous 32 KiB timing
/// budget on top of the deterministic property tests; the data-structure fix/caps are tracked as
/// R9-FU1 for 1.2.0. If CI noise exceeds the budget, raise the numeric ceiling once with a recorded
/// measurement; never delete or skip these tests.
/// </summary>
public sealed class ParserPerformanceTests
{
    private const int TargetBytes = 32 * 1024;
    private const int MinimumMembers = 4000;
    private const double BudgetMilliseconds = 2000;
    private const int WarmupRuns = 1;
    private const int TimedRuns = 3;

    [Fact]
    public void ParseDictionary_32KiB_MedianWithinBudget()
    {
        var (payload, expectedMembers) = BuildDictionaryPayload(TargetBytes);
        Assert.True(payload.Length >= TargetBytes, $"payload length {payload.Length} is below 32 KiB");

        var median = MeasureMedianMilliseconds(() => SfParser.ParseDictionary(payload).Count, expectedMembers);
        Assert.True(
            median <= BudgetMilliseconds,
            $"32 KiB dictionary parse median {median:F1} ms exceeded the {BudgetMilliseconds:F0} ms budget (members={expectedMembers}). " +
            "The parser is expected to be quadratic until R9-FU1; do not skip or delete this test.");
    }

    [Fact]
    public void ParseParameters_32KiB_MedianWithinBudget()
    {
        var (payload, expectedParameters) = BuildParameterPayload(TargetBytes);
        Assert.True(payload.Length >= TargetBytes, $"payload length {payload.Length} is below 32 KiB");

        var median = MeasureMedianMilliseconds(() => SfParser.ParseItem(payload).Parameters.Count, expectedParameters);
        Assert.True(
            median <= BudgetMilliseconds,
            $"32 KiB parameter list parse median {median:F1} ms exceeded the {BudgetMilliseconds:F0} ms budget (parameters={expectedParameters}). " +
            "The parser is expected to be quadratic until R9-FU1; do not skip or delete this test.");
    }

    private static double MeasureMedianMilliseconds(Func<int> parse, int expectedCount)
    {
        for (var i = 0; i < WarmupRuns; i++)
        {
            Assert.Equal(expectedCount, parse());
        }

        var samples = new double[TimedRuns];
        for (var i = 0; i < TimedRuns; i++)
        {
            var stopwatch = Stopwatch.StartNew();
            var count = parse();
            stopwatch.Stop();
            Assert.Equal(expectedCount, count);
            samples[i] = stopwatch.Elapsed.TotalMilliseconds;
        }

        Array.Sort(samples);
        return samples[samples.Length / 2];
    }

    private static (string Payload, int Count) BuildDictionaryPayload(int targetBytes)
    {
        var builder = new StringBuilder(targetBytes + 64);
        var index = 0;
        while (builder.Length < targetBytes)
        {
            if (index > 0)
            {
                builder.Append(", ");
            }

            AppendThreeLetterKey(builder, index);
            builder.Append("=1");
            index++;
        }

        Assert.True(index >= MinimumMembers, $"dictionary payload only produced {index} members");
        return (builder.ToString(), index);
    }

    private static (string Payload, int Count) BuildParameterPayload(int targetBytes)
    {
        var builder = new StringBuilder(targetBytes + 64);
        builder.Append("item");
        var index = 0;
        while (builder.Length < targetBytes)
        {
            builder.Append(';');
            AppendThreeLetterKey(builder, index);
            builder.Append("=1");
            index++;
        }

        Assert.True(index >= MinimumMembers, $"parameter payload only produced {index} parameters");
        return (builder.ToString(), index);
    }

    private static void AppendThreeLetterKey(StringBuilder builder, int index)
    {
        // Base-26 three-letter lowercase keys: aaa, aab, ..., zzz (17,576 unique keys).
        builder.Append((char)('a' + ((index / 676) % 26)));
        builder.Append((char)('a' + ((index / 26) % 26)));
        builder.Append((char)('a' + (index % 26)));
    }
}
