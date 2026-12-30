using System.Diagnostics;
using System.Net;
using System.Reflection;
using WebBotAuth;
using WebBotAuth.AspNetCore;
using WebBotAuth.HttpClient;
using Xunit;

namespace WebBotAuth.Tests;

[Collection("WebBotAuth diagnostics")]
public sealed class DiagnosticsContractTests : IDisposable
{
    private readonly DiagnosticsCapture _capture;

    public DiagnosticsContractTests()
    {
        _capture = new DiagnosticsCapture();
    }

    public void Dispose() => _capture.Dispose();

    [Fact]
    public void PublicSurface_ExposesOnlyTheTwoNameConstants()
    {
        Assert.Equal("WebBotAuth", WebBotAuthDiagnostics.ActivitySourceName);
        Assert.Equal("WebBotAuth", WebBotAuthDiagnostics.MeterName);

        var fields = typeof(WebBotAuthDiagnostics)
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly);
        Assert.Equal(
            new[] { "ActivitySourceName", "MeterName" },
            fields.Select(field => field.Name).OrderBy(name => name, StringComparer.Ordinal).ToArray());
        Assert.All(fields, field => Assert.True(field.IsLiteral));
        Assert.DoesNotContain(
            typeof(WebBotAuthDiagnostics).GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly),
            method => !method.IsSpecialName);
    }

    [Fact]
    public void Instruments_AreTheExactSixPinnedNamesTypesAndUnits()
    {
        var expected = new Dictionary<string, (string Type, string? Unit)>(StringComparer.Ordinal)
        {
            ["webbotauth.verification.outcomes"] = ("Counter<long>", "{verification}"),
            ["webbotauth.verification.duration"] = ("Histogram<double>", "s"),
            ["webbotauth.replay"] = ("Counter<long>", "{check}"),
            ["webbotauth.directory.cache"] = ("Counter<long>", "{lookup}"),
            ["webbotauth.directory.fetches"] = ("Counter<long>", "{fetch}"),
            ["webbotauth.directory.fetch.duration"] = ("Histogram<double>", "s"),
        };

        var actual = _capture.Instruments
            .Where(instrument => instrument.Name.StartsWith("webbotauth.", StringComparison.Ordinal))
            .ToDictionary(instrument => instrument.Name, StringComparer.Ordinal);
        Assert.Equal(expected.Keys.OrderBy(name => name, StringComparer.Ordinal), actual.Keys.OrderBy(name => name, StringComparer.Ordinal));
        foreach (var (name, definition) in expected)
        {
            Assert.Equal(definition.Type, actual[name].TypeName);
            Assert.Equal(definition.Unit, actual[name].Unit);
        }

        Assert.DoesNotContain(actual.Keys, name => name.Contains("entries", StringComparison.OrdinalIgnoreCase) || name.Contains("count", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task ActivityNamesAndKind_ArePinned()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var verifier = DiagnosticsRequests.CreateVerifier(resolver);
        var message = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);

        var result = await verifier.VerifyAsync(message);

        Assert.Equal(WebBotAuthOutcome.Verified, result.Outcome);
        var activity = _capture.SingleActivity("WebBotAuth.Verify");
        Assert.Equal(ActivityKind.Internal, activity.Kind);
        Assert.Empty(_capture.FetchActivities);
        Assert.Equal(0, activity.EventCount);
        Assert.Equal(0, activity.LinkCount);
    }

    [Fact]
    public void TagKeysAndValueSets_AreClosedAndMirroredByLogHelpers()
    {
        var outcomes = new HashSet<string>(StringComparer.Ordinal)
        {
            "not_signed", "verified", "invalid", "unverified",
        };
        foreach (var outcome in Enum.GetValues<WebBotAuthOutcome>())
        {
            var value = WebBotAuthDiagnostics.ToTagValue(outcome);
            Assert.Contains(value, outcomes);
            Assert.Equal(value, WebBotAuthLogValues.Outcome(outcome));
        }

        Assert.Equal(WebBotAuthDiagnostics.PolicyPassThrough, WebBotAuthLogValues.Policy(WebBotAuthRequestPolicy.PassThrough));
        Assert.Equal(WebBotAuthDiagnostics.PolicyRequireVerified, WebBotAuthLogValues.Policy(WebBotAuthRequestPolicy.RequireVerified));

        var reasonCodes = typeof(WebBotAuthReasonCodes)
            .GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral && field.FieldType == typeof(string))
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToArray();
        Assert.NotEmpty(reasonCodes);
        Assert.Equal(35, reasonCodes.Length);
        Assert.Contains(WebBotAuthReasonCodes.Verified, reasonCodes);
        Assert.Contains(WebBotAuthReasonCodes.NotSigned, reasonCodes);

        foreach (var code in reasonCodes)
        {
            WebBotAuthVerificationResult result;
            if (code == WebBotAuthReasonCodes.Verified)
            {
                result = new WebBotAuthVerificationResult
                {
                    Outcome = WebBotAuthOutcome.Verified,
                    Signatures = new[] { new WebBotAuthSignatureResult { Outcome = WebBotAuthOutcome.Verified, Code = code } },
                };
            }
            else if (code == WebBotAuthReasonCodes.NotSigned)
            {
                result = new WebBotAuthVerificationResult { Outcome = WebBotAuthOutcome.NotSigned };
            }
            else
            {
                result = new WebBotAuthVerificationResult
                {
                    Outcome = WebBotAuthOutcome.Invalid,
                    Signatures = new[] { new WebBotAuthSignatureResult { Outcome = WebBotAuthOutcome.Invalid, Code = code } },
                };
            }

            Assert.Equal(code, WebBotAuthDiagnostics.ResolveAggregateCode(result));
            Assert.Equal(code, WebBotAuthLogValues.Code(result));
            Assert.Equal(WebBotAuthDiagnostics.ResolveAggregateCode(result), WebBotAuthLogValues.Code(result));
        }
    }

    [Fact]
    public async Task SigningHandler_EmitsNoWebBotAuthActivitiesOrMeasurements()
    {
        var key = WebBotAuthKeyGenerator.GenerateEd25519();
        using var signingHandler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Key = key,
                SignatureAgent = DiagnosticsRequests.AgentUri,
            },
            new ManualTimeProvider(DiagnosticsRequests.T0),
            new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        using var client = new System.Net.Http.HttpClient(signingHandler);

        _capture.Clear();
        using var response = await client.GetAsync("https://origin.example/feed");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(_capture.Activities);
        Assert.Empty(_capture.Measurements);
    }
}
