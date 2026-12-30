using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using WebBotAuth;
using WebBotAuth.AspNetCore;
using Xunit;

namespace WebBotAuth.Tests;

[Collection("WebBotAuth diagnostics")]
public sealed class AspNetCoreLoggingTests
{
    private const string Category = "WebBotAuth.AspNetCore.WebBotAuthMiddleware";

    [Fact]
    public async Task DebugLogger_LogsExactlyOneEvent1000PerRequestWithTemplateFields()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var agentUri = new Uri("https://agent.example/directory?tenant=abc");
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, key);
        var time = new ManualTimeProvider(DiagnosticsRequests.T0);

        foreach (var scenario in new[] { "verified", "invalid", "not_signed" })
        {
            using var capture = new DiagnosticsCapture();
            using var provider = new CapturingLoggerProvider();
            using var factory = LoggerFactory.Create(builder =>
            {
                builder.SetMinimumLevel(LogLevel.Debug);
                builder.AddProvider(provider);
            });
            var logger = factory.CreateLogger<WebBotAuthMiddleware>();
            var middleware = new WebBotAuthMiddleware(
                _ => Task.CompletedTask,
                resolver,
                new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.RequireVerified },
                replayCache: null,
                timeProvider: time,
                logger: logger);

            DefaultHttpContext context;
            if (scenario == "verified")
            {
                context = CreateContext(DiagnosticsRequests.CreateSignedRequest(privateKey, agentUri));
            }
            else if (scenario == "invalid")
            {
                var message = DiagnosticsRequests.CreateSignedRequest(privateKey, agentUri);
                DiagnosticsEmissionTests.TamperSignature(message, "sig1");
                context = CreateContext(message);
            }
            else
            {
                context = CreateContext(HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/articles?id=42"), new HttpHeaderCollection()));
            }

            await middleware.InvokeAsync(context);

            var entry = Assert.Single(provider.Entries);
            Assert.Equal(LogLevel.Debug, entry.Level);
            Assert.Equal(1000, entry.EventId.Id);
            Assert.Equal(Category, entry.Category);
            Assert.Null(entry.Exception);
            Assert.Equal(
                new[] { "AgentIdentifier", "Code", "Outcome", "Policy", "SignatureCount" },
                entry.StateValues.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray());

            var activity = capture.SingleActivity("WebBotAuth.Verify");
            var measurement = capture.SingleMeasurement("webbotauth.verification.outcomes");
            Assert.Equal(activity.Tags["webbotauth.outcome"], entry.StateValues["Outcome"]);
            Assert.Equal(activity.Tags["webbotauth.code"], entry.StateValues["Code"]);
            Assert.Equal(activity.Tags["webbotauth.policy"], entry.StateValues["Policy"]);
            Assert.Equal(activity.Tags["webbotauth.signature_count"], entry.StateValues["SignatureCount"]);
            Assert.Equal("require_verified", measurement.Tags["policy"]);
            Assert.Equal(activity.Tags["webbotauth.outcome"], measurement.Tags["outcome"]);
            Assert.Equal(activity.Tags["webbotauth.code"], measurement.Tags["code"]);

            if (scenario == "verified")
            {
                Assert.Equal("verified", entry.StateValues["Outcome"]);
                Assert.Equal("verified", entry.StateValues["Code"]);
                Assert.Equal("require_verified", entry.StateValues["Policy"]);
                Assert.Equal(1, entry.StateValues["SignatureCount"]);
                Assert.Equal("https://agent.example/directory", entry.StateValues["AgentIdentifier"]);
                Assert.Equal("https://agent.example/directory", activity.Tags["webbotauth.agent.identifier"]);
                Assert.Contains("outcome=verified", entry.Message, StringComparison.Ordinal);
                Assert.Contains("agent=https://agent.example/directory", entry.Message, StringComparison.Ordinal);
            }
            else if (scenario == "invalid")
            {
                Assert.Equal("invalid", entry.StateValues["Outcome"]);
                Assert.Equal("signature_mismatch", entry.StateValues["Code"]);
                Assert.Null(entry.StateValues["AgentIdentifier"]);
                Assert.False(activity.Tags.ContainsKey("webbotauth.agent.identifier"));
            }
            else
            {
                Assert.Equal("not_signed", entry.StateValues["Outcome"]);
                Assert.Equal("not_signed", entry.StateValues["Code"]);
                Assert.Null(entry.StateValues["AgentIdentifier"]);
            }
        }
    }

    [Fact]
    public async Task InformationLogger_ProducesNoEntriesForAnyRequest()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var time = new ManualTimeProvider(DiagnosticsRequests.T0);
        using var provider = new CapturingLoggerProvider();
        using var factory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Information);
            builder.AddProvider(provider);
        });
        var logger = factory.CreateLogger<WebBotAuthMiddleware>();
        var middleware = new WebBotAuthMiddleware(
            _ => Task.CompletedTask,
            resolver,
            new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.PassThrough },
            replayCache: null,
            timeProvider: time,
            logger: logger);

        await middleware.InvokeAsync(CreateContext(
            DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri)));
        var tampered = DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri);
        DiagnosticsEmissionTests.TamperSignature(tampered, "sig1");
        await middleware.InvokeAsync(CreateContext(tampered));
        await middleware.InvokeAsync(CreateContext(
            HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/articles?id=42"), new HttpHeaderCollection())));
        var malformedContext = new DefaultHttpContext();
        malformedContext.Request.Method = "GET";
        malformedContext.Request.Host = new HostString(string.Empty);
        await middleware.InvokeAsync(malformedContext);

        Assert.Empty(provider.Entries);
    }

    [Fact]
    public async Task SignatureBaseError_IsCountedOnceWithMiddlewarePolicyAndLoggedOnce()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out _);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var time = new ManualTimeProvider(DiagnosticsRequests.T0);
        using var capture = new DiagnosticsCapture();
        using var provider = new CapturingLoggerProvider();
        using var factory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Debug);
            builder.AddProvider(provider);
        });
        var middleware = new WebBotAuthMiddleware(
            _ => Task.CompletedTask,
            resolver,
            new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.RequireVerified },
            replayCache: null,
            timeProvider: time,
            logger: factory.CreateLogger<WebBotAuthMiddleware>());
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Host = new HostString(string.Empty);

        await middleware.InvokeAsync(context);

        Assert.Equal(WebBotAuthOutcome.Invalid, context.GetWebBotAuthResult()!.Outcome);
        Assert.Equal(WebBotAuthReasonCodes.SignatureBaseError, context.GetWebBotAuthResult()!.Signatures.Single().Code);
        Assert.Empty(capture.VerifyActivities);
        var outcomes = capture.MeasurementsFor("webbotauth.verification.outcomes");
        var measurement = Assert.Single(outcomes);
        Assert.Equal(1, measurement.Value);
        Assert.Equal("invalid", measurement.Tags["outcome"]);
        Assert.Equal("signature_base_error", measurement.Tags["code"]);
        Assert.Equal("require_verified", measurement.Tags["policy"]);
        var entry = Assert.Single(provider.Entries);
        Assert.Equal(1000, entry.EventId.Id);
        Assert.Equal("invalid", entry.StateValues["Outcome"]);
        Assert.Equal("signature_base_error", entry.StateValues["Code"]);
        Assert.Equal("require_verified", entry.StateValues["Policy"]);
        Assert.Equal(1, entry.StateValues["SignatureCount"]);
        Assert.Null(entry.StateValues["AgentIdentifier"]);
        Assert.DoesNotContain("scheme", entry.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Host", entry.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(entry.StateValues.Values, value =>
            value is string text && text.Contains("scheme", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task PassThroughPolicy_EmitsPolicyTagOnActivityAndMeasurement()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        using var capture = new DiagnosticsCapture();
        var middleware = new WebBotAuthMiddleware(
            _ => Task.CompletedTask,
            resolver,
            new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.PassThrough },
            timeProvider: new ManualTimeProvider(DiagnosticsRequests.T0));

        await middleware.InvokeAsync(CreateContext(
            DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri)));

        var activity = capture.SingleActivity("WebBotAuth.Verify");
        Assert.Equal("pass_through", activity.Tags["webbotauth.policy"]);
        var outcome = capture.SingleMeasurement("webbotauth.verification.outcomes");
        Assert.Equal("pass_through", outcome.Tags["policy"]);
    }

    [Fact]
    public async Task UseWebBotAuth_ResolvesLoggerFromLoggerFactoryAndLogs()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var time = new ManualTimeProvider(DiagnosticsRequests.T0);
        using var provider = new CapturingLoggerProvider();
        var services = new ServiceCollection()
            .AddLogging(builder =>
            {
                builder.SetMinimumLevel(LogLevel.Debug);
                builder.AddProvider(provider);
            })
            .AddSingleton<TimeProvider>(time)
            .AddSingleton<IWebBotAuthKeyResolver>(resolver)
            .BuildServiceProvider();
        var app = new ApplicationBuilder(services);
        app.UseWebBotAuth(options => options.Policy = WebBotAuthRequestPolicy.RequireVerified);
        app.Run(context =>
        {
            context.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        });
        var pipeline = app.Build();

        await pipeline(CreateContext(DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri)));

        var entry = Assert.Single(provider.Entries);
        Assert.Equal(Category, entry.Category);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal(1000, entry.EventId.Id);
        Assert.Equal("verified", entry.StateValues["Outcome"]);
        Assert.Equal("require_verified", entry.StateValues["Policy"]);
        ((IDisposable)services).Dispose();
    }

    [Fact]
    public async Task PublicConstructor_WithoutLogger_StillVerifies()
    {
        var key = DiagnosticsRequests.NewPublicEd25519Key(out var privateKey);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(DiagnosticsRequests.AgentUri, key);
        var called = false;
        var middleware = new WebBotAuthMiddleware(
            context =>
            {
                called = true;
                Assert.Equal(WebBotAuthOutcome.Verified, context.GetWebBotAuthResult()?.Outcome);
                return Task.CompletedTask;
            },
            resolver,
            new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.PassThrough },
            timeProvider: new ManualTimeProvider(DiagnosticsRequests.T0));
        var context = CreateContext(DiagnosticsRequests.CreateSignedRequest(privateKey, DiagnosticsRequests.AgentUri));

        await middleware.InvokeAsync(context);

        Assert.True(called);
    }

    private static DefaultHttpContext CreateContext(HttpSignatureMessage message)
    {
        var context = new DefaultHttpContext();
        var uri = message.Uri;
        context.Request.Method = message.Method;
        context.Request.Scheme = uri.Scheme;
        context.Request.Host = uri.IsDefaultPort ? new HostString(uri.Host) : new HostString(uri.Host, uri.Port);
        context.Request.Path = uri.AbsolutePath;
        context.Request.QueryString = new QueryString(uri.Query);
        context.Response.Body = new MemoryStream();
        if (message.Body is { } body)
        {
            context.Request.Body = new MemoryStream(body);
            context.Request.ContentLength = body.Length;
        }

        foreach (var (name, values) in message.Headers)
        {
            context.Request.Headers[name] = values.ToArray();
        }

        return context;
    }
}
