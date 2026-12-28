using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using WebBotAuth;
using WebBotAuth.AspNetCore;
using WebBotAuth.HttpClient;
using Xunit;

namespace WebBotAuth.Tests;

public sealed class HttpClientAndAspNetCoreTests
{
    private static readonly Uri AgentWellKnownUri = new("https://bot.example/.well-known/http-message-signatures-directory");
    private static readonly Uri ProxyWellKnownUri = new("https://proxy.example/.well-known/http-message-signatures-directory");
    private static readonly DateTimeOffset T0 = new(2026, 7, 15, 9, 30, 0, TimeSpan.Zero);

    private static readonly Lazy<JsonWebKey> BotEdKey = new(WebBotAuthKeyGenerator.GenerateEd25519);
    private static readonly Lazy<JsonWebKey> BotEcKey = new(() => WebBotAuthKeyGenerator.GenerateEc("P-256"));
    private static readonly Lazy<JsonWebKey> ProxyEdKey = new(WebBotAuthKeyGenerator.GenerateEd25519);

    [Fact]
    public async Task SigningHandler_SignsGetAndPostRequests_AndVerifiesEndToEnd()
    {
        var time = new ManualTimeProvider(T0);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentWellKnownUri, BotEdKey.Value.ToPublic());
        var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);

        HttpSignatureMessage? capturedMessage = null;
        string? capturedBodyText = null;
        string? capturedContentType = null;

        var terminal = new StubHttpMessageHandler(async (request, token) =>
        {
            var body = request.Content is not null
                ? await request.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false)
                : null;
            capturedContentType = request.Content?.Headers.ContentType?.ToString();
            capturedBodyText = body is not null ? Encoding.UTF8.GetString(body) : null;
            capturedMessage = HttpSignatureMessage.FromHttpRequestMessage(request);
            capturedMessage.Body = body;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var signingHandler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Key = BotEdKey.Value,
                SignatureAgent = AgentWellKnownUri,
            },
            time,
            terminal);
        using var client = new System.Net.Http.HttpClient(signingHandler);

        // GET without body does not attach Content-Digest by default
        using (var getResponse = await client.GetAsync("https://origin.example/feed?topic=dotnet"))
        {
            Assert.Equal(HttpStatusCode.OK, getResponse.StatusCode);
            Assert.NotNull(capturedMessage);
            Assert.False(capturedMessage!.Headers.Contains(WebBotAuthConstants.ContentDigestHeader));
            var verifiedGet = await verifier.VerifyAsync(capturedMessage);
            Assert.True(verifiedGet.IsVerified, verifiedGet.Signatures.FirstOrDefault()?.Detail);
        }

        // POST with streamed JSON body buffers content, preserves Content-Type, adds Content-Digest, and verifies
        using var streamContent = new StreamContent(new MemoryStream(Encoding.UTF8.GetBytes("{\"action\":\"crawl\"}")));
        streamContent.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using (var postResponse = await client.PostAsync("https://origin.example/ingest?batch=1", streamContent))
        {
            Assert.Equal(HttpStatusCode.OK, postResponse.StatusCode);
            Assert.Equal("{\"action\":\"crawl\"}", capturedBodyText);
            Assert.Equal("application/json; charset=utf-8", capturedContentType);
            Assert.NotNull(capturedMessage);
            Assert.True(capturedMessage!.Headers.Contains(WebBotAuthConstants.ContentDigestHeader));
            var verifiedPost = await verifier.VerifyAsync(capturedMessage);
            Assert.True(verifiedPost.IsVerified, verifiedPost.Signatures.FirstOrDefault()?.Detail);
        }
    }

    [Fact]
    public async Task SigningHandler_NormalizesOriginSignatureAgentToWellKnownDirectory()
    {
        var time = new ManualTimeProvider(T0);
        HttpSignatureMessage? captured = null;
        var terminal = new StubHttpMessageHandler(request =>
        {
            captured = HttpSignatureMessage.FromHttpRequestMessage(request);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var handler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Key = BotEdKey.Value,
                SignatureAgent = new Uri("https://bot.example"),
            },
            time,
            terminal);
        using var client = new System.Net.Http.HttpClient(handler);

        await client.GetAsync("https://origin.example/feed");

        Assert.NotNull(captured);
        Assert.True(captured!.Headers.TryGetValues(WebBotAuthConstants.SignatureAgentHeader, out var values));
        Assert.Equal(
            "sig1=\"https://bot.example/.well-known/http-message-signatures-directory\"",
            Assert.Single(values));
    }

    [Fact]
    public async Task SigningHandler_SupportsShouldSignPredicateEmptyDigestAndChainedHandlers()
    {
        var time = new ManualTimeProvider(T0);
        HttpSignatureMessage? captured = null;

        var terminal = new StubHttpMessageHandler(request =>
        {
            captured = HttpSignatureMessage.FromHttpRequestMessage(request);
            captured.Body = Array.Empty<byte>();
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using var proxyHandler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Key = ProxyEdKey.Value,
                SignatureAgent = ProxyWellKnownUri,
                Signing = new WebBotAuthSigningOptions { Label = "sig2" },
            },
            time,
            terminal);

        using var botHandler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Key = BotEdKey.Value,
                SignatureAgent = AgentWellKnownUri,
                IncludeEmptyContentDigest = true,
                ShouldSign = req => !req.RequestUri!.AbsolutePath.StartsWith("/unsigned", StringComparison.Ordinal),
                Signing = new WebBotAuthSigningOptions { Label = "sig1" },
            },
            time,
            proxyHandler);

        using var client = new System.Net.Http.HttpClient(botHandler);

        // Chained request gets signed by sig1 (with empty Content-Digest) and then sig2 (preserving sig1)
        await client.GetAsync("https://origin.example/signed");
        Assert.NotNull(captured);
        Assert.True(captured!.Headers.Contains(WebBotAuthConstants.ContentDigestHeader));

        var resolver = new InMemoryWebBotAuthKeyResolver()
            .Add(AgentWellKnownUri, BotEdKey.Value.ToPublic())
            .Add(ProxyWellKnownUri, ProxyEdKey.Value.ToPublic());
        var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);
        var chainedResult = await verifier.VerifyAsync(captured);
        Assert.True(chainedResult.IsVerified);
        Assert.Equal(2, chainedResult.Signatures.Count);
        Assert.All(chainedResult.Signatures, sig => Assert.Equal(WebBotAuthOutcome.Verified, sig.Outcome));

        // When ShouldSign returns false for sig1, only sig2 signs
        await client.GetAsync("https://origin.example/unsigned/ping");
        var proxyOnlyResult = await verifier.VerifyAsync(captured!);
        Assert.True(proxyOnlyResult.IsVerified);
        var single = Assert.Single(proxyOnlyResult.Signatures);
        Assert.Equal("sig2", single.Label);
    }

    [Fact]
    public async Task SigningHandler_ValidatesOptionsAndAbsoluteRequestUri()
    {
        Assert.Throws<ArgumentException>(() => new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
        {
            Key = BotEdKey.Value,
            SignatureAgent = new Uri("http://insecure.example/dir"),
        }));

        Assert.Throws<ArgumentException>(() => new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
        {
            SignatureAgent = AgentWellKnownUri,
        }));

        using var handler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Key = BotEdKey.Value,
                SignatureAgent = AgentWellKnownUri,
            },
            innerHandler: new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        using var invoker = new HttpMessageInvoker(handler);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/relative"), CancellationToken.None));
    }

    [Fact]
    public async Task DirectoryEndpoint_ServesSignedWellKnownJwks_VerifiedByDirectoryKeyResolver_AndMiddlewareEndToEnd()
    {
        var time = new ManualTimeProvider(T0);
        var directoryOptions = new WebBotAuthDirectoryEndpointOptions
        {
            SigningKeys = new[] { BotEdKey.Value, BotEcKey.Value },
            CacheMaxAge = TimeSpan.FromMinutes(30),
            LastModified = T0.AddHours(-1),
        };

        // Wire the ASP.NET Core directory endpoint directly into an HttpMessageHandler for WebBotAuthDirectoryKeyResolver.
        var directoryHandler = new StubHttpMessageHandler(async (request, _) =>
        {
            var ctx = CreateHttpContext(request.Method.Method, request.RequestUri!, request);
            await WebBotAuthDirectoryEndpoint.HandleAsync(ctx, directoryOptions, time);
            return ToHttpResponseMessage(ctx);
        });

        using var directoryResolver = new WebBotAuthDirectoryKeyResolver(
            new WebBotAuthDirectoryOptions
            {
                AllowPrivateNetwork = true,
                SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse,
            },
            directoryHandler,
            time);

        // Both published keys carry valid Appendix B possession proofs and resolve as verified!
        foreach (var key in new[] { BotEdKey.Value, BotEcKey.Value })
        {
            var resolution = await directoryResolver.ResolveAsync(AgentWellKnownUri, key.ComputeThumbprint());
            Assert.True(resolution.Status == WebBotAuthKeyResolutionStatus.Found, resolution.Error);
            Assert.True(resolution.ResponseSignatureVerified);
            Assert.Equal(key.ComputeThumbprint(), resolution.Key!.ComputeThumbprint());
        }

        Assert.Equal(1, directoryHandler.Calls); // second lookup came from cache

        // Full end-to-end: HttpClient signs POST -> ASP.NET Core WebBotAuthMiddleware verifies against signed directory -> downstream reads body!
        string? downstreamBody = null;
        WebBotAuthSignatureResult? downstreamSig = null;

        var middleware = new WebBotAuthMiddleware(
            async context =>
            {
                downstreamSig = context.GetPrimaryWebBotAuthSignature();
                using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
                downstreamBody = await reader.ReadToEndAsync();
                context.Response.StatusCode = StatusCodes.Status200OK;
            },
            directoryResolver,
            new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.RequireVerified },
            timeProvider: time);

        var originTransport = new StubHttpMessageHandler(async (request, _) =>
        {
            var ctx = await CreateHttpContextFromRequestAsync(request);
            await middleware.InvokeAsync(ctx);
            return ToHttpResponseMessage(ctx);
        });

        using var signingHandler = new WebBotAuthSigningHandler(
            new WebBotAuthSigningHandlerOptions
            {
                Key = BotEcKey.Value,
                SignatureAgent = AgentWellKnownUri,
            },
            time,
            originTransport);
        using var botClient = new System.Net.Http.HttpClient(signingHandler);

        using var response = await botClient.PostAsync(
            "https://origin.example/protected/data?cursor=abc",
            new StringContent("{\"hello\":\"origin\"}", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("{\"hello\":\"origin\"}", downstreamBody);
        Assert.NotNull(downstreamSig);
        Assert.True(downstreamSig!.DirectoryResponseSigned);
        Assert.Equal(AgentWellKnownUri.AbsoluteUri, downstreamSig.AgentIdentifier);
        Assert.Equal(BotEcKey.Value.ComputeThumbprint(), downstreamSig.KeyId);
    }

    [Fact]
    public async Task DirectoryEndpoint_HandlesCorsHeadOptionsConditionalNotModifiedAndValidation()
    {
        var time = new ManualTimeProvider(T0);
        var options = new WebBotAuthDirectoryEndpointOptions
        {
            SigningKeys = new[] { BotEdKey.Value },
            CacheMaxAge = TimeSpan.Zero,
        };

        // OPTIONS preflight
        var optionsCtx = CreateHttpContext("OPTIONS", AgentWellKnownUri);
        await WebBotAuthDirectoryEndpoint.HandleAsync(optionsCtx, options, time);
        Assert.Equal(StatusCodes.Status204NoContent, optionsCtx.Response.StatusCode);
        Assert.Equal("*", optionsCtx.Response.Headers["Access-Control-Allow-Origin"].ToString());

        // POST -> 405
        var postCtx = CreateHttpContext("POST", AgentWellKnownUri);
        await WebBotAuthDirectoryEndpoint.HandleAsync(postCtx, options, time);
        Assert.Equal(StatusCodes.Status405MethodNotAllowed, postCtx.Response.StatusCode);
        Assert.Equal("GET, HEAD, OPTIONS", postCtx.Response.Headers.Allow.ToString());

        // HEAD -> 200 with headers & empty body, Cache-Control: no-store
        var headCtx = CreateHttpContext("HEAD", AgentWellKnownUri);
        await WebBotAuthDirectoryEndpoint.HandleAsync(headCtx, options, time);
        Assert.Equal(StatusCodes.Status200OK, headCtx.Response.StatusCode);
        Assert.Equal("no-store", headCtx.Response.Headers.CacheControl.ToString());
        Assert.Equal(0, headCtx.Response.Body.Length);
        var etag = headCtx.Response.Headers.ETag.ToString();
        Assert.False(string.IsNullOrEmpty(etag));

        // GET with matching weak/strong If-None-Match -> 304 Not Modified
        var conditionalCtx = CreateHttpContext("GET", AgentWellKnownUri);
        conditionalCtx.Request.Headers.IfNoneMatch = "W/" + etag;
        await WebBotAuthDirectoryEndpoint.HandleAsync(conditionalCtx, options, time);
        Assert.Equal(StatusCodes.Status304NotModified, conditionalCtx.Response.StatusCode);
        Assert.Equal(0, conditionalCtx.Response.Body.Length);

        // Validation rejects empty keys or public-only keys
        var badEmpty = CreateHttpContext("GET", AgentWellKnownUri);
        await Assert.ThrowsAsync<ArgumentException>(() => WebBotAuthDirectoryEndpoint.HandleAsync(
            badEmpty,
            new WebBotAuthDirectoryEndpointOptions { SigningKeys = Array.Empty<JsonWebKey>() },
            time));

        await Assert.ThrowsAsync<ArgumentException>(() => WebBotAuthDirectoryEndpoint.HandleAsync(
            badEmpty,
            new WebBotAuthDirectoryEndpointOptions { SigningKeys = new[] { BotEdKey.Value.ToPublic() } },
            time));
    }

    [Fact]
    public async Task Middleware_HandlesPassThroughRejectionsCustomCallbackOversizedBodyAndDiExtensions()
    {
        var time = new ManualTimeProvider(T0);
        var resolver = new InMemoryWebBotAuthKeyResolver().Add(AgentWellKnownUri, BotEdKey.Value.ToPublic());

        // PassThrough lets unsigned requests reach the endpoint with NotSigned result attached
        var passThroughCalled = false;
        var passThrough = new WebBotAuthMiddleware(
            context =>
            {
                passThroughCalled = true;
                Assert.Equal(WebBotAuthOutcome.NotSigned, context.GetWebBotAuthResult()?.Outcome);
                Assert.Null(context.GetPrimaryWebBotAuthSignature());
                context.Response.StatusCode = StatusCodes.Status200OK;
                return Task.CompletedTask;
            },
            resolver,
            new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.PassThrough },
            timeProvider: time);

        var unsignedCtx = CreateHttpContext("GET", new Uri("https://origin.example/public"));
        await passThrough.InvokeAsync(unsignedCtx);
        Assert.True(passThroughCalled);
        Assert.Equal(StatusCodes.Status200OK, unsignedCtx.Response.StatusCode);

        // RequireVerified rejects unsigned requests with 403, WebBotAuth-Outcome, and Accept-Signature
        var requireVerified = new WebBotAuthMiddleware(
            _ => throw new InvalidOperationException("Must not invoke downstream on unverified request"),
            resolver,
            new WebBotAuthMiddlewareOptions { Policy = WebBotAuthRequestPolicy.RequireVerified },
            timeProvider: time);

        var rejectedCtx = CreateHttpContext("GET", new Uri("https://origin.example/private"));
        await requireVerified.InvokeAsync(rejectedCtx);
        Assert.Equal(StatusCodes.Status403Forbidden, rejectedCtx.Response.StatusCode);
        Assert.Equal("NotSigned", rejectedCtx.Response.Headers["WebBotAuth-Outcome"].ToString());
        Assert.Contains("tag=\"web-bot-auth\"", rejectedCtx.Response.Headers["Accept-Signature"].ToString(), StringComparison.Ordinal);

        // Custom OnRejected callback can write a custom status code
        var customRejected = new WebBotAuthMiddleware(
            _ => Task.CompletedTask,
            resolver,
            new WebBotAuthMiddlewareOptions
            {
                Policy = WebBotAuthRequestPolicy.RequireVerified,
                OnRejected = (ctx, res) =>
                {
                    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    ctx.Response.Headers["X-Reason"] = res.Outcome.ToString();
                    return Task.CompletedTask;
                },
            },
            timeProvider: time);

        var customCtx = CreateHttpContext("GET", new Uri("https://origin.example/private"));
        await customRejected.InvokeAsync(customCtx);
        Assert.Equal(StatusCodes.Status401Unauthorized, customCtx.Response.StatusCode);
        Assert.Equal("NotSigned", customCtx.Response.Headers["X-Reason"].ToString());

        // Oversized body (> MaxBufferedBodyBytes) is not buffered; covered Content-Digest fails closed with ContentDigestBodyMissing
        var smallCapMiddleware = new WebBotAuthMiddleware(
            _ => Task.CompletedTask,
            resolver,
            new WebBotAuthMiddlewareOptions
            {
                Policy = WebBotAuthRequestPolicy.RequireVerified,
                MaxBufferedBodyBytes = 4,
            },
            timeProvider: time);

        var bigBody = Encoding.UTF8.GetBytes("{\"payload\":\"larger-than-four-bytes\"}");
        var signedHeaders = new HttpHeaderCollection();
        signedHeaders.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember("sig1", AgentWellKnownUri));
        var signedModel = HttpSignatureMessage.CreateRequest("POST", new Uri("https://origin.example/upload"), signedHeaders, bigBody);
        WebBotAuthSigner.SignRequest(signedModel, BotEdKey.Value, timeProvider: time);

        var oversizedCtx = CreateHttpContext("POST", new Uri("https://origin.example/upload"), body: bigBody);
        foreach (var (name, values) in signedModel.Headers)
        {
            oversizedCtx.Request.Headers[name] = values.ToArray();
        }

        // Remove Content-Length to exercise the streaming read size limit path too
        oversizedCtx.Request.ContentLength = null;
        await smallCapMiddleware.InvokeAsync(oversizedCtx);
        Assert.Equal(StatusCodes.Status403Forbidden, oversizedCtx.Response.StatusCode);
        Assert.Equal(WebBotAuthReasonCodes.ContentDigestBodyMissing, oversizedCtx.GetWebBotAuthResult()!.Signatures[0].Code);
        Assert.Equal(0, oversizedCtx.Request.Body.Position);

        // DI & IApplicationBuilder extensions
        var emptyServices = new ServiceCollection().BuildServiceProvider();
        var badApp = new ApplicationBuilder(emptyServices);
        Assert.Throws<InvalidOperationException>(() => badApp.UseWebBotAuth());

        var services = new ServiceCollection()
            .AddSingleton<TimeProvider>(time)
            .AddWebBotAuthDirectoryResolver(o => o.AllowPrivateNetwork = true)
            .BuildServiceProvider();
        var app = new ApplicationBuilder(services);
        app.UseWebBotAuthDirectory(new WebBotAuthDirectoryEndpointOptions { SigningKeys = new[] { BotEdKey.Value } }, time);
        app.UseWebBotAuth(o => o.Policy = WebBotAuthRequestPolicy.PassThrough);
        app.Run(ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status202Accepted;
            return Task.CompletedTask;
        });
        var pipeline = app.Build();

        var dirCtx = CreateHttpContext("GET", AgentWellKnownUri);
        await pipeline(dirCtx);
        Assert.Equal(StatusCodes.Status200OK, dirCtx.Response.StatusCode);
        Assert.Equal(WebBotAuthConstants.DirectoryMediaType, dirCtx.Response.ContentType);

        var appCtx = CreateHttpContext("GET", new Uri("https://bot.example/hello"));
        await pipeline(appCtx);
        Assert.Equal(StatusCodes.Status202Accepted, appCtx.Response.StatusCode);
        Assert.Equal(WebBotAuthOutcome.NotSigned, appCtx.GetWebBotAuthResult()?.Outcome);
        if (services is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }

    private static DefaultHttpContext CreateHttpContext(string method, Uri uri, HttpRequestMessage? source = null, byte[]? body = null)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Scheme = uri.Scheme;
        context.Request.Host = uri.IsDefaultPort ? new HostString(uri.Host) : new HostString(uri.Host, uri.Port);
        context.Request.Path = uri.AbsolutePath;
        context.Request.QueryString = new QueryString(uri.Query);
        context.Response.Body = new MemoryStream();
        if (body is not null)
        {
            context.Request.Body = new MemoryStream(body);
            context.Request.ContentLength = body.Length;
        }

        if (source is not null)
        {
            foreach (var (name, values) in source.Headers)
            {
                context.Request.Headers[name] = values.ToArray();
            }

            if (source.Content is not null)
            {
                foreach (var (name, values) in source.Content.Headers)
                {
                    context.Request.Headers[name] = values.ToArray();
                }
            }
        }

        return context;
    }

    private static async Task<DefaultHttpContext> CreateHttpContextFromRequestAsync(HttpRequestMessage request)
    {
        var body = request.Content is not null
            ? await request.Content.ReadAsByteArrayAsync().ConfigureAwait(false)
            : null;
        return CreateHttpContext(request.Method.Method, request.RequestUri!, request, body);
    }

    private static HttpResponseMessage ToHttpResponseMessage(HttpContext context)
    {
        context.Response.Body.Position = 0;
        var bytes = ((MemoryStream)context.Response.Body).ToArray();
        var response = new HttpResponseMessage((HttpStatusCode)context.Response.StatusCode)
        {
            Content = new ByteArrayContent(bytes),
        };
        foreach (var (name, values) in context.Response.Headers)
        {
            if (!response.Headers.TryAddWithoutValidation(name, values.ToArray()))
            {
                response.Content.Headers.TryAddWithoutValidation(name, values.ToArray());
            }
        }

        if (!string.IsNullOrEmpty(context.Response.ContentType))
        {
            response.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(context.Response.ContentType);
        }

        return response;
    }
}
