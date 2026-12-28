using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using WebBotAuth;

namespace WebBotAuth.AspNetCore;

/// <summary>Per-request verification state stored on <see cref="HttpContext.Items"/>.</summary>
public static class WebBotAuthHttpContextExtensions
{
    private const string ResultKey = "WebBotAuth.VerificationResult";

    public static WebBotAuthVerificationResult? GetWebBotAuthResult(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(ResultKey, out var value) ? value as WebBotAuthVerificationResult : null;
    }

    public static void SetWebBotAuthResult(this HttpContext context, WebBotAuthVerificationResult result)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(result);
        context.Items[ResultKey] = result;
    }

    public static WebBotAuthSignatureResult? GetPrimaryWebBotAuthSignature(this HttpContext context) =>
        context.GetWebBotAuthResult()?.PrimarySignature;
}

/// <summary>Policy applied by <see cref="WebBotAuthMiddleware"/>.</summary>
public enum WebBotAuthRequestPolicy
{
    /// <summary>Always continue; the verification result is attached for downstream authorization.</summary>
    PassThrough,

    /// <summary>Continue only when at least one signature is Verified; reject other outcomes with 403 and Accept-Signature.</summary>
    RequireVerified,
}

/// <summary>Options for <see cref="WebBotAuthMiddleware"/>.</summary>
public sealed class WebBotAuthMiddlewareOptions
{
    /// <summary>
    /// Optional WebBotAuth Commercial License ID (for example "WBA-2026-0001") for customer records and audit.
    /// Informational only: the library does not validate it, contact any server, or block Community use.
    /// </summary>
    public string? LicenseId { get; set; }

    public WebBotAuthRequestPolicy Policy { get; set; } = WebBotAuthRequestPolicy.PassThrough;

    public WebBotAuthVerificationOptions Verification { get; set; } = new();

    /// <summary>Value of the Accept-Signature field sent with rejected requests. Null omits the field.</summary>
    public string? AcceptSignature { get; set; } =
        "sig1=(\"@authority\" \"@method\" \"@path\" \"signature-agent\";key=\"sig1\");created;expires;keyid;tag=\"web-bot-auth\"";

    /// <summary>HTTP status used when a signed request is rejected. Defaults to 403.</summary>
    public int RejectionStatusCode { get; set; } = StatusCodes.Status403Forbidden;

    /// <summary>Maximum request body bytes buffered so Content-Digest can be validated. Larger bodies are not read.</summary>
    public int MaxBufferedBodyBytes { get; set; } = 1024 * 1024;

    /// <summary>Optional custom rejection handler. It is responsible for writing the response (or continuing the pipeline).</summary>
    public Func<HttpContext, WebBotAuthVerificationResult, Task>? OnRejected { get; set; }
}

/// <summary>Verifies Web Bot Auth request signatures and makes the result available through HttpContext.</summary>
public sealed class WebBotAuthMiddleware
{
    private readonly RequestDelegate _next;
    private readonly WebBotAuthVerifier _verifier;
    private readonly WebBotAuthMiddlewareOptions _options;

    public WebBotAuthMiddleware(
        RequestDelegate next,
        IWebBotAuthKeyResolver resolver,
        WebBotAuthMiddlewareOptions? options = null,
        IWebBotAuthReplayCache? replayCache = null,
        TimeProvider? timeProvider = null)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        ArgumentNullException.ThrowIfNull(resolver);
        _options = options ?? new WebBotAuthMiddlewareOptions();
        if (_options.Policy is not (WebBotAuthRequestPolicy.PassThrough or WebBotAuthRequestPolicy.RequireVerified))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Unknown request policy.");
        }

        if (_options.MaxBufferedBodyBytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxBufferedBodyBytes must not be negative.");
        }

        if (_options.RejectionStatusCode is < 400 or > 599)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "RejectionStatusCode must be a 4xx or 5xx status code.");
        }

        var time = timeProvider ?? TimeProvider.System;
        replayCache ??= new InMemoryWebBotAuthReplayCache(timeProvider: time);
        _verifier = new WebBotAuthVerifier(_options.Verification, resolver, replayCache, time);
    }

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        byte[]? body = null;
        if (context.Request.ContentLength is not { } length || length <= _options.MaxBufferedBodyBytes)
        {
            body = await ReadBodyAsync(context).ConfigureAwait(false);
        }

        WebBotAuthVerificationResult result;
        try
        {
            var message = WebBotAuthRequestFactory.CreateRequestMessage(context, body);
            result = await _verifier.VerifyAsync(message, context.RequestAborted).ConfigureAwait(false);
        }
        catch (SignatureBaseException ex)
        {
            result = new WebBotAuthVerificationResult
            {
                Outcome = WebBotAuthOutcome.Invalid,
                Signatures = new[]
                {
                    new WebBotAuthSignatureResult
                    {
                        Outcome = WebBotAuthOutcome.Invalid,
                        Code = WebBotAuthReasonCodes.SignatureBaseError,
                        Detail = ex.Message,
                    },
                },
            };
        }

        context.SetWebBotAuthResult(result);
        if (_options.Policy == WebBotAuthRequestPolicy.RequireVerified && !result.IsVerified)
        {
            if (_options.OnRejected is not null)
            {
                await _options.OnRejected(context, result).ConfigureAwait(false);
                return;
            }

            if (!context.Response.HasStarted)
            {
                context.Response.StatusCode = _options.RejectionStatusCode;
                context.Response.Headers["WebBotAuth-Outcome"] = result.Outcome.ToString();
                if (_options.AcceptSignature is not null)
                {
                    context.Response.Headers["Accept-Signature"] = _options.AcceptSignature;
                }
            }

            return;
        }

        await _next(context).ConfigureAwait(false);
    }

    private async Task<byte[]?> ReadBodyAsync(HttpContext context)
    {
        var request = context.Request;
        if (request.ContentLength is 0)
        {
            return Array.Empty<byte>();
        }

        request.EnableBuffering();
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            var read = await request.Body.ReadAsync(chunk, context.RequestAborted).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > _options.MaxBufferedBodyBytes)
            {
                if (request.Body.CanSeek)
                {
                    request.Body.Position = 0;
                }

                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        if (request.Body.CanSeek)
        {
            request.Body.Position = 0;
        }

        return buffer.ToArray();
    }
}

/// <summary>Registration and pipeline helpers for Web Bot Auth in ASP.NET Core.</summary>
public static class WebBotAuthApplicationBuilderExtensions
{
    /// <summary>Registers a singleton <see cref="WebBotAuthDirectoryKeyResolver"/> as <see cref="IWebBotAuthKeyResolver"/>.</summary>
    public static IServiceCollection AddWebBotAuthDirectoryResolver(this IServiceCollection services, Action<WebBotAuthDirectoryOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<IWebBotAuthKeyResolver>(serviceProvider =>
        {
            var options = new WebBotAuthDirectoryOptions();
            configure?.Invoke(options);
            var timeProvider = serviceProvider.GetService<TimeProvider>();
            return new WebBotAuthDirectoryKeyResolver(options, handler: null, timeProvider);
        });
        return services;
    }

    /// <summary>Adds the verification middleware using the registered <see cref="IWebBotAuthKeyResolver"/>.</summary>
    public static IApplicationBuilder UseWebBotAuth(this IApplicationBuilder app, Action<WebBotAuthMiddlewareOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        var resolver = app.ApplicationServices.GetService<IWebBotAuthKeyResolver>()
            ?? throw new InvalidOperationException("Register an IWebBotAuthKeyResolver (for example AddWebBotAuthDirectoryResolver) before calling UseWebBotAuth.");
        var replayCache = app.ApplicationServices.GetService<IWebBotAuthReplayCache>();
        var timeProvider = app.ApplicationServices.GetService<TimeProvider>();
        return app.UseWebBotAuth(resolver, configure, replayCache, timeProvider);
    }

    /// <summary>Adds the verification middleware with an explicit resolver.</summary>
    public static IApplicationBuilder UseWebBotAuth(
        this IApplicationBuilder app,
        IWebBotAuthKeyResolver resolver,
        Action<WebBotAuthMiddlewareOptions>? configure = null,
        IWebBotAuthReplayCache? replayCache = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(resolver);
        var options = new WebBotAuthMiddlewareOptions();
        configure?.Invoke(options);
        return app.Use(next => new WebBotAuthMiddleware(next, resolver, options, replayCache, timeProvider).InvokeAsync);
    }
}

internal static class WebBotAuthRequestFactory
{
    public static HttpSignatureMessage CreateRequestMessage(HttpContext context, byte[]? body)
    {
        var request = context.Request;
        var scheme = request.Scheme;
        var host = request.Host.Value;
        if (string.IsNullOrEmpty(scheme) || string.IsNullOrEmpty(host))
        {
            throw new SignatureBaseException("The request has no scheme or Host header.");
        }

        var uriText = scheme + "://" + host + request.PathBase.ToUriComponent() + request.Path.ToUriComponent() + request.QueryString.ToUriComponent();
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out var uri))
        {
            throw new SignatureBaseException("The request URI could not be constructed from the scheme, Host and path.");
        }

        var headers = new HttpHeaderCollection();
        foreach (var (name, values) in request.Headers)
        {
            headers.Set(name, values.Select(value => value ?? string.Empty).ToArray());
        }

        return HttpSignatureMessage.CreateRequest(request.Method, uri, headers, body);
    }
}
