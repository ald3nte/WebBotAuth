using WebBotAuth;

namespace WebBotAuth.HttpClient;

/// <summary>Configuration for <see cref="WebBotAuthSigningHandler"/>.</summary>
public sealed class WebBotAuthSigningHandlerOptions
{
    /// <summary>WebBotAuth Commercial License ID (for example "WBA-2026-0001") from the license certificate; required configuration step for licensed deployments (not validated or enforced at runtime).</summary>
    public string? LicenseId { get; set; }

    /// <summary>Private JWK used to sign outgoing requests when <see cref="Signer"/> is not configured.</summary>
    public JsonWebKey? Key { get; set; }

    /// <summary>Optional external/asynchronous signer (for example KMS or HSM). Takes precedence when set.</summary>
    public IWebBotAuthAsyncSigner? Signer { get; set; }

    /// <summary>HTTPS URL of the agent's key directory, sent in the Signature-Agent member and used for identifier.</summary>
    public required Uri SignatureAgent { get; set; }

    /// <summary>Signature parameters and covered components. The label is also used for the Signature-Agent member.</summary>
    public WebBotAuthSigningOptions Signing { get; set; } = new();

    /// <summary>Optional predicate; return false to forward a request without signing it.</summary>
    public Func<HttpRequestMessage, bool>? ShouldSign { get; set; }

    /// <summary>Buffer the request body to compute a Content-Digest. Defaults to true.</summary>
    public bool IncludeContentDigest { get; set; } = true;

    /// <summary>Also send a Content-Digest over an empty body when the request has no content. Defaults to false.</summary>
    public bool IncludeEmptyContentDigest { get; set; }

    internal void Validate()
    {
        if (Key is null && Signer is null)
        {
            throw new ArgumentException("Configure either Key or Signer on WebBotAuthSigningHandlerOptions.");
        }

        ArgumentNullException.ThrowIfNull(SignatureAgent);
        ArgumentNullException.ThrowIfNull(Signing);
        if (!WebBotAuthAgentUrls.TryCreate(SignatureAgent, out _, out var error))
        {
            throw new ArgumentException(error, nameof(SignatureAgent));
        }

        Signing.Validate();
    }
}

/// <summary>Signs outgoing HTTP requests with a Web Bot Auth signature (RFC 9421 profile).</summary>
public sealed class WebBotAuthSigningHandler : DelegatingHandler
{
    private static readonly string[] SignedHeaders =
    {
        WebBotAuthConstants.SignatureInputHeader,
        WebBotAuthConstants.SignatureHeader,
        WebBotAuthConstants.SignatureAgentHeader,
        WebBotAuthConstants.ContentDigestHeader,
    };

    private readonly WebBotAuthSigningHandlerOptions _options;
    private readonly TimeProvider _timeProvider;

    public WebBotAuthSigningHandler(WebBotAuthSigningHandlerOptions options, TimeProvider? timeProvider = null, HttpMessageHandler? innerHandler = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
        _timeProvider = timeProvider ?? TimeProvider.System;
        if (innerHandler is not null)
        {
            InnerHandler = innerHandler;
        }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestUri is null || !request.RequestUri.IsAbsoluteUri)
        {
            throw new InvalidOperationException("A Web Bot Auth signed request requires an absolute RequestUri.");
        }

        if (_options.ShouldSign is not null && !_options.ShouldSign(request))
        {
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        byte[]? body = null;
        if (request.Content is not null)
        {
            body = await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            var original = request.Content;
            var replacement = new ByteArrayContent(body);
            foreach (var (name, values) in original.Headers)
            {
                if (!name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    replacement.Headers.TryAddWithoutValidation(name, values);
                }
            }

            request.Content = replacement;
            original.Dispose();
        }
        else if (_options.IncludeEmptyContentDigest)
        {
            body = Array.Empty<byte>();
        }

        var message = HttpSignatureMessage.FromHttpRequestMessage(request);
        message.Body = request.Content is not null
            ? (_options.IncludeContentDigest ? body : null)
            : (_options.IncludeEmptyContentDigest ? body : null);

        if (!WebBotAuthAgentUrls.TryCreate(_options.SignatureAgent, out var normalizedAgent, out var agentError))
        {
            throw new InvalidOperationException(agentError ?? "The configured Signature-Agent URL is invalid.");
        }

        var member = WebBotAuthSigner.FormatSignatureAgentMember(_options.Signing.Label, normalizedAgent!.FetchUri);
        message.Headers.Add(WebBotAuthConstants.SignatureAgentHeader, member);

        var signed = _options.Signer is not null
            ? await WebBotAuthSigner.SignRequestAsync(message, _options.Signer, _options.Signing, _timeProvider, cancellationToken).ConfigureAwait(false)
            : WebBotAuthSigner.SignRequest(message, _options.Key!, _options.Signing, _timeProvider);
        message.CopyHeadersTo(request, SignedHeaders);

        // SignRequest added Content-Digest to the model; make sure the computed value is represented exactly.
        if (signed.ContentDigest is not null)
        {
            if (request.Content is not null)
            {
                request.Content.Headers.Remove(WebBotAuthConstants.ContentDigestHeader);
                request.Content.Headers.TryAddWithoutValidation(WebBotAuthConstants.ContentDigestHeader, signed.ContentDigest);
            }
            else
            {
                request.Headers.Remove(WebBotAuthConstants.ContentDigestHeader);
                request.Headers.TryAddWithoutValidation(WebBotAuthConstants.ContentDigestHeader, signed.ContentDigest);
            }
        }

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
