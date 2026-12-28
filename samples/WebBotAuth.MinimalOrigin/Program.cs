using WebBotAuth;
using WebBotAuth.AspNetCore;

// Minimal Web Bot Auth origin:
// - publishes a signed key directory at /.well-known/http-message-signatures-directory
// - verifies signed requests on /protected
//
// This sample generates an ephemeral key and allows loopback directory fetches ONLY when
// WEBBOTAUTH_ALLOW_PRIVATE_NETWORK=true (development). In production provide a key via
// WEBBOTAUTH_KEY_FILE (or KMS/HSM), keep AllowPrivateNetwork=false and configure
// WEBBOTAUTH_ALLOWED_AGENT_HOSTS as a comma-separated list of exact provider hosts, e.g. "chatgpt.com" (check the provider documentation).

var key = LoadOrCreateKey();
Console.WriteLine("Public JWKS published at /.well-known/http-message-signatures-directory:");
Console.WriteLine(new JsonWebKeySet(new[] { key.ToPublic() }).ToJson());

var allowedHosts = (Environment.GetEnvironmentVariable("WEBBOTAUTH_ALLOWED_AGENT_HOSTS") ?? string.Empty)
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
var allowPrivateNetwork = string.Equals(
    Environment.GetEnvironmentVariable("WEBBOTAUTH_ALLOW_PRIVATE_NETWORK"),
    "true",
    StringComparison.OrdinalIgnoreCase);

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddWebBotAuthDirectoryResolver(options =>
    {
        options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse;
        options.AllowPrivateNetwork = allowPrivateNetwork; // keep false in production
    });

var app = builder.Build();

app.UseWebBotAuthDirectory(new WebBotAuthDirectoryEndpointOptions
{
    SigningKeys = new[] { key },
    CacheMaxAge = TimeSpan.FromMinutes(5),
});

app.UseWebBotAuth(options =>
{
    options.Policy = WebBotAuthRequestPolicy.RequireVerified;
    // Optional strictness: uncomment if your agents always send a nonce.
    // options.Verification.RequireNonce = true;

    if (allowedHosts.Length > 0)
    {
        options.Verification.AllowedAgentHosts = allowedHosts;
    }
    else
    {
        options.Verification.AgentTrustValidator = agent => agent.IsWellKnown;
        Console.WriteLine("WEBBOTAUTH_ALLOWED_AGENT_HOSTS is not set - allowing any well-known agent directory. Set an allowlist in production.");
    }
});

app.MapGet("/protected", (HttpContext context) =>
{
    var signature = context.GetPrimaryWebBotAuthSignature();
    return Results.Ok(new
    {
        message = "Verified bot request",
        outcome = context.GetWebBotAuthResult()!.Outcome.ToString(),
        agent = signature?.AgentIdentifier,
        keyId = signature?.KeyId,
        directorySigned = signature?.DirectoryResponseSigned,
    });
});

app.Run();

static JsonWebKey LoadOrCreateKey()
{
    var keyFile = Environment.GetEnvironmentVariable("WEBBOTAUTH_KEY_FILE");
    if (!string.IsNullOrWhiteSpace(keyFile) && File.Exists(keyFile))
    {
        return JsonWebKey.Parse(File.ReadAllText(keyFile));
    }

    Console.WriteLine("WEBBOTAUTH_KEY_FILE is not set - generating an ephemeral demo key (not for production).");
    return WebBotAuthKeyGenerator.GenerateEd25519();
}
