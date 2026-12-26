using System.Text.Json;
using WebBotAuth;
using WebBotAuth.AspNetCore;

// Minimal Web Bot Auth origin: publishes a signed agent directory and protects an API endpoint.
// Replace the ephemeral key below with a key loaded from a secret store or KMS/HSM signer.
var key = WebBotAuthKeyGenerator.GenerateEd25519();
Console.WriteLine("Ephemeral public JWKS published at /.well-known/http-message-signatures-directory:");
Console.WriteLine(new JsonWebKeySet(new[] { key.ToPublic() }).ToJson());

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddWebBotAuthDirectoryResolver(options =>
    {
        options.SignaturePolicy = WebBotAuthDirectorySignaturePolicy.RequireProofForUse;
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
    options.Verification.RequireNonce = true;
    // Production: restrict trusted agents, e.g. options.Verification.AllowedAgentHosts = new[] { "bot.example" }.
    // For a local sample run, allow loopback directory fetches (never enable with untrusted input in production).
    options.Verification.AgentTrustValidator = _ => true;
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
