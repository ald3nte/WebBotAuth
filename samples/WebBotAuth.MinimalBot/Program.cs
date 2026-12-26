using System.Text;
using System.Text.Json;
using WebBotAuth;
using WebBotAuth.HttpClient;

// Minimal Web Bot Auth bot:
// 1. Loads a private key from WEBBOTAUTH_KEY_FILE (or generates an ephemeral demo key).
// 2. Prints the public JWKS that must be published at your HTTPS directory URL.
// 3. Sends a signed POST through WebBotAuthSigningHandler.
//
// In production keep the private key in a secret store or use IWebBotAuthAsyncSigner
// with a KMS/HSM (see docs/guides/05-kms-hsm-signing.md).

var privateKey = LoadOrCreateKey();
var publicKey = privateKey.ToPublic();

var agentUri = new Uri(
    Environment.GetEnvironmentVariable("WEBBOTAUTH_SIGNATURE_AGENT")
    ?? "https://bot.example/.well-known/http-message-signatures-directory");
var target = args.Length > 0 ? new Uri(args[0]) : new Uri("https://origin.example/api/hello");

Console.WriteLine("Publish this public JWKS at " + agentUri + ":");
Console.WriteLine(new JsonWebKeySet(new[] { publicKey }).ToJson());
Console.WriteLine();

using var handler = new WebBotAuthSigningHandler(new WebBotAuthSigningHandlerOptions
{
    Key = privateKey,
    SignatureAgent = agentUri,
    Signing = new WebBotAuthSigningOptions
    {
        Lifetime = TimeSpan.FromMinutes(2),
    },
});

using var http = new HttpClient(handler);
using var content = new StringContent("{\"message\":\"hello from a signed bot\"}", Encoding.UTF8, "application/json");
using var response = await http.PostAsync(target, content);
Console.WriteLine($"Target {target} answered {(int)response.StatusCode} {response.ReasonPhrase}.");

static JsonWebKey LoadOrCreateKey()
{
    var keyFile = Environment.GetEnvironmentVariable("WEBBOTAUTH_KEY_FILE");
    if (!string.IsNullOrWhiteSpace(keyFile) && File.Exists(keyFile))
    {
        return JsonWebKey.Parse(File.ReadAllText(keyFile));
    }

    Console.WriteLine("WEBBOTAUTH_KEY_FILE is not set or does not exist - using an ephemeral demo key (not for production).");
    return WebBotAuthKeyGenerator.GenerateEd25519();
}
