using System.Text;
using System.Text.Json;
using WebBotAuth;
using WebBotAuth.HttpClient;

// Minimal Web Bot Auth bot: signs an outgoing request and prints the public directory
// the bot should publish at https://bot.example/.well-known/http-message-signatures-directory.

var privateKey = WebBotAuthKeyGenerator.GenerateEd25519();
var publicKey = privateKey.ToPublic();

var agentUri = new Uri("https://bot.example/.well-known/http-message-signatures-directory");
var target = args.Length > 0 ? new Uri(args[0]) : new Uri("https://origin.example/api/hello");

Console.WriteLine("Publish this public JWKS as your agent directory:");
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
