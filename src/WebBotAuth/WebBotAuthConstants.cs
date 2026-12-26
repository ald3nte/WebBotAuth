namespace WebBotAuth;

/// <summary>Constants defined by the Web Bot Auth HTTP Message Signatures profile.</summary>
public static class WebBotAuthConstants
{
    public const string Tag = "web-bot-auth";

    public const string DirectoryTag = "http-message-signatures-directory";

    public const string DirectoryMediaType = "application/http-message-signatures-directory+json";

    public const string WellKnownDirectoryPath = "/.well-known/http-message-signatures-directory";

    public const string SignatureAgentHeader = "Signature-Agent";

    public const string SignatureInputHeader = "Signature-Input";

    public const string SignatureHeader = "Signature";

    public const string SignatureHeaderComponentName = "signature";

    public const string SignatureInputHeaderComponentName = "signature-input";

    public const string ContentDigestHeader = "Content-Digest";

    public const string ContentDigestComponentName = "content-digest";

    public const string SignatureAgentComponentName = "signature-agent";
}
