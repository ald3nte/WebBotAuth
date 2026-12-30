using Microsoft.Extensions.Logging;
using WebBotAuth;

namespace WebBotAuth.AspNetCore;

internal static partial class WebBotAuthLog
{
    [LoggerMessage(
        EventId = 1000,
        Level = LogLevel.Debug,
        Message = "WebBotAuth verification completed: outcome={Outcome} code={Code} policy={Policy} signatures={SignatureCount} agent={AgentIdentifier}")]
    public static partial void LogVerificationCompleted(
        this ILogger logger,
        string outcome,
        string code,
        string policy,
        int signatureCount,
        string? agentIdentifier);
}

internal static class WebBotAuthLogValues
{
    public const string OutcomeNotSigned = "not_signed";
    public const string OutcomeVerified = "verified";
    public const string OutcomeInvalid = "invalid";
    public const string OutcomeUnverified = "unverified";

    public const string PolicyPassThrough = "pass_through";
    public const string PolicyRequireVerified = "require_verified";

    public static string Outcome(WebBotAuthOutcome outcome) => outcome switch
    {
        WebBotAuthOutcome.NotSigned => OutcomeNotSigned,
        WebBotAuthOutcome.Verified => OutcomeVerified,
        WebBotAuthOutcome.Unverified => OutcomeUnverified,
        _ => OutcomeInvalid,
    };

    public static string Policy(WebBotAuthRequestPolicy policy) =>
        policy == WebBotAuthRequestPolicy.RequireVerified ? PolicyRequireVerified : PolicyPassThrough;

    public static string Code(WebBotAuthVerificationResult result)
    {
        if (result.Outcome == WebBotAuthOutcome.Verified)
        {
            return WebBotAuthReasonCodes.Verified;
        }

        if (result.Outcome == WebBotAuthOutcome.NotSigned)
        {
            return WebBotAuthReasonCodes.NotSigned;
        }

        foreach (var signature in result.Signatures)
        {
            if (signature.Outcome == result.Outcome && !string.IsNullOrEmpty(signature.Code))
            {
                return signature.Code;
            }
        }

        foreach (var signature in result.Signatures)
        {
            if (!string.IsNullOrEmpty(signature.Code))
            {
                return signature.Code;
            }
        }

        return WebBotAuthReasonCodes.MalformedHeaders;
    }
}
