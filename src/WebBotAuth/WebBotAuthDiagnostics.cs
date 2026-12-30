using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;
using System.Runtime.CompilerServices;

[assembly: InternalsVisibleTo("WebBotAuth.AspNetCore")]

namespace WebBotAuth;

/// <summary>Stable names for the process-wide <see cref="ActivitySource"/> and <see cref="Meter"/>.</summary>
public static class WebBotAuthDiagnostics
{
    /// <summary>Name of the process-wide <see cref="ActivitySource"/>.</summary>
    public const string ActivitySourceName = "WebBotAuth";

    /// <summary>Name of the process-wide <see cref="Meter"/>.</summary>
    public const string MeterName = "WebBotAuth";

    internal const string VerifyActivityName = "WebBotAuth.Verify";
    internal const string DirectoryFetchActivityName = "WebBotAuth.DirectoryFetch";

    internal const string TagOutcome = "webbotauth.outcome";
    internal const string TagCode = "webbotauth.code";
    internal const string TagPolicy = "webbotauth.policy";
    internal const string TagSignatureCount = "webbotauth.signature_count";
    internal const string TagAgentIdentifier = "webbotauth.agent.identifier";
    internal const string TagDirectoryResult = "webbotauth.directory.result";
    internal const string TagDirectoryConditional = "webbotauth.directory.conditional";
    internal const string TagDirectoryHttpStatusCode = "webbotauth.directory.http_status_code";
    internal const string TagDirectoryKeyCount = "webbotauth.directory.key_count";
    internal const string TagDirectoryFailure = "webbotauth.directory.failure";

    internal const string MeterTagOutcome = "outcome";
    internal const string MeterTagCode = "code";
    internal const string MeterTagPolicy = "policy";
    internal const string MeterTagResult = "result";
    internal const string MeterTagState = "state";
    internal const string MeterTagFailure = "failure";
    internal const string MeterTagHttpStatusCode = "http_status_code";

    internal const string OutcomeNotSigned = "not_signed";
    internal const string OutcomeVerified = "verified";
    internal const string OutcomeInvalid = "invalid";
    internal const string OutcomeUnverified = "unverified";

    internal const string PolicyDirect = "direct";
    internal const string PolicyPassThrough = "pass_through";
    internal const string PolicyRequireVerified = "require_verified";

    internal const string DirectoryResultOk = "ok";
    internal const string DirectoryResultNotModified = "not_modified";
    internal const string DirectoryResultFailed = "failed";

    internal const string CacheHit = "hit";
    internal const string CacheNegative = "negative";
    internal const string CacheStaleOnError = "stale_on_error";
    internal const string CacheMiss = "miss";

    internal const string ReplayAccepted = "accepted";
    internal const string ReplayReplayed = "replayed";
    internal const string ReplayUnavailable = "unavailable";

    internal const string FailureHttpStatus = "http_status";
    internal const string FailureTimeout = "timeout";
    internal const string FailureSlotTimeout = "slot_timeout";
    internal const string FailureContentType = "content_type";
    internal const string FailureTooLarge = "too_large";
    internal const string FailureInvalidJson = "invalid_json";
    internal const string FailureInvalidKey = "invalid_key";
    internal const string FailureProofInvalid = "proof_invalid";
    internal const string FailureBlockedAddress = "blocked_address";
    internal const string FailureNetwork = "network";
    internal const string FailureOther = "other";

    internal const string VerificationStatusDescription = "verification failed";
    internal const string DirectoryFetchStatusDescription = "directory fetch failed";

    internal static readonly ActivitySource Source = new(ActivitySourceName, InformationalVersion());
    internal static readonly Meter Meter = new(MeterName, InformationalVersion());

    internal static readonly Counter<long> VerificationOutcomes = Meter.CreateCounter<long>("webbotauth.verification.outcomes", unit: "{verification}");
    internal static readonly Histogram<double> VerificationDuration = Meter.CreateHistogram<double>("webbotauth.verification.duration", unit: "s");
    internal static readonly Counter<long> Replay = Meter.CreateCounter<long>("webbotauth.replay", unit: "{check}");
    internal static readonly Counter<long> DirectoryCache = Meter.CreateCounter<long>("webbotauth.directory.cache", unit: "{lookup}");
    internal static readonly Counter<long> DirectoryFetches = Meter.CreateCounter<long>("webbotauth.directory.fetches", unit: "{fetch}");
    internal static readonly Histogram<double> DirectoryFetchDuration = Meter.CreateHistogram<double>("webbotauth.directory.fetch.duration", unit: "s");

    internal static string ToTagValue(WebBotAuthOutcome outcome) => outcome switch
    {
        WebBotAuthOutcome.NotSigned => OutcomeNotSigned,
        WebBotAuthOutcome.Verified => OutcomeVerified,
        WebBotAuthOutcome.Unverified => OutcomeUnverified,
        _ => OutcomeInvalid,
    };

    internal static string ResolveAggregateCode(WebBotAuthVerificationResult result)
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

    internal static long GetStartTimestamp(Histogram<double> histogram) =>
        histogram.Enabled ? Stopwatch.GetTimestamp() : -1;

    internal static void RecordVerification(Activity? activity, WebBotAuthVerificationResult result, string policy, long startTimestamp)
    {
        var outcome = ToTagValue(result.Outcome);
        var code = ResolveAggregateCode(result);
        if (activity is not null && activity.IsAllDataRequested)
        {
            activity.SetTag(TagOutcome, outcome);
            activity.SetTag(TagCode, code);
            activity.SetTag(TagPolicy, policy);
            activity.SetTag(TagSignatureCount, result.Signatures.Count);
            if (result.Outcome == WebBotAuthOutcome.Verified)
            {
                var identifier = result.PrimarySignature?.AgentIdentifier;
                if (identifier is not null)
                {
                    activity.SetTag(TagAgentIdentifier, identifier);
                }
            }

            if (result.Outcome is WebBotAuthOutcome.Invalid or WebBotAuthOutcome.Unverified)
            {
                activity.SetStatus(ActivityStatusCode.Error, VerificationStatusDescription);
            }
        }

        if (VerificationOutcomes.Enabled)
        {
            var tags = new TagList
            {
                { MeterTagOutcome, outcome },
                { MeterTagCode, code },
                { MeterTagPolicy, policy },
            };
            VerificationOutcomes.Add(1, tags);
        }

        if (startTimestamp >= 0)
        {
            VerificationDuration.Record(
                Stopwatch.GetElapsedTime(startTimestamp).TotalSeconds,
                new TagList { { MeterTagOutcome, outcome } });
        }
    }

    internal static void RecordReplay(string result)
    {
        if (!Replay.Enabled)
        {
            return;
        }

        Replay.Add(1, new TagList { { MeterTagResult, result } });
    }

    internal static void RecordDirectoryCache(string state)
    {
        if (!DirectoryCache.Enabled)
        {
            return;
        }

        DirectoryCache.Add(1, new TagList { { MeterTagState, state } });
    }

    internal static void RecordFetchFailureOnly(string failure)
    {
        if (!DirectoryFetches.Enabled)
        {
            return;
        }

        DirectoryFetches.Add(
            1,
            new TagList
            {
                { MeterTagResult, DirectoryResultFailed },
                { MeterTagFailure, failure },
            });
    }

    internal static void RecordDirectoryFetch(
        Activity? activity,
        string result,
        bool conditional,
        int? httpStatusCode,
        int? keyCount,
        string? failure,
        long startTimestamp)
    {
        if (activity is not null && activity.IsAllDataRequested)
        {
            activity.SetTag(TagDirectoryResult, result);
            activity.SetTag(TagDirectoryConditional, conditional);
            if (httpStatusCode is { } status)
            {
                activity.SetTag(TagDirectoryHttpStatusCode, status);
            }

            if (result == DirectoryResultOk && keyCount is { } count)
            {
                activity.SetTag(TagDirectoryKeyCount, count);
            }

            if (result == DirectoryResultFailed)
            {
                if (failure is not null)
                {
                    activity.SetTag(TagDirectoryFailure, failure);
                }

                activity.SetStatus(ActivityStatusCode.Error, DirectoryFetchStatusDescription);
            }
        }

        if (DirectoryFetches.Enabled)
        {
            var tags = new TagList { { MeterTagResult, result } };
            if (result == DirectoryResultFailed && failure is not null)
            {
                tags.Add(MeterTagFailure, failure);
                if (failure == FailureHttpStatus && httpStatusCode is { } code)
                {
                    tags.Add(MeterTagHttpStatusCode, code);
                }
            }

            DirectoryFetches.Add(1, tags);
        }

        if (startTimestamp >= 0)
        {
            DirectoryFetchDuration.Record(
                Stopwatch.GetElapsedTime(startTimestamp).TotalSeconds,
                new TagList { { MeterTagResult, result } });
        }
    }

    private static string InformationalVersion()
    {
        var assembly = typeof(WebBotAuthDiagnostics).Assembly;
        return assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? assembly.GetName().Version?.ToString()
            ?? string.Empty;
    }
}
