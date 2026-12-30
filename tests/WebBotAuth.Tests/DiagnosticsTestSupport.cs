using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;
using WebBotAuth;
using WebBotAuth.StructuredFields;
using Xunit;

namespace WebBotAuth.Tests;

internal static class DiagnosticsCanary
{
    public const string Marker = "wba_canary_7f3a9c2e";
}

[CollectionDefinition("WebBotAuth diagnostics", DisableParallelization = true)]
public sealed class DiagnosticsCollectionDefinition
{
    public const string Name = "WebBotAuth diagnostics";
}

internal sealed record CapturedActivity(
    string Name,
    ActivityKind Kind,
    ActivityTraceId TraceId,
    ActivitySpanId SpanId,
    ActivitySpanId ParentSpanId,
    IReadOnlyDictionary<string, object?> Tags,
    ActivityStatusCode Status,
    string? StatusDescription,
    int EventCount,
    int LinkCount,
    bool IsAllDataRequested);

internal sealed record CapturedMeasurement(
    string InstrumentName,
    double Value,
    bool IsLong,
    IReadOnlyDictionary<string, object?> Tags);

internal sealed record CapturedInstrument(string Name, string TypeName, string? Unit, string? Description);

internal sealed record CapturedLogEntry(
    string Category,
    LogLevel Level,
    EventId EventId,
    string Message,
    IReadOnlyDictionary<string, object?> StateValues,
    Exception? Exception);

internal sealed class DiagnosticsCapture : IDisposable
{
    private readonly object _gate = new();
    private bool _disposed;
    private readonly List<CapturedActivity> _activities = new();
    private readonly List<CapturedMeasurement> _measurements = new();
    private readonly List<CapturedInstrument> _instruments = new();
    private readonly ActivityListener _activityListener;
    private readonly MeterListener _meterListener;

    public DiagnosticsCapture(ActivitySamplingResult sampling = ActivitySamplingResult.AllDataAndRecorded)
    {
        // Root the process-wide source/meter and their instruments before attaching listeners.
        _ = WebBotAuthDiagnostics.Source;
        _ = WebBotAuthDiagnostics.Meter;

        _activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == WebBotAuthDiagnostics.ActivitySourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => sampling,
            SampleUsingParentId = (ref ActivityCreationOptions<string> _) => sampling,
            ActivityStopped = activity =>
            {
                var tags = activity.TagObjects.ToDictionary(pair => pair.Key, pair => pair.Value);
                var snapshot = new CapturedActivity(
                    activity.DisplayName,
                    activity.Kind,
                    activity.TraceId,
                    activity.SpanId,
                    activity.ParentSpanId,
                    tags,
                    activity.Status,
                    activity.StatusDescription,
                    activity.Events.Count(),
                    activity.Links.Count(),
                    activity.IsAllDataRequested);
                lock (_gate)
                {
                    _activities.Add(snapshot);
                }
            },
        };
        ActivitySource.AddActivityListener(_activityListener);

        _meterListener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name != WebBotAuthDiagnostics.MeterName)
                {
                    return;
                }

                var type = instrument.GetType();
                var definition = type.IsGenericType ? type.GetGenericTypeDefinition() : type;
                var argument = type.IsGenericType
                    ? type.GetGenericArguments()[0].Name switch
                    {
                        "Int64" => "long",
                        "Int32" => "int",
                        "Double" => "double",
                        var other => other,
                    }
                    : string.Empty;
                var typeName = definition == typeof(Counter<>)
                    ? $"Counter<{argument}>"
                    : definition == typeof(Histogram<>)
                        ? $"Histogram<{argument}>"
                        : type.Name;
                lock (_gate)
                {
                    _instruments.Add(new CapturedInstrument(instrument.Name, typeName, instrument.Unit, instrument.Description));
                }

                listener.EnableMeasurementEvents(instrument);
            },
            MeasurementsCompleted = (instrument, _) =>
            {
                _ = instrument;
            },
        };
        _meterListener.SetMeasurementEventCallback<long>((instrument, measurement, tags, _) =>
            RecordMeasurement(instrument, measurement, true, tags));
        _meterListener.SetMeasurementEventCallback<double>((instrument, measurement, tags, _) =>
            RecordMeasurement(instrument, measurement, false, tags));
        _meterListener.Start();
    }

    public IReadOnlyList<CapturedActivity> Activities
    {
        get
        {
            lock (_gate)
            {
                return _activities.ToArray();
            }
        }
    }

    public IReadOnlyList<CapturedMeasurement> Measurements
    {
        get
        {
            lock (_gate)
            {
                return _measurements.ToArray();
            }
        }
    }

    public IReadOnlyList<CapturedInstrument> Instruments
    {
        get
        {
            lock (_gate)
            {
                return _instruments.ToArray();
            }
        }
    }

    public IReadOnlyList<CapturedActivity> VerifyActivities =>
        Activities.Where(activity => activity.Name == "WebBotAuth.Verify").ToArray();

    public IReadOnlyList<CapturedActivity> FetchActivities =>
        Activities.Where(activity => activity.Name == "WebBotAuth.DirectoryFetch").ToArray();

    public IReadOnlyList<CapturedMeasurement> MeasurementsFor(string instrumentName) =>
        Measurements.Where(measurement => measurement.InstrumentName == instrumentName).ToArray();

    public CapturedActivity SingleActivity(string name) => Assert.Single(Activities, activity => activity.Name == name);

    public CapturedMeasurement SingleMeasurement(string instrumentName) =>
        Assert.Single(Measurements, measurement => measurement.InstrumentName == instrumentName);

    public void Clear()
    {
        lock (_gate)
        {
            _activities.Clear();
            _measurements.Clear();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _meterListener.Dispose();
        _activityListener.Dispose();
    }

    private void RecordMeasurement(Instrument instrument, double measurement, bool isLong, ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        var copy = new Dictionary<string, object?>();
        foreach (var tag in tags)
        {
            copy[tag.Key] = tag.Value;
        }

        lock (_gate)
        {
            _measurements.Add(new CapturedMeasurement(instrument.Name, measurement, isLong, copy));
        }
    }
}

internal sealed class CapturingLoggerProvider : ILoggerProvider
{
    public CapturingLoggerProvider()
    {
    }

    public ConcurrentQueue<CapturedLogEntry> Entries { get; } = new();

    public ILogger CreateLogger(string categoryName) => new CapturingLogger(this, categoryName);

    public void Dispose()
    {
    }

    private sealed class CapturingLogger(CapturingLoggerProvider provider, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var values = new Dictionary<string, object?>();
            if (state is IEnumerable<KeyValuePair<string, object?>> pairs)
            {
                foreach (var pair in pairs)
                {
                    // {OriginalFormat} is structured-logging metadata, not a template field.
                    if (pair.Key == "{OriginalFormat}")
                    {
                        continue;
                    }

                    values[pair.Key] = pair.Value;
                }
            }

            provider.Entries.Enqueue(new CapturedLogEntry(
                category,
                logLevel,
                eventId,
                formatter(state, exception),
                values,
                exception));
        }
    }
}

internal static class DiagnosticsRequests
{
    public static readonly DateTimeOffset T0 = new(2026, 12, 30, 12, 0, 0, TimeSpan.Zero);
    public static readonly Uri AgentUri = new("https://agent.example/directory");

    public static HttpSignatureMessage CreateSignedRequest(
        JsonWebKey privateKey,
        Uri agentUri,
        string label = "sig1",
        string? nonce = null,
        bool generateNonce = false,
        DateTimeOffset? created = null,
        TimeSpan? lifetime = null,
        string method = "GET",
        Uri? target = null,
        byte[]? body = null,
        IReadOnlyDictionary<string, string>? extraHeaders = null)
    {
        var uri = target ?? new Uri("https://origin.example/articles?id=42");
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember(label, agentUri));
        if (extraHeaders is not null)
        {
            foreach (var pair in extraHeaders)
            {
                headers.Set(pair.Key, pair.Value);
            }
        }

        var message = HttpSignatureMessage.CreateRequest(method, uri, headers, body);
        var options = new WebBotAuthSigningOptions
        {
            Created = created ?? T0,
            Lifetime = lifetime ?? TimeSpan.FromMinutes(5),
            Label = label,
            GenerateNonce = generateNonce,
            Nonce = nonce,
        };
        WebBotAuthSigner.SignRequest(message, privateKey, options);
        return message;
    }

    public static HttpSignatureMessage CreateEd25519RequestWithKeyId(
        JsonWebKey privateKey,
        Uri agentUri,
        string keyId,
        string label,
        DateTimeOffset? created = null,
        string? nonce = null)
    {
        var createdAt = (created ?? T0).ToUnixTimeSeconds();
        var headers = new HttpHeaderCollection();
        headers.Set(WebBotAuthConstants.SignatureAgentHeader, WebBotAuthSigner.FormatSignatureAgentMember(label, agentUri));
        var message = HttpSignatureMessage.CreateRequest("GET", new Uri("https://origin.example/articles?id=42"), headers);
        var parameters = new SfParameters
        {
            ["created"] = createdAt,
            ["expires"] = createdAt + 300,
            ["keyid"] = keyId,
            ["alg"] = "ed25519",
            ["tag"] = WebBotAuthConstants.Tag,
        };
        if (nonce is not null)
        {
            parameters["nonce"] = nonce;
        }

        var agentParameters = new SfParameters { ["key"] = label };
        var input = SignatureInput.Create(
            label,
            new[]
            {
                new ComponentIdentifier("@authority"),
                new ComponentIdentifier("@method"),
                new ComponentIdentifier("@path"),
                new ComponentIdentifier("signature-agent", agentParameters),
            },
            parameters);
        var signatureBytes = HttpSignatureCrypto.Sign(message, input, privateKey, HttpSignatureAlgorithm.Ed25519);
        message.Headers.Set(WebBotAuthConstants.SignatureInputHeader, input.SerializeMember());
        message.Headers.Set(WebBotAuthConstants.SignatureHeader, label + "=" + SfSerializer.SerializeBareItem(signatureBytes));
        return message;
    }

    public static WebBotAuthVerifier CreateVerifier(
        IWebBotAuthKeyResolver resolver,
        ManualTimeProvider? time = null,
        WebBotAuthVerificationOptions? options = null,
        IWebBotAuthReplayCache? replayCache = null) =>
        new(options ?? new WebBotAuthVerificationOptions(), resolver, replayCache, time ?? new ManualTimeProvider(T0));

    public static JsonWebKey NewPublicEd25519Key(out JsonWebKey privateKey)
    {
        privateKey = WebBotAuthKeyGenerator.GenerateEd25519();
        var publicKey = privateKey.ToPublic();
        publicKey.Kid = publicKey.ComputeThumbprint();
        return publicKey;
    }

    public static string DirectoryJson(params JsonWebKey[] publicKeys) =>
        "{\"keys\":[" + string.Join(",", publicKeys.Select(key => key.ToJson())) + "]}";

    public static HttpResponseMessage DirectoryResponse(string json, string mediaType = WebBotAuthConstants.DirectoryMediaType)
    {
        var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK)
        {
            Content = new StringContent(json, System.Text.Encoding.UTF8),
        };
        response.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(mediaType) { CharSet = "utf-8" };
        return response;
    }
}
