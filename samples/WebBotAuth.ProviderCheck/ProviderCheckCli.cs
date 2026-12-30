using System.Text.Json;

namespace WebBotAuth.ProviderCheck;

public static class ProviderCheckCli
{
    public const int ExitSuccess = 0;
    public const int ExitProviderFailure = 1;
    public const int ExitUsageOrConfigurationError = 2;

    private const string Usage = """
WebBotAuth.ProviderCheck - check live Web Bot Auth provider directories.

Usage:
  WebBotAuth.ProviderCheck [--providers <path>]
  WebBotAuth.ProviderCheck --help

Options:
  --providers <path>  Path to providers.json. Default: providers/providers.json next
                      to the binary, else walking up from the binary directory or
                      the current directory.
  -h, --help          Show this help and exit.

For each provider, one direct GET reads the directory (20 s timeout, no redirects),
then three independent resolver checks run:
  Default       ValidatePresent on the directory URL
  RequireProof  RequireProofForUse on the directory URL (stricter; informational,
                not required for overall success)
  Origin        ValidatePresent on the origin-only URL (https://<host>)

Exit codes:
  0  All providers succeeded (directory readable, Default and Origin resolved).
  1  At least one provider failed.
  2  Usage or provider registry configuration error.
""";

    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        Func<ProviderCheckRunner>? runnerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        string? providersPath = null;
        for (var index = 0; index < args.Length; index++)
        {
            var argument = args[index];
            if (argument is "--help" or "-h")
            {
                await stdout.WriteLineAsync(Usage).ConfigureAwait(false);
                return ExitSuccess;
            }

            if (argument == "--providers")
            {
                if (index + 1 >= args.Length || string.IsNullOrWhiteSpace(args[index + 1]))
                {
                    await stderr.WriteLineAsync("Missing value for --providers.").ConfigureAwait(false);
                    return ExitUsageOrConfigurationError;
                }

                providersPath = args[++index];
                continue;
            }

            await stderr.WriteLineAsync($"Unknown argument '{argument}'. Use --help for usage.").ConfigureAwait(false);
            return ExitUsageOrConfigurationError;
        }

        var path = providersPath ?? FindDefaultProvidersPath();
        if (path is null)
        {
            await stderr.WriteLineAsync("Could not find providers/providers.json. Use --providers <path>.").ConfigureAwait(false);
            return ExitUsageOrConfigurationError;
        }

        ProviderCatalog catalog;
        try
        {
            catalog = ProviderCatalog.Load(path);
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or System.Text.Json.JsonException
            or InvalidDataException
            or NotSupportedException
            or ArgumentException)
        {
            await stderr.WriteLineAsync($"Unable to load provider registry '{path}': {ex.Message}").ConfigureAwait(false);
            return ExitUsageOrConfigurationError;
        }

        using var runner = runnerFactory is null ? new ProviderCheckRunner() : runnerFactory();
        var results = await runner.RunAsync(catalog).ConfigureAwait(false);
        await stdout.WriteAsync(ProviderCheckFormatter.Format(results)).ConfigureAwait(false);
        return results.All(result => result.IsSuccess) ? ExitSuccess : ExitProviderFailure;
    }

    public static string? FindDefaultProvidersPath()
    {
        var besideBinary = Path.Combine(AppContext.BaseDirectory, "providers", "providers.json");
        if (File.Exists(besideBinary))
        {
            return besideBinary;
        }

        return WalkUp(AppContext.BaseDirectory) ?? WalkUp(Environment.CurrentDirectory);
    }

    private static string? WalkUp(string start)
    {
        if (string.IsNullOrWhiteSpace(start))
        {
            return null;
        }

        var directory = new DirectoryInfo(Path.GetFullPath(start));
        while (directory is not null)
        {
            var candidate = Path.Combine(directory.FullName, "providers", "providers.json");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        return null;
    }
}
