[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [string]$Source,
    [int]$TimeoutSeconds = 600,
    [int]$PollIntervalSeconds = 10
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if ([string]::IsNullOrWhiteSpace($Version)) {
    [Console]::Error.WriteLine('ERROR: -Version is required (for example -Version 1.2.0).')
    exit 1
}
if ($TimeoutSeconds -lt 0) {
    [Console]::Error.WriteLine('ERROR: -TimeoutSeconds must be zero or positive.')
    exit 1
}
if ($PollIntervalSeconds -lt 1) {
    [Console]::Error.WriteLine('ERROR: -PollIntervalSeconds must be positive.')
    exit 1
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}
catch {
}

$packageIds = @('WebBotAuth', 'WebBotAuth.HttpClient', 'WebBotAuth.AspNetCore')

function Assert-InstalledPackageLicenseAssets {
    param(
        [string]$PackagesRoot,
        [string]$PackageId,
        [string]$PackageVersion
    )
    $idDir = Get-ChildItem -LiteralPath $PackagesRoot -Directory | Where-Object { $_.Name -ieq $PackageId } | Select-Object -First 1
    if ($null -eq $idDir) {
        throw "Installed package cache directory not found for $PackageId in $PackagesRoot."
    }
    $versionDir = Join-Path $idDir.FullName $PackageVersion
    if (-not (Test-Path -LiteralPath $versionDir -PathType Container)) {
        throw "Installed package cache directory not found for $PackageId $PackageVersion."
    }
    $expectedAssets = @(
        'LICENSE.md',
        'licenses/LICENSE-SMALL-BUSINESS.md',
        'licenses/LICENSE-COMMERCIAL.md',
        'README.md',
        'THIRD-PARTY-NOTICES.md'
    )
    foreach ($asset in $expectedAssets) {
        $assetPath = Join-Path $versionDir ($asset.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $assetPath -PathType Leaf)) {
            throw "Installed package $PackageId $PackageVersion is missing expected file: $asset"
        }
    }
    foreach ($forbidden in @('LICENSE-COMMUNITY.md', 'licenses/LICENSE-COMMUNITY.md')) {
        $forbiddenPath = Join-Path $versionDir ($forbidden.Replace('/', '\'))
        if (Test-Path -LiteralPath $forbiddenPath) {
            throw "Installed package $PackageId $PackageVersion still contains retired license file: $forbidden"
        }
    }
    $licenseText = [System.IO.File]::ReadAllText((Join-Path $versionDir 'LICENSE.md'))
    $readmeText = [System.IO.File]::ReadAllText((Join-Path $versionDir 'README.md'))
    if ($licenseText -notmatch 'Small Business' -or $readmeText -notmatch 'Small Business') {
        throw "Installed package $PackageId $PackageVersion LICENSE.md/README.md do not describe the Small Business License."
    }
    if ($licenseText -match 'LICENSE-COMMUNITY') {
        throw "Installed package $PackageId $PackageVersion LICENSE.md still references LICENSE-COMMUNITY.md."
    }
}

function Test-NuGetIndexed {
    param(
        [string]$PackageId,
        [string]$PackageVersion
    )
    $url = 'https://api.nuget.org/v3-flatcontainer/' + $PackageId.ToLowerInvariant() + '/index.json'
    try {
        $response = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 30
        $data = $response.Content | ConvertFrom-Json
        foreach ($candidate in @($data.versions)) {
            if ([string]::Equals([string]$candidate, $PackageVersion, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    }
    catch {
        return $false
    }
}

$resolvedSource = $null
if (-not [string]::IsNullOrWhiteSpace($Source)) {
    $candidate = $Source
    if ($candidate -notmatch '^https?://') {
        if (-not [System.IO.Path]::IsPathRooted($candidate)) {
            $candidate = Join-Path (Get-Location).Path $candidate
        }
        if (-not (Test-Path -LiteralPath $candidate)) {
            [Console]::Error.WriteLine("ERROR: Package source not found: $candidate")
            exit 1
        }
        $candidate = (Resolve-Path -LiteralPath $candidate).Path
    }
    $resolvedSource = $candidate
}

$tempBase = [System.IO.Path]::GetTempPath()
$work = Join-Path $tempBase ('webbotauth-smoke-' + [Guid]::NewGuid().ToString('N'))
$workFull = [System.IO.Path]::GetFullPath($work)
$repoPrefix = $repoRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
if ($workFull.StartsWith($repoPrefix, [System.StringComparison]::OrdinalIgnoreCase) -eq $true -or
    [string]::Equals($workFull.TrimEnd('\', '/'), $repoRoot.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
    [Console]::Error.WriteLine("ERROR: Temporary work directory must be outside the repository: $workFull")
    exit 1
}

$consumerDir = Join-Path $workFull 'consumer'
$packagesDir = Join-Path $workFull 'packages'
$previousNuGetPackages = [Environment]::GetEnvironmentVariable('NUGET_PACKAGES', 'Process')
$exitCode = 0
$pushed = $false

try {
    # Isolated clean package cache for this run only; the global NuGet cache is never cleared or modified.
    New-Item -ItemType Directory -Path $packagesDir -Force | Out-Null
    [Environment]::SetEnvironmentVariable('NUGET_PACKAGES', $packagesDir, 'Process')

    if ($null -eq $resolvedSource) {
        Write-Host "Waiting for NuGet.org to index version $Version of $($packageIds -join ', ') ..."
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ($true) {
            $pending = @()
            foreach ($id in $packageIds) {
                if (-not (Test-NuGetIndexed -PackageId $id -PackageVersion $Version)) {
                    $pending += $id
                }
            }
            if ($pending.Count -eq 0) {
                break
            }
            if ((Get-Date) -ge $deadline) {
                throw "Timed out after $TimeoutSeconds seconds waiting for NuGet.org to index version $Version of: $($pending -join ', ')."
            }
            Write-Host "Not yet indexed: $($pending -join ', '). Retrying in $PollIntervalSeconds seconds ..."
            Start-Sleep -Seconds $PollIntervalSeconds
        }
        Write-Host "NuGet.org reports version $Version indexed for all three packages."
    }
    else {
        Write-Host "Using package source $resolvedSource (skipping NuGet.org indexing poll)."
    }

    New-Item -ItemType Directory -Path $consumerDir -Force | Out-Null
    Push-Location $consumerDir
    $pushed = $true

    Write-Host "Creating a net10.0 console consumer in $consumerDir ..."
    & dotnet new console --name SmokeConsumer --output $consumerDir --framework net10.0 --no-restore --force
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet new console failed (exit code $LASTEXITCODE)."
    }
    $projectPath = Join-Path $consumerDir 'SmokeConsumer.csproj'
    if (-not (Test-Path -LiteralPath $projectPath -PathType Leaf)) {
        throw "dotnet new console did not create $projectPath."
    }

    $sourceEntries = '    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />'
    if ($null -ne $resolvedSource) {
        $escapedSource = [System.Security.SecurityElement]::Escape($resolvedSource)
        $sourceEntries = $sourceEntries + "`n" + '    <add key="local" value="' + $escapedSource + '" />'
    }
    $nugetConfig = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
$sourceEntries
  </packageSources>
</configuration>
"@
    [System.IO.File]::WriteAllText((Join-Path $consumerDir 'NuGet.Config'), $nugetConfig, (New-Object System.Text.UTF8Encoding($false)))

    foreach ($id in $packageIds) {
        Write-Host "Adding package $id $Version ..."
        & dotnet add $projectPath package $id --version $Version
        if ($LASTEXITCODE -ne 0) {
            throw "dotnet add package $id --version $Version failed (exit code $LASTEXITCODE)."
        }
        Assert-InstalledPackageLicenseAssets -PackagesRoot $packagesDir -PackageId $id -PackageVersion $Version
        Write-Host "Verified license assets in installed package $id $Version."
    }

    $program = @'
using System.Net;
using WebBotAuth;
using WebBotAuth.AspNetCore;
using WebBotAuth.HttpClient;

if (WebBotAuthDiagnostics.ActivitySourceName != "WebBotAuth" || WebBotAuthDiagnostics.MeterName != "WebBotAuth")
{
    throw new InvalidOperationException("Unexpected WebBotAuthDiagnostics names.");
}

var time = new FixedTimeProvider(new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero));
var key = WebBotAuthKeyGenerator.GenerateEd25519();
var agentUri = new Uri("https://bot.example/.well-known/http-message-signatures-directory");
HttpSignatureMessage? captured = null;
var transport = new CaptureHandler(async (request, cancellationToken) =>
{
    var body = request.Content is not null
        ? await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false)
        : null;
    captured = HttpSignatureMessage.FromHttpRequestMessage(request);
    captured.Body = body;
    return new HttpResponseMessage(HttpStatusCode.OK);
});

using var signingHandler = new WebBotAuthSigningHandler(
    new WebBotAuthSigningHandlerOptions
    {
        Key = key,
        SignatureAgent = agentUri,
    },
    time,
    transport);
using var client = new HttpClient(signingHandler);
using var response = await client.PostAsync(
    "https://origin.example/smoke",
    new StringContent("{}", System.Text.Encoding.UTF8, "application/json")).ConfigureAwait(false);
if (response.StatusCode != HttpStatusCode.OK || captured is null)
{
    throw new InvalidOperationException("Signing handler did not forward the request.");
}

var resolver = new InMemoryWebBotAuthKeyResolver().Add(agentUri, key.ToPublic());
var verifier = new WebBotAuthVerifier(new WebBotAuthVerificationOptions(), resolver, timeProvider: time);
var result = await verifier.VerifyAsync(captured).ConfigureAwait(false);
if (result.Outcome != WebBotAuthOutcome.Verified)
{
    throw new InvalidOperationException("Smoke verification failed: " + result.Outcome);
}

var middlewareOptions = new WebBotAuthMiddlewareOptions { LicenseId = "smoke" };
if (middlewareOptions.LicenseId != "smoke")
{
    throw new InvalidOperationException("AspNetCore options smoke failed.");
}

Console.WriteLine("Smoke test passed: signed and verified a request with WebBotAuth, HttpClient and AspNetCore packages.");

internal sealed class CaptureHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

    public CaptureHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
    {
        _handler = handler;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        return _handler(request, cancellationToken);
    }
}

internal sealed class FixedTimeProvider : TimeProvider
{
    private readonly DateTimeOffset _utcNow;

    public FixedTimeProvider(DateTimeOffset utcNow)
    {
        _utcNow = utcNow;
    }

    public override DateTimeOffset GetUtcNow()
    {
        return _utcNow;
    }
}
'@
    [System.IO.File]::WriteAllText((Join-Path $consumerDir 'Program.cs'), $program, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host 'Building the smoke consumer ...'
    & dotnet build $projectPath -c Release --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet build failed for the smoke consumer (exit code $LASTEXITCODE)."
    }

    Write-Host 'Running the smoke consumer ...'
    & dotnet run --project $projectPath -c Release --no-build --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet run failed for the smoke consumer (exit code $LASTEXITCODE)."
    }

    $sourceDescription = 'nuget.org'
    if ($null -ne $resolvedSource) {
        $sourceDescription = $resolvedSource
    }
    Write-Host "Smoke test passed for WebBotAuth $Version from $sourceDescription."
}
catch {
    [Console]::Error.WriteLine('ERROR: ' + $_.Exception.Message)
    $exitCode = 1
}
finally {
    if ($pushed) {
        Pop-Location
    }
    if ($null -eq $previousNuGetPackages) {
        [Environment]::SetEnvironmentVariable('NUGET_PACKAGES', $null, 'Process')
    }
    else {
        [Environment]::SetEnvironmentVariable('NUGET_PACKAGES', $previousNuGetPackages, 'Process')
    }
    for ($attempt = 0; $attempt -lt 3 -and (Test-Path -LiteralPath $workFull); $attempt++) {
        try {
            Remove-Item -LiteralPath $workFull -Recurse -Force -ErrorAction Stop
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (Test-Path -LiteralPath $workFull) {
        Write-Warning "Could not remove temporary directory $workFull."
    }
}

if ($exitCode -ne 0) {
    exit $exitCode
}
exit 0
