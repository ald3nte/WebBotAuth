# Manual fallback for publishing packages to nuget.org.
# Prefer the GitHub Actions "Release NuGet packages" workflow with NuGet Trusted Publishing (OIDC).
# If you must use an API key, create a short-lived key (maximum 30 days, scope WebBotAuth*, push packages)
# and delete it after publishing. Never commit keys or put them in repository secrets for manual runs.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ApiKey,
    [string]$Source = 'https://api.nuget.org/v3/index.json',
    [string]$PackageDirectory,
    [switch]$SkipSymbols
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
    $PackageDirectory = Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..')).Path 'artifacts'
}
$directory = [System.IO.Path]::GetFullPath($PackageDirectory)

& (Join-Path $PSScriptRoot 'verify-packages.ps1') -PackageDirectory $directory

$files = Get-ChildItem -LiteralPath $directory -File |
    Where-Object { $_.Extension -eq '.nupkg' -or (-not $SkipSymbols -and $_.Extension -eq '.snupkg') } |
    Sort-Object Name

if (-not $files) {
    throw "No packages found in $directory. Run scripts\pack.ps1 first."
}

foreach ($file in $files) {
    Write-Host "Publishing $($file.Name) to $Source ..."
    & dotnet nuget push $file.FullName --api-key $ApiKey --source $Source --skip-duplicate --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet nuget push failed for $($file.Name) (exit code $LASTEXITCODE)."
    }
}

Write-Host 'Publishing finished.'
