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

$packages = @(Get-ChildItem -LiteralPath $directory -File |
    Where-Object { $_.Extension -eq '.nupkg' } |
    Sort-Object Name)
$symbols = @(Get-ChildItem -LiteralPath $directory -File |
    Where-Object { $_.Extension -eq '.snupkg' } |
    Sort-Object Name)

if ($packages.Count -eq 0) {
    throw "No package files found in $directory. Run scripts\pack.ps1 first."
}
if (-not $SkipSymbols -and $symbols.Count -eq 0) {
    throw "No symbol packages found in $directory. Run scripts\pack.ps1 first or pass -SkipSymbols."
}

# Push .nupkg with --no-symbols first, then push each .snupkg once separately.
# No --skip-duplicate: an existing version must fail visibly instead of being silently skipped.
foreach ($file in $packages) {
    Write-Host "Publishing package $($file.Name) to $Source ..."
    & dotnet nuget push $file.FullName --api-key $ApiKey --source $Source --no-symbols --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet nuget push failed for $($file.Name) (exit code $LASTEXITCODE)."
    }
}

if (-not $SkipSymbols) {
    foreach ($file in $symbols) {
        Write-Host "Publishing symbols $($file.Name) to $Source ..."
        & dotnet nuget push $file.FullName --api-key $ApiKey --source $Source --nologo
        if ($LASTEXITCODE -ne 0) {
            throw "dotnet nuget push failed for $($file.Name) (exit code $LASTEXITCODE)."
        }
    }
}

Write-Host 'Publishing finished.'
