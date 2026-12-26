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
