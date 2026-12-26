[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $root 'artifacts'
}
$output = [System.IO.Path]::GetFullPath($OutputDirectory)

if (Test-Path -LiteralPath $output) {
    Remove-Item -LiteralPath $output -Recurse -Force
}
New-Item -ItemType Directory -Path $output -Force | Out-Null

$projects = @(
    'src/WebBotAuth/WebBotAuth.csproj',
    'src/WebBotAuth.HttpClient/WebBotAuth.HttpClient.csproj',
    'src/WebBotAuth.AspNetCore/WebBotAuth.AspNetCore.csproj'
)

foreach ($project in $projects) {
    Write-Host "Packing $project ..."
    & dotnet pack (Join-Path $root $project) -c $Configuration -o $output --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet pack failed for $project (exit code $LASTEXITCODE)."
    }
}

Get-ChildItem -LiteralPath $output -File | Select-Object Name, Length | Format-Table -AutoSize
