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

# Single source of truth for package ids, projects, assemblies and target frameworks.
$manifestPath = Join-Path (Join-Path $root 'eng') 'packages.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Package manifest not found: $manifestPath"
}
try {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
}
catch {
    throw "Package manifest $manifestPath is not valid JSON: $($_.Exception.Message)"
}
$packages = @($manifest.packages)
if ($packages.Count -eq 0) {
    throw "Package manifest $manifestPath does not declare any packages."
}

$projects = @()
foreach ($package in $packages) {
    $project = [string]$package.project
    if ([string]::IsNullOrWhiteSpace($project)) {
        throw "Package manifest $manifestPath has a package entry without a project path."
    }
    $relativeProject = $project.Replace('\', '/')
    $projectPath = Join-Path $root ($relativeProject.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $projectPath -PathType Leaf)) {
        throw "Package manifest project not found: $relativeProject"
    }
    $projects += @{ Relative = $relativeProject; Full = $projectPath }
}

foreach ($project in $projects) {
    Write-Host "Packing $($project.Relative) ..."
    & dotnet pack $project.Full -c $Configuration -o $output --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet pack failed for $($project.Relative) (exit code $LASTEXITCODE)."
    }
}

Get-ChildItem -LiteralPath $output -File | Select-Object Name, Length | Format-Table -AutoSize
