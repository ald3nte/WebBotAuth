[CmdletBinding()]
param(
    [string]$PackageDirectory,
    [switch]$SkipPublicUrlCheck
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
    $PackageDirectory = Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..')).Path 'artifacts'
}
$directory = [System.IO.Path]::GetFullPath($PackageDirectory)

# Keep in sync with TargetFrameworks in src/*/*.csproj.
$targetFrameworks = @('net8.0', 'net9.0', 'net10.0')

$packages = @(
    @{ Id = 'WebBotAuth'; Assembly = 'WebBotAuth.dll'; DependencyId = 'BouncyCastle.Cryptography' },
    @{ Id = 'WebBotAuth.HttpClient'; Assembly = 'WebBotAuth.HttpClient.dll'; DependencyId = 'WebBotAuth' },
    @{ Id = 'WebBotAuth.AspNetCore'; Assembly = 'WebBotAuth.AspNetCore.dll'; DependencyId = 'WebBotAuth' }
)

$expectedRootAssets = @(
    'LICENSE.md',
    'licenses/LICENSE-COMMUNITY.md',
    'licenses/LICENSE-COMMERCIAL.md',
    'README.md',
    'icon.png',
    'THIRD-PARTY-NOTICES.md'
)

try {
    [void][System.IO.Compression.ZipFile]
}
catch {
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    }
    catch {
        Add-Type -AssemblyName System.IO.Compression.ZipFile -ErrorAction Stop
    }
}

foreach ($package in $packages) {
    $idPattern = '^' + [regex]::Escape($package.Id) + '\.\d[^\\/]*\.nupkg$'
    $candidates = @(Get-ChildItem -LiteralPath $directory -File | Where-Object { $_.Name -match $idPattern })
    if ($candidates.Count -eq 0) {
        throw "Missing package for $($package.Id) in $directory."
    }

    $file = $candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $path = $file.FullName
    $symbolPath = Join-Path $directory ($file.BaseName + '.snupkg')
    if (-not (Test-Path -LiteralPath $symbolPath)) {
        throw "Missing symbols package: $symbolPath"
    }

    $zip = [System.IO.Compression.ZipFile]::OpenRead($path)
    try {
        # Normalize path separators: MSBuild on Windows can emit backslash-separated
        # entry names, while NuGet/zip consumers on Linux expect forward slashes.
        $entries = $zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') }
        $missing = @()
        foreach ($required in $expectedRootAssets) {
            if ($entries -notcontains $required) { $missing += $required }
        }

        foreach ($tfm in $targetFrameworks) {
            foreach ($fileName in @($package.Assembly, ($package.Assembly -replace '\.dll$', '.xml'))) {
                $entry = "lib/$tfm/$fileName"
                if ($entries -notcontains $entry) { $missing += $entry }
            }
        }

        if ($missing.Count -gt 0) {
            throw "Package $($package.Id) is missing expected files: $($missing -join ', ')"
        }

        $unexpected = $entries | Where-Object { $_ -match '\.(user|suo|binlog)$' -or $_ -match '(^|/)(obj|bin|TestResults)/' }
        if ($unexpected) {
            throw "Package $($package.Id) contains unexpected files: $($unexpected -join ', ')"
        }

        $nuspec = $zip.Entries | Where-Object { $_.FullName -like '*.nuspec' } | Select-Object -First 1
        if ($null -eq $nuspec) { throw "Package $($package.Id) has no .nuspec." }
        $reader = New-Object System.IO.StreamReader($nuspec.Open())
        try { $nuspecText = $reader.ReadToEnd() } finally { $reader.Dispose() }
        if ($nuspecText -notmatch '<license type="file">LICENSE\.md</license>') {
            throw "Package $($package.Id) nuspec does not declare LICENSE.md as license file."
        }
        if ($nuspecText -notmatch '<readme>README\.md</readme>') {
            throw "Package $($package.Id) nuspec does not declare README.md."
        }
        if ($nuspecText -notmatch '<icon>icon\.png</icon>') {
            throw "Package $($package.Id) nuspec does not declare icon.png."
        }
        if ($nuspecText -notmatch '<releaseNotes>[^<]+</releaseNotes>') {
            throw "Package $($package.Id) nuspec does not declare releaseNotes."
        }

        foreach ($tfm in $targetFrameworks) {
            $groupPattern = '<group\s+targetFramework="' + [regex]::Escape($tfm) + '">(?<body>.*?)</group>'
            $groupMatch = [regex]::Match($nuspecText, $groupPattern, [System.Text.RegularExpressions.RegexOptions]::Singleline)
            if (-not $groupMatch.Success) {
                throw "Package $($package.Id) nuspec is missing dependency group for $tfm."
            }
            $dependencyPattern = '<dependency id="' + [regex]::Escape($package.DependencyId) + '"'
            if (-not [regex]::IsMatch($groupMatch.Groups['body'].Value, $dependencyPattern)) {
                throw "Package $($package.Id) nuspec dependency group for $tfm does not declare a dependency on $($package.DependencyId)."
            }
        }

        if (-not $SkipPublicUrlCheck) {
            $projectUrlMatch = [regex]::Match($nuspecText, '<projectUrl>([^<]+)</projectUrl>')
            $repoUrlMatch = [regex]::Match($nuspecText, '<repository\b[^>]*\burl="([^"]+)"')
            $projectUrl = if ($projectUrlMatch.Success) { $projectUrlMatch.Groups[1].Value } else { '' }
            $repoUrl = if ($repoUrlMatch.Success) { $repoUrlMatch.Groups[1].Value } else { '' }
            $placeholderPattern = '(\[|\]|your-org|example\.com)'
            if ([string]::IsNullOrWhiteSpace($projectUrl) -or $projectUrl -match $placeholderPattern -or
                [string]::IsNullOrWhiteSpace($repoUrl) -or $repoUrl -match $placeholderPattern) {
                throw "Package $($package.Id) is missing real public metadata: set RepositoryUrl and PackageProjectUrl in Directory.Build.props before publishing (gate G2). For a local layout-only check pass -SkipPublicUrlCheck; publish.ps1 never skips this check."
            }
        }
        # SDK emits the deprecated placeholder licenseUrl alongside the modern file-based license.
        if ($nuspecText -notmatch '<licenseUrl>https://aka\.ms/deprecateLicenseUrl</licenseUrl>') {
            throw "Package $($package.Id) nuspec has an unexpected licenseUrl."
        }

        $symbolZip = [System.IO.Compression.ZipFile]::OpenRead($symbolPath)
        try {
            $symbolEntries = $symbolZip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') }
            foreach ($tfm in $targetFrameworks) {
                $pdb = "lib/$tfm/$($package.Assembly -replace '\.dll$', '.pdb')"
                if ($symbolEntries -notcontains $pdb) {
                    throw "Symbols package $($package.Id) is missing $pdb."
                }
            }
        }
        finally {
            $symbolZip.Dispose()
        }

        Write-Host "OK $($package.Id): $($entries.Count) files, license/readme/XML/symbols verified."
    }
    finally {
        $zip.Dispose()
    }
}

Write-Host 'All packages verified.'
