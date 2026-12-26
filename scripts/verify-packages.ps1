[CmdletBinding()]
param(
    [string]$PackageDirectory
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
    $PackageDirectory = Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..')).Path 'artifacts'
}
$directory = [System.IO.Path]::GetFullPath($PackageDirectory)

$packages = @(
    @{ Id = 'WebBotAuth'; Assembly = 'WebBotAuth.dll'; HasFramework = $false },
    @{ Id = 'WebBotAuth.HttpClient'; Assembly = 'WebBotAuth.HttpClient.dll'; HasFramework = $false },
    @{ Id = 'WebBotAuth.AspNetCore'; Assembly = 'WebBotAuth.AspNetCore.dll'; HasFramework = $true }
)

$expectedLicenseAssets = @(
    'LICENSE.md',
    'licenses/LICENSE-COMMUNITY.md',
    'licenses/LICENSE-COMMERCIAL.md',
    'README.md'
)

Add-Type -AssemblyName System.IO.Compression.FileSystem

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
        $entries = $zip.Entries | ForEach-Object { $_.FullName }
        $missing = @()
        foreach ($required in $expectedLicenseAssets) {
            if ($entries -notcontains $required) { $missing += $required }
        }

        foreach ($tfm in @('net8.0', 'net9.0')) {
            foreach ($file in @($package.Assembly, ($package.Assembly -replace '\.dll$', '.xml'))) {
                $entry = "lib/$tfm/$file"
                if ($entries -notcontains $entry) { $missing += $entry }
            }
        }

        if ($package.HasFramework -and ($entries -notcontains 'lib/net8.0/_._')) {
            # Framework references do not require _._ placeholders, but keep the check explicit.
            Write-Verbose "$($package.Id): no _._ placeholder (allowed for FrameworkReference packages)."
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
        # SDK emits the deprecated placeholder licenseUrl alongside the modern file-based license.
        if ($nuspecText -notmatch '<licenseUrl>https://aka\.ms/deprecateLicenseUrl</licenseUrl>') {
            throw "Package $($package.Id) nuspec has an unexpected licenseUrl."
        }

        $symbolZip = [System.IO.Compression.ZipFile]::OpenRead($symbolPath)
        try {
            $symbolEntries = $symbolZip.Entries | ForEach-Object { $_.FullName }
            foreach ($tfm in @('net8.0', 'net9.0')) {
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
