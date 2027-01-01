[CmdletBinding()]
param(
    [string]$PackageDirectory,
    [switch]$SkipPublicUrlCheck
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
    $PackageDirectory = Join-Path $root 'artifacts'
}
$directory = [System.IO.Path]::GetFullPath($PackageDirectory)

function Get-CsprojProperty {
    param(
        [System.Xml.XmlDocument]$Project,
        [string]$Name
    )
    foreach ($group in @($Project.DocumentElement.SelectNodes('PropertyGroup'))) {
        $node = $group.SelectSingleNode($Name)
        if ($null -ne $node -and -not [string]::IsNullOrWhiteSpace($node.InnerText)) {
            return $node.InnerText.Trim()
        }
    }
    return $null
}

function Get-ManifestRelativePath {
    param(
        [string]$Root,
        [string]$FullPath
    )
    $relative = $FullPath.Substring($Root.Length).TrimStart('\', '/')
    return $relative.Replace('\', '/')
}

function Read-ZipEntryText {
    param([System.IO.Compression.ZipArchiveEntry]$Entry)
    $stream = $Entry.Open()
    try {
        $reader = New-Object System.IO.StreamReader($stream)
        try {
            return $reader.ReadToEnd()
        }
        finally {
            $reader.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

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

$targetFrameworks = @()
foreach ($tfm in @($manifest.targetFrameworks)) {
    $value = ([string]$tfm).Trim()
    if (-not [string]::IsNullOrWhiteSpace($value)) {
        $targetFrameworks += $value
    }
}
if ($targetFrameworks.Count -eq 0) {
    throw "Package manifest $manifestPath must declare at least one target framework."
}
if (@($targetFrameworks | Select-Object -Unique).Count -ne $targetFrameworks.Count) {
    throw "Package manifest $manifestPath declares duplicate target frameworks."
}

$packages = @($manifest.packages)
if ($packages.Count -eq 0) {
    throw "Package manifest $manifestPath does not declare any packages."
}

# Validate the manifest against src/*/*.csproj before checking any package.
$srcRoot = Join-Path $root 'src'
if (-not (Test-Path -LiteralPath $srcRoot -PathType Container)) {
    throw "Source directory not found: $srcRoot"
}
$discovered = @{}
foreach ($projectDir in @(Get-ChildItem -LiteralPath $srcRoot -Directory | Sort-Object Name)) {
    foreach ($csproj in @(Get-ChildItem -LiteralPath $projectDir.FullName -Filter '*.csproj' -File | Sort-Object Name)) {
        $relative = Get-ManifestRelativePath -Root $root -FullPath $csproj.FullName
        $discovered[$relative] = $csproj.FullName
    }
}
if ($discovered.Count -eq 0) {
    throw "No src/*/*.csproj projects found under $srcRoot."
}

$listedProjects = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$listedIds = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($package in $packages) {
    $id = ([string]$package.id).Trim()
    $project = ([string]$package.project).Trim().Replace('\', '/')
    $assembly = ([string]$package.assembly).Trim()
    $dependencyId = ([string]$package.dependencyId).Trim()
    if ([string]::IsNullOrWhiteSpace($id) -or [string]::IsNullOrWhiteSpace($project) -or
        [string]::IsNullOrWhiteSpace($assembly) -or [string]::IsNullOrWhiteSpace($dependencyId)) {
        throw "Package manifest $manifestPath has an entry with a missing id, project, assembly or dependencyId."
    }
    if (-not $listedIds.Add($id)) {
        throw "Package manifest $manifestPath lists package '$id' more than once."
    }
    if (-not $listedProjects.Add($project)) {
        throw "Package manifest $manifestPath lists project '$project' more than once."
    }
    if (-not $discovered.ContainsKey($project)) {
        throw "Package manifest project '$project' does not match any src/*/*.csproj file."
    }

    $projectPath = $discovered[$project]
    $projectXml = New-Object System.Xml.XmlDocument
    try {
        $projectXml.Load($projectPath)
    }
    catch {
        throw "Unable to read project file ${project}: $($_.Exception.Message)"
    }

    $packageId = Get-CsprojProperty -Project $projectXml -Name 'PackageId'
    if ($packageId -ne $id) {
        throw "Package manifest id '$id' does not match PackageId '$packageId' in $project."
    }
    $assemblyName = Get-CsprojProperty -Project $projectXml -Name 'AssemblyName'
    if ($assembly -ne "$assemblyName.dll") {
        throw "Package manifest assembly '$assembly' does not match AssemblyName '$assemblyName' in $project."
    }
    $projectTargetFrameworks = Get-CsprojProperty -Project $projectXml -Name 'TargetFrameworks'
    if ([string]::IsNullOrWhiteSpace($projectTargetFrameworks)) {
        $projectTargetFrameworks = Get-CsprojProperty -Project $projectXml -Name 'TargetFramework'
    }
    $projectTfms = @()
    foreach ($tfm in @($projectTargetFrameworks -split ';')) {
        $value = $tfm.Trim()
        if (-not [string]::IsNullOrWhiteSpace($value)) {
            $projectTfms += $value
        }
    }
    $manifestTfmKey = (@($targetFrameworks | Sort-Object) -join ';')
    $projectTfmKey = (@($projectTfms | Sort-Object) -join ';')
    if ($manifestTfmKey -ne $projectTfmKey) {
        throw "Package manifest targetFrameworks '$($targetFrameworks -join ';')' do not match TargetFrameworks '$projectTargetFrameworks' in $project."
    }
}

$missingProjects = @($discovered.Keys | Where-Object { -not $listedProjects.Contains($_) } | Sort-Object)
if ($missingProjects.Count -gt 0) {
    throw "Package manifest $manifestPath is missing project(s): $($missingProjects -join ', ')"
}
if ($listedProjects.Count -ne $discovered.Count) {
    throw "Package manifest $manifestPath lists project(s) not found in src/*/*.csproj."
}

$propsPath = Join-Path $root 'Directory.Build.props'
if (-not (Test-Path -LiteralPath $propsPath -PathType Leaf)) {
    throw "Directory.Build.props not found: $propsPath"
}
$propsXml = New-Object System.Xml.XmlDocument
try {
    $propsXml.Load($propsPath)
}
catch {
    throw "Unable to read Directory.Build.props: $($_.Exception.Message)"
}
$expectedVersion = Get-CsprojProperty -Project $propsXml -Name 'VersionPrefix'
if ([string]::IsNullOrWhiteSpace($expectedVersion)) {
    throw "VersionPrefix not found in Directory.Build.props."
}

$expectedRootAssets = @(
    'LICENSE.md',
    'licenses/LICENSE-SMALL-BUSINESS.md',
    'licenses/LICENSE-COMMERCIAL.md',
    'README.md',
    'icon.png',
    'THIRD-PARTY-NOTICES.md'
)
$forbiddenAssets = @(
    'LICENSE-COMMUNITY.md',
    'licenses/LICENSE-COMMUNITY.md',
    'licenses/LICENSE.md',
    'LICENSE-SMALL-BUSINESS.md',
    'LICENSE-COMMERCIAL.md'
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
    $idPattern = '^' + [regex]::Escape($package.id) + '\.' + [regex]::Escape($expectedVersion) + '\.nupkg$'
    $candidates = @(Get-ChildItem -LiteralPath $directory -File | Where-Object { $_.Name -match $idPattern })
    if ($candidates.Count -eq 0) {
        throw "Missing package for $($package.id) version $expectedVersion in $directory (expected $($package.id).$expectedVersion.nupkg)."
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
            foreach ($fileName in @($package.assembly, ($package.assembly -replace '\.dll$', '.xml'))) {
                $entry = "lib/$tfm/$fileName"
                if ($entries -notcontains $entry) { $missing += $entry }
            }
        }

        if ($missing.Count -gt 0) {
            throw "Package $($package.id) is missing expected files: $($missing -join ', ')"
        }

        $presentForbidden = @($entries | Where-Object { $forbiddenAssets -contains $_ -or $_ -match '(?i)community' })
        if ($presentForbidden.Count -gt 0) {
            throw "Package $($package.id) contains forbidden legacy or misplaced license files: $($presentForbidden -join ', ')"
        }

        $licenseEntry = $zip.Entries | Where-Object { $_.FullName.Replace('\', '/') -eq 'LICENSE.md' } | Select-Object -First 1
        $readmeEntry = $zip.Entries | Where-Object { $_.FullName.Replace('\', '/') -eq 'README.md' } | Select-Object -First 1
        $licenseContent = Read-ZipEntryText -Entry $licenseEntry
        $readmeContent = Read-ZipEntryText -Entry $readmeEntry
        if ($licenseContent -notmatch 'Small Business' -or $readmeContent -notmatch 'Small Business') {
            throw "Package $($package.id) LICENSE.md/README.md must describe the Small Business License model."
        }
        if ($licenseContent -match 'LICENSE-COMMUNITY|LICENSE-COMMUNITY\.md' -or $readmeContent -match '\]\([^)]*LICENSE-COMMUNITY') {
            throw "Package $($package.id) LICENSE.md/README.md still references the retired LICENSE-COMMUNITY.md license file."
        }

        $unexpected = $entries | Where-Object {
            $_ -match '\.(user|suo|binlog)$' -or
            $_ -match '(^|/)(obj|bin|TestResults)/' -or
            $_ -match '(^|/)(providers\.json|packages\.json|eng/packages\.json)$' -or
            $_ -match '(^|/)(bom|sbom)(\.cdx)?\.json$' -or
            $_ -match '\.cdx\.json$' -or
            $_ -match '(^|/)PublicAPI\.(Shipped|Unshipped)\.txt$'
        }
        if ($unexpected) {
            throw "Package $($package.id) contains unexpected files: $($unexpected -join ', ')"
        }

        $nuspec = $zip.Entries | Where-Object { $_.FullName -like '*.nuspec' } | Select-Object -First 1
        if ($null -eq $nuspec) { throw "Package $($package.id) has no .nuspec." }
        $nuspecText = Read-ZipEntryText -Entry $nuspec
        if ($nuspecText -notmatch '<license type="file">LICENSE\.md</license>') {
            throw "Package $($package.id) nuspec does not declare LICENSE.md as license file."
        }
        if ($nuspecText -notmatch '<readme>README\.md</readme>') {
            throw "Package $($package.id) nuspec does not declare README.md."
        }
        if ($nuspecText -notmatch '<icon>icon\.png</icon>') {
            throw "Package $($package.id) nuspec does not declare icon.png."
        }
        if ($nuspecText -notmatch '<releaseNotes>[^<]+</releaseNotes>') {
            throw "Package $($package.id) nuspec does not declare releaseNotes."
        }

        foreach ($tfm in $targetFrameworks) {
            $groupPattern = '<group\s+targetFramework="' + [regex]::Escape($tfm) + '">(?<body>.*?)</group>'
            $groupMatch = [regex]::Match($nuspecText, $groupPattern, [System.Text.RegularExpressions.RegexOptions]::Singleline)
            if (-not $groupMatch.Success) {
                throw "Package $($package.id) nuspec is missing dependency group for $tfm."
            }
            $dependencyPattern = '<dependency id="' + [regex]::Escape($package.dependencyId) + '"'
            if (-not [regex]::IsMatch($groupMatch.Groups['body'].Value, $dependencyPattern)) {
                throw "Package $($package.id) nuspec dependency group for $tfm does not declare a dependency on $($package.dependencyId)."
            }
            $declaredDependencies = @()
            foreach ($dependencyMatch in [regex]::Matches($groupMatch.Groups['body'].Value, '<dependency\s+id="([^"]+)"')) {
                $declaredDependencies += $dependencyMatch.Groups[1].Value
            }
            $extraDependencies = @($declaredDependencies | Where-Object { $_ -ne $package.dependencyId })
            if ($extraDependencies.Count -gt 0) {
                throw "Package $($package.id) nuspec dependency group for $tfm declares unexpected dependencies: $($extraDependencies -join ', ')."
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
                throw "Package $($package.id) is missing real public metadata: set RepositoryUrl and PackageProjectUrl in Directory.Build.props before publishing (gate G2). For a local layout-only check pass -SkipPublicUrlCheck; publish.ps1 never skips this check."
            }
        }
        # SDK emits the deprecated placeholder licenseUrl alongside the modern file-based license.
        if ($nuspecText -notmatch '<licenseUrl>https://aka\.ms/deprecateLicenseUrl</licenseUrl>') {
            throw "Package $($package.id) nuspec has an unexpected licenseUrl."
        }

        $symbolZip = [System.IO.Compression.ZipFile]::OpenRead($symbolPath)
        try {
            $symbolEntries = $symbolZip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') }
            foreach ($tfm in $targetFrameworks) {
                $pdb = "lib/$tfm/$($package.assembly -replace '\.dll$', '.pdb')"
                if ($symbolEntries -notcontains $pdb) {
                    throw "Symbols package $($package.id) is missing $pdb."
                }
            }
        }
        finally {
            $symbolZip.Dispose()
        }

        Write-Host "OK $($package.id) $expectedVersion`: $($entries.Count) files, Small Business/Commercial license assets, readme/XML/symbols verified."
    }
    finally {
        $zip.Dispose()
    }
}

Write-Host 'All packages verified.'
