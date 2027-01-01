[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$termsPath = Join-Path $root 'site\terms.html'
$licensePath = Join-Path $root 'LICENSE-COMMERCIAL.md'
$smallBusinessPath = Join-Path $root 'LICENSE-SMALL-BUSINESS.md'
$configPath = Join-Path $root 'site\assets\config.js'

function Get-Sha256Lower {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.IO.File]::ReadAllBytes($Path))
        return (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
    }
    finally {
        $sha.Dispose()
    }
}

function Get-ConfigValue {
    param([string]$Text, [string]$Key)
    $match = [regex]::Match($Text, '\b' + [regex]::Escape($Key) + '\s*:\s*"([^"]*)"')
    if (-not $match.Success) {
        throw "Missing $Key in site/assets/config.js."
    }
    return $match.Groups[1].Value
}

function Assert-DateLabels {
    param(
        [string]$Path,
        [string]$Label,
        [string]$Pattern,
        [string]$Expected
    )
    $text = [System.IO.File]::ReadAllText($Path)
    $found = [regex]::Matches($text, $Pattern)
    if ($found.Count -eq 0) {
        throw "${Label}: no matching date label found in ${Path}."
    }
    foreach ($match in $found) {
        if ($match.Groups[1].Value -ne $Expected) {
            throw "${Label}: found $($match.Groups[1].Value) in ${Path} but config expects $Expected."
        }
    }
}

$text = [System.IO.File]::ReadAllText($configPath)
$termsVersion = Get-ConfigValue -Text $text -Key 'termsVersion'
$licenseVersion = Get-ConfigValue -Text $text -Key 'licenseVersion'

Assert-DateLabels -Path $termsPath -Label 'terms Version' -Pattern '(?i)\bVersion\s+(\d{4}-\d{2}-\d{2})' -Expected $termsVersion
Assert-DateLabels -Path $termsPath -Label 'terms Last updated' -Pattern '(?i)Last\s+updated:\s*(\d{4}-\d{2}-\d{2})' -Expected $termsVersion
Assert-DateLabels -Path $licensePath -Label 'LICENSE-COMMERCIAL License version' -Pattern '(?im)^\s*License\s+version:\s*(\d{4}-\d{2}-\d{2})\s*$' -Expected $licenseVersion
Assert-DateLabels -Path $licensePath -Label 'LICENSE-COMMERCIAL Effective date' -Pattern '(?im)^\s*Effective\s+date:\s*(\d{4}-\d{2}-\d{2})\s*$' -Expected $licenseVersion
Assert-DateLabels -Path $smallBusinessPath -Label 'LICENSE-SMALL-BUSINESS License version' -Pattern '(?im)^\s*License\s+version:\s*(\d{4}-\d{2}-\d{2})\s*$' -Expected $licenseVersion
Assert-DateLabels -Path $smallBusinessPath -Label 'LICENSE-SMALL-BUSINESS Effective date' -Pattern '(?im)^\s*Effective\s+date:\s*(\d{4}-\d{2}-\d{2})\s*$' -Expected $licenseVersion

$termsHash = Get-Sha256Lower $termsPath
$licenseHash = Get-Sha256Lower $licensePath

$text = [regex]::Replace($text, 'termsHash:\s*"[^"]*"', 'termsHash: "' + $termsHash + '"')
$text = [regex]::Replace($text, 'licenseHash:\s*"[^"]*"', 'licenseHash: "' + $licenseHash + '"')

[System.IO.File]::WriteAllText($configPath, $text, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "termsHash:   $termsHash"
Write-Host "licenseHash: $licenseHash"
Write-Host 'Updated site/assets/config.js'
