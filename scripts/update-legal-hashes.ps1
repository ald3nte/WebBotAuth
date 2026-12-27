[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$termsPath = Join-Path $root 'site\terms.html'
$licensePath = Join-Path $root 'LICENSE-COMMERCIAL.md'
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

$termsHash = Get-Sha256Lower $termsPath
$licenseHash = Get-Sha256Lower $licensePath
$text = [System.IO.File]::ReadAllText($configPath)

$text = [regex]::Replace($text, 'termsHash:\s*"[^"]*"', 'termsHash: "' + $termsHash + '"')
$text = [regex]::Replace($text, 'licenseHash:\s*"[^"]*"', 'licenseHash: "' + $licenseHash + '"')

[System.IO.File]::WriteAllText($configPath, $text, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "termsHash:   $termsHash"
Write-Host "licenseHash: $licenseHash"
Write-Host 'Updated site/assets/config.js'
