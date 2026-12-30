[CmdletBinding()]
param(
    [string]$Backup,
    [string]$Manifest,
    [string]$PassphraseFile,
    [switch]$WranglerLocal,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

$script:FormatVersion = 'WBA1'
$script:Pbkdf2Iterations = 600000
$script:MinPassphraseLength = 20

# Manifest metadata advisory: manifest JSON is not independently signed/MACed.
# Restore validates every consumed field: file basename against the backup path,
# database against infra/paddle-worker/wrangler.toml (all restore modes), and
# format/cipher/mac/kdf/iterations against the WBA1 implementation below.
# timestampUtc is informational only and must not be trusted for ordering/state.

function Get-RepoRoot {
    return [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path)
}

function Resolve-FullPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'A non-empty path is required.'
    }
    $expanded = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    return [System.IO.Path]::GetFullPath($expanded)
}

function Resolve-ExistingFile {
    param([string]$Path, [string]$Description)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$Description path is required."
    }
    try {
        $item = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        throw "$Description not found: $Path"
    }
    if (-not (Test-Path -LiteralPath $item.ProviderPath -PathType Leaf)) {
        throw "$Description is not a file: $Path"
    }
    return [System.IO.Path]::GetFullPath($item.ProviderPath)
}

function Test-PathInside {
    param([string]$Candidate, [string]$Root)
    $c = [System.IO.Path]::GetFullPath($Candidate).TrimEnd([char[]]@('\', '/'))
    $r = [System.IO.Path]::GetFullPath($Root).TrimEnd([char[]]@('\', '/'))
    if ($c.Equals($r, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    $prefix = $r + [System.IO.Path]::DirectorySeparatorChar
    return $c.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Remove-TempPathStrict {
    param([string]$Path, [string]$Description, [switch]$Recurse)
    if (Test-Path -LiteralPath $Path) {
        if ($Recurse) {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
        }
        else {
            Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $Path) {
            throw "Failed to remove temporary $Description."
        }
    }
}

function Clear-BackupPassphraseEnvironment {
    [System.Environment]::SetEnvironmentVariable('WEBBOTAUTH_BACKUP_PASSPHRASE', $null, 'Process')
}

function Get-Sha256Hex {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) {
        throw 'Cannot hash null bytes.'
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant())
    }
    finally {
        $sha.Dispose()
    }
}

function Test-FixedTimeEquals {
    param([byte[]]$Left, [byte[]]$Right)
    if ($null -eq $Left -or $null -eq $Right -or $Left.Length -ne $Right.Length) {
        return $false
    }
    $diff = 0
    for ($i = 0; $i -lt $Left.Length; $i++) {
        $diff = $diff -bor ($Left[$i] -bxor $Right[$i])
    }
    return ($diff -eq 0)
}

function Get-RandomBytes {
    param([int]$Count)
    $bytes = New-Object byte[] $Count
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    }
    finally {
        $rng.Dispose()
    }
    return ,$bytes
}

function Get-SlicedBytes {
    param([byte[]]$Bytes, [int]$Offset, [int]$Count)
    $slice = New-Object byte[] $Count
    [System.Array]::Copy($Bytes, $Offset, $slice, 0, $Count)
    return ,$slice
}

function Get-Wba1Header {
    $header = New-Object byte[] 8
    $magic = [System.Text.Encoding]::ASCII.GetBytes($script:FormatVersion)
    [System.Array]::Copy($magic, 0, $header, 0, 4)
    $iterations = [uint32]$script:Pbkdf2Iterations
    $header[4] = [byte](($iterations -shr 24) -band 0xFF)
    $header[5] = [byte](($iterations -shr 16) -band 0xFF)
    $header[6] = [byte](($iterations -shr 8) -band 0xFF)
    $header[7] = [byte]($iterations -band 0xFF)
    return ,$header
}

function Get-Wba1Keys {
    param([string]$Passphrase, [byte[]]$Salt, [int]$Iterations)
    $passBytes = [System.Text.Encoding]::UTF8.GetBytes($Passphrase)
    try {
        $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
            $passBytes,
            $Salt,
            $Iterations,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )
        try {
            $material = $kdf.GetBytes(64)
        }
        finally {
            $kdf.Dispose()
        }
    }
    finally {
        [System.Array]::Clear($passBytes, 0, $passBytes.Length)
    }
    $encKey = Get-SlicedBytes -Bytes $material -Offset 0 -Count 32
    $macKey = Get-SlicedBytes -Bytes $material -Offset 32 -Count 32
    [System.Array]::Clear($material, 0, $material.Length)
    return @{ EncKey = $encKey; MacKey = $macKey }
}

function New-HmacSha256 {
    param([byte[]]$Key, [byte[]]$Data)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    try {
        $hmac.Key = $Key
        $mac = $hmac.ComputeHash($Data)
        return ,$mac
    }
    finally {
        $hmac.Dispose()
    }
}

function Invoke-AesCbcEncrypt {
    param([byte[]]$Key, [byte[]]$IV, [byte[]]$Plaintext)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.KeySize = 256
        $aes.BlockSize = 128
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $Key
        $aes.IV = $IV
        $encryptor = $aes.CreateEncryptor()
        try {
            $cipher = $encryptor.TransformFinalBlock($Plaintext, 0, $Plaintext.Length)
        }
        finally {
            $encryptor.Dispose()
        }
        return ,$cipher
    }
    finally {
        $aes.Dispose()
    }
}

function Invoke-AesCbcDecrypt {
    param([byte[]]$Key, [byte[]]$IV, [byte[]]$Ciphertext)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.KeySize = 256
        $aes.BlockSize = 128
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $Key
        $aes.IV = $IV
        $decryptor = $aes.CreateDecryptor()
        try {
            $plain = $decryptor.TransformFinalBlock($Ciphertext, 0, $Ciphertext.Length)
        }
        finally {
            $decryptor.Dispose()
        }
        return ,$plain
    }
    finally {
        $aes.Dispose()
    }
}

function ConvertTo-Wba1Bytes {
    param([byte[]]$Plaintext, [string]$Passphrase)
    if ($null -eq $Plaintext) {
        throw 'Plaintext is required.'
    }
    $salt = Get-RandomBytes -Count 16
    $iv = Get-RandomBytes -Count 16
    $header = Get-Wba1Header
    $keys = Get-Wba1Keys -Passphrase $Passphrase -Salt $salt -Iterations $script:Pbkdf2Iterations
    $cipher = Invoke-AesCbcEncrypt -Key $keys.EncKey -IV $iv -Plaintext $Plaintext

    $prefixLength = $header.Length + $salt.Length + $iv.Length + $cipher.Length
    $prefix = New-Object byte[] $prefixLength
    [System.Array]::Copy($header, 0, $prefix, 0, $header.Length)
    [System.Array]::Copy($salt, 0, $prefix, $header.Length, $salt.Length)
    [System.Array]::Copy($iv, 0, $prefix, ($header.Length + $salt.Length), $iv.Length)
    [System.Array]::Copy($cipher, 0, $prefix, ($header.Length + $salt.Length + $iv.Length), $cipher.Length)

    $mac = New-HmacSha256 -Key $keys.MacKey -Data $prefix
    $envelope = New-Object byte[] ($prefix.Length + $mac.Length)
    [System.Array]::Copy($prefix, 0, $envelope, 0, $prefix.Length)
    [System.Array]::Copy($mac, 0, $envelope, $prefix.Length, $mac.Length)
    return ,$envelope
}

function ConvertFrom-Wba1Bytes {
    param([byte[]]$Envelope, [string]$Passphrase)
    if ($null -eq $Envelope -or $Envelope.Length -lt 88) {
        throw 'Backup envelope is truncated or invalid.'
    }
    if ($Envelope[0] -ne 0x57 -or $Envelope[1] -ne 0x42 -or $Envelope[2] -ne 0x41 -or $Envelope[3] -ne 0x31) {
        throw 'Unsupported backup format (expected WBA1 header).'
    }
    $iterations = ([uint32]$Envelope[4] -shl 24) -bor
        ([uint32]$Envelope[5] -shl 16) -bor
        ([uint32]$Envelope[6] -shl 8) -bor
        [uint32]$Envelope[7]
    if ($iterations -ne [uint32]$script:Pbkdf2Iterations) {
        throw 'Unsupported WBA1 iteration count in backup header.'
    }

    $macOffset = $Envelope.Length - 32
    $cipherLength = $macOffset - 40
    if ($cipherLength -lt 16 -or ($cipherLength % 16) -ne 0) {
        throw 'Backup ciphertext length is invalid.'
    }
    $prefix = Get-SlicedBytes -Bytes $Envelope -Offset 0 -Count $macOffset
    $givenMac = Get-SlicedBytes -Bytes $Envelope -Offset $macOffset -Count 32
    $salt = Get-SlicedBytes -Bytes $Envelope -Offset 8 -Count 16
    $iv = Get-SlicedBytes -Bytes $Envelope -Offset 24 -Count 16
    $cipher = Get-SlicedBytes -Bytes $Envelope -Offset 40 -Count $cipherLength

    $keys = Get-Wba1Keys -Passphrase $Passphrase -Salt $salt -Iterations $iterations
    $expectedMac = New-HmacSha256 -Key $keys.MacKey -Data $prefix
    if (-not (Test-FixedTimeEquals -Left $expectedMac -Right $givenMac)) {
        throw 'Backup authentication failed (MAC mismatch: corrupted data or wrong passphrase).'
    }
    try {
        $plain = Invoke-AesCbcDecrypt -Key $keys.EncKey -IV $iv -Ciphertext $cipher
    }
    catch {
        throw 'Backup decryption failed (corrupted ciphertext or wrong passphrase).'
    }
    return ,$plain
}

function ConvertTo-NormalizedSqlBytes {
    param([byte[]]$Raw)
    if ($null -eq $Raw -or $Raw.Length -eq 0) {
        throw 'Export SQL is empty.'
    }
    $offset = 0
    if ($Raw.Length -ge 3 -and $Raw[0] -eq 0xEF -and $Raw[1] -eq 0xBB -and $Raw[2] -eq 0xBF) {
        $offset = 3
    }
    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    try {
        $text = $strictUtf8.GetString($Raw, $offset, ($Raw.Length - $offset))
    }
    catch {
        throw 'Export SQL is not valid UTF-8.'
    }
    if ($text.IndexOf([char]0) -ge 0) {
        throw 'Export SQL contains NUL bytes.'
    }
    $text = $text.Replace("`r`n", "`n").Replace("`r", "`n")
    $text = $text.TrimEnd() + "`n"
    if ([string]::IsNullOrWhiteSpace($text)) {
        throw 'Export SQL is empty.'
    }
    return ,([System.Text.Encoding]::UTF8.GetBytes($text))
}

function Get-D1DatabaseName {
    param([string]$ConfigPath)
    $text = [System.IO.File]::ReadAllText($ConfigPath)
    $section = [regex]::Match(
        $text,
        '(?ms)^\s*\[\[d1_databases\]\].*?(?=^\s*\[|\z)'
    )
    if (-not $section.Success) {
        throw "wrangler config has no [[d1_databases]] section: $ConfigPath"
    }
    $nameMatch = [regex]::Match(
        $section.Value,
        '(?m)^\s*database_name\s*=\s*"([^"]+)"'
    )
    if (-not $nameMatch.Success) {
        throw "wrangler config has no d1 database_name: $ConfigPath"
    }
    return $nameMatch.Groups[1].Value
}

function Get-BackupPassphrase {
    param([string]$PassphraseFilePath, [string]$RepoRoot)
    $envPassphrase = [System.Environment]::GetEnvironmentVariable('WEBBOTAUTH_BACKUP_PASSPHRASE', 'Process')
    # Scrub immediately after reading so child processes never inherit the secret.
    Clear-BackupPassphraseEnvironment
    $hasEnv = -not [string]::IsNullOrEmpty($envPassphrase)
    $hasFile = -not [string]::IsNullOrWhiteSpace($PassphraseFilePath)
    if ($hasEnv -and $hasFile) {
        throw 'Provide the backup passphrase via only one of WEBBOTAUTH_BACKUP_PASSPHRASE or -PassphraseFile.'
    }
    if ($hasEnv) {
        $passphrase = $envPassphrase
    }
    elseif ($hasFile) {
        $resolved = Resolve-ExistingFile -Path $PassphraseFilePath -Description 'Passphrase file'
        if (Test-PathInside -Candidate $resolved -Root $RepoRoot) {
            throw 'Refusing to read the passphrase file from inside the repository.'
        }
        $text = [System.IO.File]::ReadAllText($resolved, [System.Text.Encoding]::UTF8)
        $text = $text.TrimStart([char[]]@([char]0xFEFF))
        $text = $text.TrimEnd([char[]]@([char]13, [char]10))
        if ($text.IndexOfAny([char[]]@([char]13, [char]10)) -ge 0) {
            throw 'Passphrase file must contain a single line.'
        }
        $passphrase = $text
    }
    else {
        throw 'Backup passphrase is not set. Set WEBBOTAUTH_BACKUP_PASSPHRASE or use -PassphraseFile outside the repository.'
    }
    if ([string]::IsNullOrWhiteSpace($passphrase) -or $passphrase.Length -lt $script:MinPassphraseLength) {
        throw "Backup passphrase must be at least $($script:MinPassphraseLength) characters."
    }
    return $passphrase
}

function Get-RequiredManifestString {
    param($ManifestObject, [string]$Name)
    $property = $ManifestObject.PSObject.Properties[$Name]
    if ($null -eq $property -or $property.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($property.Value)) {
        throw "Manifest is missing required string field '$Name'."
    }
    return [string]$property.Value
}

function Get-RequiredManifestInt64 {
    param($ManifestObject, [string]$Name)
    $property = $ManifestObject.PSObject.Properties[$Name]
    if ($null -eq $property -or $null -eq $property.Value -or $property.Value -is [string]) {
        throw "Manifest is missing required numeric field '$Name'."
    }
    $value = 0L
    try {
        $value = [int64]$property.Value
    }
    catch {
        throw "Manifest field '$Name' is not a valid integer."
    }
    if ($value -lt 0) {
        throw "Manifest field '$Name' must not be negative."
    }
    return $value
}

function Read-BackupManifest {
    param([string]$Path, [string]$ExpectedBackupFileName)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Manifest not found: $Path"
    }
    try {
        $text = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        $object = $text | ConvertFrom-Json
    }
    catch {
        throw 'Manifest is not valid JSON.'
    }
    if ($null -eq $object) {
        throw 'Manifest is empty or invalid.'
    }
    $format = Get-RequiredManifestString -ManifestObject $object -Name 'format'
    if ($format -cne $script:FormatVersion) {
        throw "Unsupported manifest format '$format' (expected $($script:FormatVersion))."
    }
    $cipher = Get-RequiredManifestString -ManifestObject $object -Name 'cipher'
    if ($cipher -cne 'AES-256-CBC') {
        throw "Unsupported manifest cipher '$cipher' (expected AES-256-CBC)."
    }
    $mac = Get-RequiredManifestString -ManifestObject $object -Name 'mac'
    if ($mac -cne 'HMAC-SHA256') {
        throw "Unsupported manifest MAC '$mac' (expected HMAC-SHA256)."
    }
    $kdf = Get-RequiredManifestString -ManifestObject $object -Name 'kdf'
    if ($kdf -cne 'PBKDF2-HMAC-SHA256') {
        throw "Unsupported manifest kdf '$kdf' (expected PBKDF2-HMAC-SHA256)."
    }
    $iterations = Get-RequiredManifestInt64 -ManifestObject $object -Name 'iterations'
    if ($iterations -ne [int64]$script:Pbkdf2Iterations) {
        throw "Manifest iterations $iterations does not match expected $($script:Pbkdf2Iterations)."
    }
    $timestampUtc = Get-RequiredManifestString -ManifestObject $object -Name 'timestampUtc'
    if ($timestampUtc -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') {
        throw 'Manifest timestampUtc is not a UTC ISO-8601 timestamp.'
    }
    $database = Get-RequiredManifestString -ManifestObject $object -Name 'database'
    $file = Get-RequiredManifestString -ManifestObject $object -Name 'file'
    if ([string]::IsNullOrWhiteSpace($ExpectedBackupFileName) -or $file -cne $ExpectedBackupFileName) {
        throw "Manifest file '$file' does not match backup filename '$ExpectedBackupFileName'."
    }
    $plaintextSha = Get-RequiredManifestString -ManifestObject $object -Name 'plaintextSha256'
    $ciphertextSha = Get-RequiredManifestString -ManifestObject $object -Name 'ciphertextSha256'
    if ($plaintextSha -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'Manifest plaintextSha256 is not a SHA-256 hex digest.'
    }
    if ($ciphertextSha -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'Manifest ciphertextSha256 is not a SHA-256 hex digest.'
    }
    $plaintextBytes = Get-RequiredManifestInt64 -ManifestObject $object -Name 'plaintextBytes'
    $ciphertextBytes = Get-RequiredManifestInt64 -ManifestObject $object -Name 'ciphertextBytes'
    return [pscustomobject]@{
        Format           = $format
        Database         = $database
        File             = $file
        Cipher           = $cipher
        Mac              = $mac
        Kdf              = $kdf
        Iterations       = $iterations
        TimestampUtc     = $timestampUtc
        PlaintextSha256  = $plaintextSha.ToLowerInvariant()
        CiphertextSha256 = $ciphertextSha.ToLowerInvariant()
        PlaintextBytes   = $plaintextBytes
        CiphertextBytes  = $ciphertextBytes
    }
}

function Find-ManifestPath {
    param([string]$BackupPath, [string]$ExplicitManifest)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitManifest)) {
        return (Resolve-ExistingFile -Path $ExplicitManifest -Description 'Manifest file')
    }
    $primary = $BackupPath + '.json'
    if (Test-Path -LiteralPath $primary -PathType Leaf) {
        return $primary
    }
    $alternative = [System.IO.Path]::ChangeExtension($BackupPath, '.json')
    if ($alternative -ne $primary -and (Test-Path -LiteralPath $alternative -PathType Leaf)) {
        return $alternative
    }
    throw "Manifest file not found for backup: $primary"
}

function Invoke-PythonVerifier {
    param([string]$SqlPath, [string]$RepoRoot, [switch]$Quiet)
    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if ($null -eq $pythonCommand) {
        throw 'python was not found on PATH; Python 3 is required to run scripts/verify-d1-sql.py.'
    }
    $verifyScript = Join-Path $RepoRoot 'scripts\verify-d1-sql.py'
    if (-not (Test-Path -LiteralPath $verifyScript -PathType Leaf)) {
        throw "Verifier script not found: $verifyScript"
    }
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        if ($Quiet) {
            & $pythonCommand.Source $verifyScript $SqlPath *> $null
        }
        else {
            & $pythonCommand.Source $verifyScript $SqlPath
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $oldPreference
    }
    if ($exitCode -ne 0) {
        throw "verify-d1-sql.py failed with exit code $exitCode."
    }
}

function Invoke-LocalD1Import {
    param([string]$SqlPath, [string]$DatabaseName, [string]$RepoRoot, [string]$WorkDir)
    $npx = Get-Command npx -ErrorAction SilentlyContinue
    if ($null -eq $npx) {
        throw 'npx was not found on PATH; Node.js is required for -WranglerLocal.'
    }
    $configAbsolute = Join-Path $RepoRoot 'infra\paddle-worker\wrangler.toml'
    if (-not (Test-Path -LiteralPath $configAbsolute -PathType Leaf)) {
        throw "Wrangler config not found: $configAbsolute"
    }
    $persistDir = Join-Path $WorkDir 'wrangler-persist'
    New-Item -ItemType Directory -Path $persistDir -Force | Out-Null
    $logFile = Join-Path $WorkDir 'wrangler-local.log'
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Push-Location -LiteralPath $WorkDir
        try {
            & npx --yes wrangler@4 d1 execute $DatabaseName --local --persist-to $persistDir --file $SqlPath --config $configAbsolute --yes *> $logFile
            $exitCode = $LASTEXITCODE
        }
        finally {
            Pop-Location
        }
    }
    finally {
        $ErrorActionPreference = $oldPreference
    }
    if ($exitCode -ne 0) {
        $tail = ''
        if (Test-Path -LiteralPath $logFile) {
            $tail = ((Get-Content -LiteralPath $logFile -Tail 20 -ErrorAction SilentlyContinue) -join [System.Environment]::NewLine)
        }
        throw "wrangler local D1 import failed (exit code $exitCode). $tail"
    }
    Write-Host "Local D1 import verified with wrangler --local --persist-to <temp> (database $DatabaseName); throwaway state removed."
}

function Invoke-RestoreVerification {
    param(
        [string]$BackupPath,
        [string]$ManifestPath,
        [string]$Passphrase,
        [string]$RepoRoot,
        [switch]$RunWranglerLocal,
        [switch]$QuietVerifier
    )
    $expectedBackupFileName = [System.IO.Path]::GetFileName($BackupPath)
    $manifestInfo = Read-BackupManifest -Path $ManifestPath -ExpectedBackupFileName $expectedBackupFileName

    $configAbsolute = Join-Path $RepoRoot 'infra\paddle-worker\wrangler.toml'
    if (-not (Test-Path -LiteralPath $configAbsolute -PathType Leaf)) {
        throw "Wrangler config not found: $configAbsolute"
    }
    $configDatabase = Get-D1DatabaseName -ConfigPath $configAbsolute
    if ($manifestInfo.Database -cne $configDatabase) {
        throw "Manifest database '$($manifestInfo.Database)' does not match wrangler.toml database_name '$configDatabase'."
    }

    $envelope = [System.IO.File]::ReadAllBytes($BackupPath)
    $ciphertextSha = Get-Sha256Hex -Bytes $envelope
    if ($ciphertextSha -ne $manifestInfo.CiphertextSha256) {
        throw 'Manifest ciphertext SHA-256 does not match the backup file.'
    }
    if ([int64]$envelope.Length -ne $manifestInfo.CiphertextBytes) {
        throw 'Manifest ciphertext byte size does not match the backup file.'
    }

    $plaintext = ConvertFrom-Wba1Bytes -Envelope $envelope -Passphrase $Passphrase
    try {
        $plaintextSha = Get-Sha256Hex -Bytes $plaintext
        if ($plaintextSha -ne $manifestInfo.PlaintextSha256) {
            throw 'Decrypted plaintext SHA-256 does not match the manifest.'
        }
        if ([int64]$plaintext.Length -ne $manifestInfo.PlaintextBytes) {
            throw 'Decrypted plaintext byte size does not match the manifest.'
        }

        $workDir = Join-Path ([System.IO.Path]::GetTempPath()) ('webbotauth-d1-restore-' + [Guid]::NewGuid().ToString('N'))
        if (Test-PathInside -Candidate $workDir -Root $RepoRoot) {
            throw 'Temporary directory is inside the repository; refusing to write plaintext there.'
        }
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $sqlPath = Join-Path $workDir 'restore-verify.sql'
        try {
            [System.IO.File]::WriteAllBytes($sqlPath, $plaintext)
            Write-Host "Manifest verified: format WBA1, database $($manifestInfo.Database), ciphertext SHA-256 matches, plaintext SHA-256 matches."
            Invoke-PythonVerifier -SqlPath $sqlPath -RepoRoot $RepoRoot -Quiet:$QuietVerifier
            if ($RunWranglerLocal) {
                Invoke-LocalD1Import -SqlPath $sqlPath -DatabaseName $manifestInfo.Database -RepoRoot $RepoRoot -WorkDir $workDir
            }
            Write-Host 'Restore verification passed.'
        }
        finally {
            Remove-TempPathStrict -Path $workDir -Description 'restore directory (plaintext SQL)' -Recurse
        }
    }
    finally {
        if ($null -ne $plaintext) {
            [System.Array]::Clear($plaintext, 0, $plaintext.Length)
        }
    }
}

function Get-SyntheticSelfTestSql {
    return @'
PRAGMA defer_foreign_keys=TRUE;
CREATE TABLE license_counters (
  year INTEGER PRIMARY KEY,
  last_number INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE licenses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id TEXT NOT NULL UNIQUE,
  paddle_transaction_id TEXT NOT NULL UNIQUE,
  customer_email TEXT NOT NULL,
  tier TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  term_start TEXT NOT NULL,
  term_end TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  email_sent_at TEXT,
  certificate_text TEXT NOT NULL,
  certificate_html TEXT NOT NULL
);
CREATE TABLE webhook_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  received_at TEXT NOT NULL,
  processed_at TEXT,
  status TEXT NOT NULL,
  error TEXT
);
INSERT INTO "license_counters" ("year","last_number") VALUES(2026,2);
INSERT INTO "licenses" ("id","license_id","paddle_transaction_id","customer_email","tier","issued_at","term_start","term_end","status","email_sent_at","certificate_text","certificate_html") VALUES(1,'WBA-2026-9001','txn_selftest_1','selftest@example.invalid','standard','2026-01-02T00:00:00Z','2026-01-02T00:00:00Z','2027-01-02T00:00:00Z','active','2026-01-02T00:01:00Z','SYNTHETIC CERTIFICATE 1','<p>synthetic 1</p>');
INSERT INTO "licenses" ("id","license_id","paddle_transaction_id","customer_email","tier","issued_at","term_start","term_end","status","email_sent_at","certificate_text","certificate_html") VALUES(2,'WBA-2026-9002','txn_selftest_2','selftest2@example.invalid','enterprise','2026-01-03T00:00:00Z','2026-01-03T00:00:00Z','2027-06-01T00:00:00Z','revoked',NULL,'SYNTHETIC CERTIFICATE 2','<p>synthetic 2</p>');
INSERT INTO "webhook_events" ("event_id","event_type","received_at","processed_at","status","error") VALUES('evt_selftest_1','transaction.completed','2026-01-02T00:00:00Z','2026-01-02T00:00:01Z','processed',NULL);
INSERT INTO "webhook_events" ("event_id","event_type","received_at","processed_at","status","error") VALUES('evt_selftest_2','adjustment.updated','2026-02-01T00:00:00Z',NULL,'failed','synthetic failure');
CREATE INDEX idx_licenses_transaction ON licenses (paddle_transaction_id);
DELETE FROM sqlite_sequence;
INSERT INTO "sqlite_sequence" ("name","seq") VALUES('licenses',2);
'@
}

function Write-SelfTestBackup {
    param(
        [byte[]]$PlaintextBytes,
        [string]$Passphrase,
        [string]$Directory,
        [string]$BaseName,
        [string]$DatabaseName
    )
    $envelope = ConvertTo-Wba1Bytes -Plaintext $PlaintextBytes -Passphrase $Passphrase
    $encPath = Join-Path $Directory ($BaseName + '.sql.enc')
    $manifestPath = $encPath + '.json'
    $manifest = [ordered]@{
        format           = 'WBA1'
        timestampUtc     = '2026-01-01T00:00:00Z'
        database         = $DatabaseName
        file             = ($BaseName + '.sql.enc')
        cipher           = 'AES-256-CBC'
        mac              = 'HMAC-SHA256'
        kdf              = 'PBKDF2-HMAC-SHA256'
        iterations       = $script:Pbkdf2Iterations
        plaintextSha256  = (Get-Sha256Hex -Bytes $PlaintextBytes)
        plaintextBytes   = [int64]$PlaintextBytes.Length
        ciphertextSha256 = (Get-Sha256Hex -Bytes $envelope)
        ciphertextBytes  = [int64]$envelope.Length
    }
    [System.IO.File]::WriteAllBytes($encPath, $envelope)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($manifestPath, (($manifest | ConvertTo-Json -Depth 4) + "`n"), $utf8NoBom)
    return [pscustomobject]@{
        EncPath      = $encPath
        ManifestPath = $manifestPath
        Manifest     = $manifest
    }
}

function Assert-RestoreFails {
    param(
        [string]$BackupPath,
        [string]$ManifestPath,
        [string]$Passphrase,
        [string]$RepoRoot,
        [string]$Label,
        [switch]$QuietVerifier
    )
    $rejected = $false
    try {
        Invoke-RestoreVerification -BackupPath $BackupPath -ManifestPath $ManifestPath -Passphrase $Passphrase -RepoRoot $RepoRoot -QuietVerifier:$QuietVerifier | Out-Null
    }
    catch {
        $rejected = $true
    }
    if (-not $rejected) {
        throw "SelfTest: tampered/invalid case '$Label' was not rejected."
    }
}

function Invoke-SelfTest {
    $repoRoot = Get-RepoRoot
    Clear-BackupPassphraseEnvironment
    $testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('webbotauth-d1-restore-selftest-' + [Guid]::NewGuid().ToString('N'))
    if (Test-PathInside -Candidate $testRoot -Root $repoRoot) {
        throw 'Temporary directory is inside the repository; refusing to run self-test.'
    }
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    $tempRoot = [System.IO.Path]::GetTempPath()
    $baselineTempDirs = @(
        Get-ChildItem -LiteralPath $tempRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'webbotauth-d1-restore-*' } |
            ForEach-Object { $_.FullName }
    )
    try {
        $configAbsolute = Join-Path $repoRoot 'infra\paddle-worker\wrangler.toml'
        if (-not (Test-Path -LiteralPath $configAbsolute -PathType Leaf)) {
            throw "SelfTest: wrangler config not found: $configAbsolute"
        }
        $databaseName = Get-D1DatabaseName -ConfigPath $configAbsolute
        $passphrase = [Convert]::ToBase64String((Get-RandomBytes -Count 24)) + '-SelfTest'

        [System.Environment]::SetEnvironmentVariable('WEBBOTAUTH_BACKUP_PASSPHRASE', $passphrase, 'Process')
        $fromEnv = Get-BackupPassphrase -PassphraseFilePath $null -RepoRoot $repoRoot
        if ($fromEnv -ne $passphrase) {
            throw 'SelfTest: passphrase was not read from WEBBOTAUTH_BACKUP_PASSPHRASE.'
        }
        if (-not [string]::IsNullOrEmpty([System.Environment]::GetEnvironmentVariable('WEBBOTAUTH_BACKUP_PASSPHRASE', 'Process'))) {
            throw 'SelfTest: passphrase environment variable was not scrubbed.'
        }
        $refused = $false
        try {
            [void](Get-BackupPassphrase -PassphraseFilePath (Join-Path $repoRoot 'CHANGELOG.md') -RepoRoot $repoRoot)
        }
        catch {
            $refused = $true
        }
        if (-not $refused) {
            throw 'SelfTest: passphrase file inside the repository was not refused.'
        }

        $sqlBytes = ConvertTo-NormalizedSqlBytes -Raw ([System.Text.Encoding]::UTF8.GetBytes((Get-SyntheticSelfTestSql)))
        $fixture = Write-SelfTestBackup -PlaintextBytes $sqlBytes -Passphrase $passphrase -Directory $testRoot -BaseName 'webbotauth-licenses-20260101T000000Z' -DatabaseName $databaseName

        Write-Host 'SelfTest: verifying valid synthetic backup...'
        Invoke-RestoreVerification -BackupPath $fixture.EncPath -ManifestPath $fixture.ManifestPath -Passphrase $passphrase -RepoRoot $repoRoot -RunWranglerLocal:$WranglerLocal
        $leftoverSql = @(
            Get-ChildItem -LiteralPath $testRoot -Recurse -File |
                Where-Object { $_.Name -match '\.sql$' }
        )
        if ($leftoverSql.Count -ne 0) {
            throw 'SelfTest: plaintext SQL file left behind after restore verification.'
        }

        $originalEnc = [System.IO.File]::ReadAllBytes($fixture.EncPath)
        $originalManifest = [System.IO.File]::ReadAllText($fixture.ManifestPath)
        $caseDir = Join-Path $testRoot 'tamper'
        New-Item -ItemType Directory -Path $caseDir -Force | Out-Null

        $flipped = [byte[]]($originalEnc.Clone())
        $flipped[40] = [byte]($flipped[40] -bxor 0x01)
        $flippedEnc = Join-Path $caseDir 'flipped-hash.sql.enc'
        [System.IO.File]::WriteAllBytes($flippedEnc, $flipped)
        $flippedManifestObj = $originalManifest | ConvertFrom-Json
        $flippedManifestObj.file = [System.IO.Path]::GetFileName($flippedEnc)
        $flippedManifest = Join-Path $caseDir 'flipped-hash.json'
        [System.IO.File]::WriteAllText($flippedManifest, ($flippedManifestObj | ConvertTo-Json -Depth 4))
        Assert-RestoreFails -BackupPath $flippedEnc -ManifestPath $flippedManifest -Passphrase $passphrase -RepoRoot $repoRoot -Label 'manifest ciphertext hash mismatch' -QuietVerifier

        $flippedUpdatedManifestObj = $originalManifest | ConvertFrom-Json
        $flippedUpdatedManifestObj.file = [System.IO.Path]::GetFileName($flippedEnc)
        $flippedUpdatedManifestObj.ciphertextSha256 = Get-Sha256Hex -Bytes $flipped
        $flippedUpdatedManifestObj.ciphertextBytes = [int64]$flipped.Length
        $flippedUpdatedManifest = Join-Path $caseDir 'flipped-mac.json'
        [System.IO.File]::WriteAllText($flippedUpdatedManifest, ($flippedUpdatedManifestObj | ConvertTo-Json -Depth 4))
        Assert-RestoreFails -BackupPath $flippedEnc -ManifestPath $flippedUpdatedManifest -Passphrase $passphrase -RepoRoot $repoRoot -Label '1-byte ciphertext tamper (MAC mismatch)' -QuietVerifier

        Assert-RestoreFails -BackupPath $fixture.EncPath -ManifestPath $fixture.ManifestPath -Passphrase ($passphrase + '-wrong') -RepoRoot $repoRoot -Label 'wrong passphrase' -QuietVerifier

        $plainHashManifestObj = $originalManifest | ConvertFrom-Json
        $plainHashManifestObj.plaintextSha256 = ('0' * 64)
        $plainHashManifest = Join-Path $caseDir 'plainhash.json'
        [System.IO.File]::WriteAllText($plainHashManifest, ($plainHashManifestObj | ConvertTo-Json -Depth 4))
        Assert-RestoreFails -BackupPath $fixture.EncPath -ManifestPath $plainHashManifest -Passphrase $passphrase -RepoRoot $repoRoot -Label 'manifest plaintext hash mismatch' -QuietVerifier

        $truncatedBytes = [byte[]]@($originalEnc[0..9])
        $truncatedEnc = Join-Path $caseDir 'truncated.sql.enc'
        [System.IO.File]::WriteAllBytes($truncatedEnc, $truncatedBytes)
        $truncatedManifestObj = $originalManifest | ConvertFrom-Json
        $truncatedManifestObj.file = [System.IO.Path]::GetFileName($truncatedEnc)
        $truncatedManifestObj.ciphertextSha256 = Get-Sha256Hex -Bytes $truncatedBytes
        $truncatedManifestObj.ciphertextBytes = [int64]$truncatedBytes.Length
        $truncatedManifest = Join-Path $caseDir 'truncated.json'
        [System.IO.File]::WriteAllText($truncatedManifest, ($truncatedManifestObj | ConvertTo-Json -Depth 4))
        Assert-RestoreFails -BackupPath $truncatedEnc -ManifestPath $truncatedManifest -Passphrase $passphrase -RepoRoot $repoRoot -Label 'truncated backup' -QuietVerifier

        $badMagic = [byte[]]($originalEnc.Clone())
        $badMagic[0] = [byte]($badMagic[0] -bxor 0x01)
        $badMagicEnc = Join-Path $caseDir 'badmagic.sql.enc'
        [System.IO.File]::WriteAllBytes($badMagicEnc, $badMagic)
        $badMagicManifestObj = $originalManifest | ConvertFrom-Json
        $badMagicManifestObj.file = [System.IO.Path]::GetFileName($badMagicEnc)
        $badMagicManifestObj.ciphertextSha256 = Get-Sha256Hex -Bytes $badMagic
        $badMagicManifestObj.ciphertextBytes = [int64]$badMagic.Length
        $badMagicManifest = Join-Path $caseDir 'badmagic.json'
        [System.IO.File]::WriteAllText($badMagicManifest, ($badMagicManifestObj | ConvertTo-Json -Depth 4))
        Assert-RestoreFails -BackupPath $badMagicEnc -ManifestPath $badMagicManifest -Passphrase $passphrase -RepoRoot $repoRoot -Label 'tampered WBA1 header magic' -QuietVerifier

        $badIterations = [byte[]]($originalEnc.Clone())
        $badIterations[7] = [byte]($badIterations[7] -bxor 0x01)
        $iterationEnc = Join-Path $caseDir 'baditeration.sql.enc'
        [System.IO.File]::WriteAllBytes($iterationEnc, $badIterations)
        $iterationManifestObj = $originalManifest | ConvertFrom-Json
        $iterationManifestObj.file = [System.IO.Path]::GetFileName($iterationEnc)
        $iterationManifestObj.ciphertextSha256 = Get-Sha256Hex -Bytes $badIterations
        $iterationManifestObj.ciphertextBytes = [int64]$badIterations.Length
        $iterationManifest = Join-Path $caseDir 'baditeration.json'
        [System.IO.File]::WriteAllText($iterationManifest, ($iterationManifestObj | ConvertTo-Json -Depth 4))
        Assert-RestoreFails -BackupPath $iterationEnc -ManifestPath $iterationManifest -Passphrase $passphrase -RepoRoot $repoRoot -Label 'tampered WBA1 iteration header' -QuietVerifier

        $malformedManifest = Join-Path $caseDir 'malformed.json'
        [System.IO.File]::WriteAllText($malformedManifest, '{not valid json')
        Assert-RestoreFails -BackupPath $fixture.EncPath -ManifestPath $malformedManifest -Passphrase $passphrase -RepoRoot $repoRoot -Label 'malformed manifest JSON' -QuietVerifier

        foreach ($missingField in @('file', 'ciphertextSha256')) {
            $missingObj = $originalManifest | ConvertFrom-Json
            $missingObj.PSObject.Properties.Remove($missingField)
            $missingPath = Join-Path $caseDir ("missing-" + $missingField + ".json")
            [System.IO.File]::WriteAllText($missingPath, ($missingObj | ConvertTo-Json -Depth 4))
            Assert-RestoreFails -BackupPath $fixture.EncPath -ManifestPath $missingPath -Passphrase $passphrase -RepoRoot $repoRoot -Label ("manifest missing " + $missingField) -QuietVerifier
        }

        $manifestMutations = @(
            @{ Name = 'database-mismatch'; Field = 'database'; Value = ($databaseName + '-other') },
            @{ Name = 'format-mismatch'; Field = 'format'; Value = 'WBA2' },
            @{ Name = 'cipher-mismatch'; Field = 'cipher'; Value = 'AES-256-GCM' },
            @{ Name = 'kdf-mismatch'; Field = 'kdf'; Value = 'scrypt' },
            @{ Name = 'iterations-mismatch'; Field = 'iterations'; Value = 599999 },
            @{ Name = 'file-mismatch'; Field = 'file'; Value = 'other-backup.sql.enc' }
        )
        foreach ($mutation in $manifestMutations) {
            $mutationObj = $originalManifest | ConvertFrom-Json
            $mutationObj.PSObject.Properties[$mutation.Field].Value = $mutation.Value
            $mutationPath = Join-Path $caseDir ($mutation.Name + '.json')
            [System.IO.File]::WriteAllText($mutationPath, ($mutationObj | ConvertTo-Json -Depth 4))
            Assert-RestoreFails -BackupPath $fixture.EncPath -ManifestPath $mutationPath -Passphrase $passphrase -RepoRoot $repoRoot -Label ("manifest metadata " + $mutation.Name) -QuietVerifier
        }

        $badSqlBytes = ConvertTo-NormalizedSqlBytes -Raw ([System.Text.Encoding]::UTF8.GetBytes("CREATE TABLE unrelated (id INTEGER);`nINSERT INTO unrelated VALUES (1);`n"))
        $badSqlFixture = Write-SelfTestBackup -PlaintextBytes $badSqlBytes -Passphrase $passphrase -Directory $caseDir -BaseName 'invalid-sql' -DatabaseName $databaseName
        Assert-RestoreFails -BackupPath $badSqlFixture.EncPath -ManifestPath $badSqlFixture.ManifestPath -Passphrase $passphrase -RepoRoot $repoRoot -Label 'SQL dump missing required tables' -QuietVerifier

        $leftoverSql = @(
            Get-ChildItem -LiteralPath $testRoot -Recurse -File |
                Where-Object { $_.Name -match '\.sql$' }
        )
        if ($leftoverSql.Count -ne 0) {
            throw 'SelfTest: plaintext SQL file left behind after negative tests.'
        }
        $newTempDirs = @(
            Get-ChildItem -LiteralPath $tempRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -like 'webbotauth-d1-restore-*' -and ($baselineTempDirs -notcontains $_.FullName) }
        )
        if ($newTempDirs.Count -ne 0) {
            throw "SelfTest: temporary restore directory was not cleaned up: $($newTempDirs[0].Name)"
        }
        Write-Host 'SelfTest: wrong passphrase, ciphertext/MAC tamper, manifest hash, metadata (database/format/cipher/kdf/iterations/file), malformed/missing fields, truncated, header magic/iteration and invalid SQL rejected.'
        Write-Host 'SelfTest: passphrase environment scrubbed; passphrase-file inside repo refused; decrypt/verify roundtrip OK; no plaintext SQL left behind.'
        Write-Host 'SelfTest passed.'
    }
    finally {
        Remove-TempPathStrict -Path $testRoot -Description 'self-test directory' -Recurse
    }
}

try {
    if ($SelfTest) {
        Invoke-SelfTest
        exit 0
    }

    if ([string]::IsNullOrWhiteSpace($Backup)) {
        throw 'Backup is required (path to a .sql.enc backup file).'
    }
    $repoRoot = Get-RepoRoot
    $backupPath = Resolve-ExistingFile -Path $Backup -Description 'Backup file'
    $manifestPath = Find-ManifestPath -BackupPath $backupPath -ExplicitManifest $Manifest
    $passphrase = Get-BackupPassphrase -PassphraseFilePath $PassphraseFile -RepoRoot $repoRoot

    Invoke-RestoreVerification -BackupPath $backupPath -ManifestPath $manifestPath -Passphrase $passphrase -RepoRoot $repoRoot -RunWranglerLocal:$WranglerLocal
    exit 0
}
catch {
    Clear-BackupPassphraseEnvironment
    [Console]::Error.WriteLine('d1-restore-verify failed: ' + $_.Exception.Message)
    exit 1
}
finally {
    Clear-BackupPassphraseEnvironment
}
