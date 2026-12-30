[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [string]$PassphraseFile,
    [ValidateRange(1, 1000)]
    [int]$Keep = 12,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

$script:FormatVersion = 'WBA1'
$script:Pbkdf2Iterations = 600000
$script:MinPassphraseLength = 20
$script:BackupFilePattern = '^webbotauth-licenses-\d{8}T\d{6}Z\.sql\.enc(?:\.json)?$'
$script:BackupBasePattern = '^webbotauth-licenses-\d{8}T\d{6}Z\.sql\.enc$'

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

function Assert-SafeOutputDirectory {
    param([string]$Directory, [string]$RepoRoot)
    $forbidden = @(
        $RepoRoot,
        (Join-Path $RepoRoot 'site'),
        (Join-Path $RepoRoot 'docs'),
        (Join-Path $RepoRoot 'artifacts')
    )
    foreach ($root in $forbidden) {
        if (Test-PathInside -Candidate $Directory -Root $root) {
            throw "Refusing to use an output directory inside the repository or protected paths: $Directory"
        }
    }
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

function Assert-D1SchemaMarkers {
    param([string]$SqlText)
    $markers = @('licenses', 'webhook_events', 'license_counters')
    foreach ($marker in $markers) {
        $pattern = '(?im)^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"|`|\[)?' +
            [regex]::Escape($marker) + '(?:"|`|\])?\s*\('
        if (-not [regex]::IsMatch($SqlText, $pattern)) {
            throw "Export SQL is missing the expected CREATE TABLE marker for '$marker'."
        }
    }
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

function Write-EncryptedBackup {
    param(
        [byte[]]$PlaintextBytes,
        [string]$Passphrase,
        [string]$OutputDirectory,
        [string]$DatabaseName
    )
    $encrypted = ConvertTo-Wba1Bytes -Plaintext $PlaintextBytes -Passphrase $Passphrase
    $nowUtc = [DateTime]::UtcNow
    $stamp = $nowUtc.ToString("yyyyMMdd'T'HHmmss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    $timestamp = $nowUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    $fileName = "webbotauth-licenses-$stamp.sql.enc"
    $encPath = Join-Path $OutputDirectory $fileName
    $manifestPath = $encPath + '.json'
    if ((Test-Path -LiteralPath $encPath) -or (Test-Path -LiteralPath $manifestPath)) {
        throw "Backup target already exists: $encPath"
    }

    $plaintextSha = Get-Sha256Hex -Bytes $PlaintextBytes
    $ciphertextSha = Get-Sha256Hex -Bytes $encrypted
    $manifest = [ordered]@{
        format           = $script:FormatVersion
        timestampUtc     = $timestamp
        database         = $DatabaseName
        file             = $fileName
        cipher           = 'AES-256-CBC'
        mac              = 'HMAC-SHA256'
        kdf              = 'PBKDF2-HMAC-SHA256'
        iterations       = $script:Pbkdf2Iterations
        plaintextSha256  = $plaintextSha
        plaintextBytes   = [int64]$PlaintextBytes.Length
        ciphertextSha256 = $ciphertextSha
        ciphertextBytes  = [int64]$encrypted.Length
    }
    $json = ($manifest | ConvertTo-Json -Depth 4) + "`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    try {
        [System.IO.File]::WriteAllBytes($encPath, $encrypted)
        [System.IO.File]::WriteAllText($manifestPath, $json, $utf8NoBom)
    }
    catch {
        if (Test-Path -LiteralPath $encPath) { Remove-Item -LiteralPath $encPath -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $manifestPath) { Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue }
        throw
    }
    return [pscustomobject]@{
        EncryptedPath  = $encPath
        ManifestPath   = $manifestPath
        PlaintextSha256 = $plaintextSha
        CiphertextSha256 = $ciphertextSha
        CiphertextBytes = $encrypted.Length
    }
}

function Remove-OldBackups {
    param([string]$Directory, [int]$KeepCount)
    if ($KeepCount -lt 1) {
        throw 'Keep must be at least 1.'
    }
    $ownedFiles = @(
        Get-ChildItem -LiteralPath $Directory -File |
            Where-Object { $_.Name -match $script:BackupFilePattern }
    )
    $groups = @{}
    foreach ($file in $ownedFiles) {
        $baseName = $file.Name
        if ($baseName.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase)) {
            $baseName = $baseName.Substring(0, $baseName.Length - 5)
        }
        if ($baseName -notmatch $script:BackupBasePattern) {
            continue
        }
        if (-not $groups.ContainsKey($baseName)) {
            $groups[$baseName] = New-Object System.Collections.ArrayList
        }
        [void]$groups[$baseName].Add($file)
    }
    $orderedBases = @($groups.Keys | Sort-Object -Descending)
    if ($orderedBases.Count -le $KeepCount) {
        return 0
    }
    $removed = 0
    for ($i = $KeepCount; $i -lt $orderedBases.Count; $i++) {
        foreach ($file in $groups[$orderedBases[$i]]) {
            Remove-Item -LiteralPath $file.FullName -Force
            $removed++
        }
    }
    return [int]$removed
}

function Get-SyntheticSelfTestSql {
    return @'
PRAGMA defer_foreign_keys=TRUE;
CREATE TABLE license_counters (
  year INTEGER PRIMARY KEY,
  last_number INTEGER NOT NULL DEFAULT 0
);
INSERT INTO "license_counters" ("year","last_number") VALUES(2026,2);
CREATE TABLE licenses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id TEXT NOT NULL UNIQUE,
  paddle_transaction_id TEXT NOT NULL UNIQUE,
  paddle_subscription_id TEXT,
  customer_email TEXT NOT NULL,
  customer_name TEXT,
  tier TEXT NOT NULL,
  licensed_entity TEXT,
  amount_cents INTEGER,
  currency_code TEXT,
  invoice_number TEXT,
  checkout_reference TEXT,
  terms_version TEXT,
  license_version TEXT,
  terms_hash TEXT,
  license_hash TEXT,
  accepted_at TEXT,
  purchaser_confirmed INTEGER NOT NULL DEFAULT 0,
  immediate_performance_consent INTEGER NOT NULL DEFAULT 0,
  issued_at TEXT NOT NULL,
  term_start TEXT NOT NULL,
  term_end TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  email_sent_at TEXT,
  resend_email_id TEXT,
  revoked_at TEXT,
  revoked_reason TEXT,
  revoked_adjustment_id TEXT,
  certificate_text TEXT NOT NULL,
  certificate_html TEXT NOT NULL,
  raw_custom_data TEXT
);
INSERT INTO "licenses" ("id","license_id","paddle_transaction_id","paddle_subscription_id","customer_email","customer_name","tier","licensed_entity","amount_cents","currency_code","invoice_number","checkout_reference","terms_version","license_version","terms_hash","license_hash","accepted_at","purchaser_confirmed","immediate_performance_consent","issued_at","term_start","term_end","status","email_sent_at","resend_email_id","revoked_at","revoked_reason","revoked_adjustment_id","certificate_text","certificate_html","raw_custom_data") VALUES(1,'WBA-2026-9001','txn_selftest_1',NULL,'selftest@example.invalid','Synthetic Tester','standard',NULL,19900,'USD',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,1,'2026-01-02T00:00:00Z','2026-01-02T00:00:00Z','2027-01-02T00:00:00Z','active','2026-01-02T00:01:00Z','email_selftest_1',NULL,NULL,NULL,'SYNTHETIC CERTIFICATE 1','<p>synthetic 1</p>',NULL);
INSERT INTO "licenses" ("id","license_id","paddle_transaction_id","paddle_subscription_id","customer_email","customer_name","tier","licensed_entity","amount_cents","currency_code","invoice_number","checkout_reference","terms_version","license_version","terms_hash","license_hash","accepted_at","purchaser_confirmed","immediate_performance_consent","issued_at","term_start","term_end","status","email_sent_at","resend_email_id","revoked_at","revoked_reason","revoked_adjustment_id","certificate_text","certificate_html","raw_custom_data") VALUES(2,'WBA-2026-9002','txn_selftest_2',NULL,'selftest2@example.invalid','Synthetic Tester Two','enterprise',NULL,89900,'USD',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,1,'2026-01-03T00:00:00Z','2026-01-03T00:00:00Z','2027-06-01T00:00:00Z','revoked',NULL,NULL,'2026-02-01T00:00:00Z','synthetic refund','adj_selftest_1','SYNTHETIC CERTIFICATE 2','<p>synthetic 2</p>',NULL);
CREATE TABLE webhook_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  received_at TEXT NOT NULL,
  processed_at TEXT,
  status TEXT NOT NULL,
  error TEXT
);
INSERT INTO "webhook_events" ("event_id","event_type","received_at","processed_at","status","error") VALUES('evt_selftest_1','transaction.completed','2026-01-02T00:00:00Z','2026-01-02T00:00:01Z','processed',NULL);
INSERT INTO "webhook_events" ("event_id","event_type","received_at","processed_at","status","error") VALUES('evt_selftest_2','adjustment.updated','2026-02-01T00:00:00Z',NULL,'failed','synthetic failure');
CREATE INDEX idx_licenses_transaction ON licenses (paddle_transaction_id);
CREATE INDEX idx_licenses_status ON licenses (status);
DELETE FROM sqlite_sequence;
INSERT INTO "sqlite_sequence" ("name","seq") VALUES('licenses',2);
'@
}

function Invoke-SelfTest {
    $repoRoot = Get-RepoRoot
    Clear-BackupPassphraseEnvironment
    $testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('webbotauth-d1-backup-selftest-' + [Guid]::NewGuid().ToString('N'))
    if (Test-PathInside -Candidate $testRoot -Root $repoRoot) {
        throw 'Temporary directory is inside the repository; refusing to run self-test.'
    }
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    $tempSql = Join-Path $testRoot 'synthetic-export.sql'
    try {
        $outDir = Join-Path $testRoot 'backups'
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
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
        foreach ($protectedPath in @(
            $repoRoot,
            (Join-Path $repoRoot 'backups'),
            (Join-Path $repoRoot 'site'),
            (Join-Path $repoRoot 'docs'),
            (Join-Path $repoRoot 'artifacts')
        )) {
            $refused = $false
            try {
                Assert-SafeOutputDirectory -Directory $protectedPath -RepoRoot $repoRoot
            }
            catch {
                $refused = $true
            }
            if (-not $refused) {
                throw "SelfTest: output path inside repository was not refused: $protectedPath"
            }
        }
        $sqlBytes = ConvertTo-NormalizedSqlBytes -Raw ([System.Text.Encoding]::UTF8.GetBytes((Get-SyntheticSelfTestSql)))
        $sqlText = [System.Text.Encoding]::UTF8.GetString($sqlBytes)
        Assert-D1SchemaMarkers -SqlText $sqlText

        [System.IO.File]::WriteAllBytes($tempSql, $sqlBytes)
        $readBack = ConvertTo-NormalizedSqlBytes -Raw ([System.IO.File]::ReadAllBytes($tempSql))
        if ((Get-Sha256Hex -Bytes $readBack) -ne (Get-Sha256Hex -Bytes $sqlBytes)) {
            throw 'SelfTest: SQL normalization is not stable.'
        }

        $written = Write-EncryptedBackup -PlaintextBytes $readBack -Passphrase $passphrase -OutputDirectory $outDir -DatabaseName 'webbotauth-licenses'
        if (-not (Test-Path -LiteralPath $written.EncryptedPath -PathType Leaf)) { throw 'SelfTest: encrypted file missing.' }
        if (-not (Test-Path -LiteralPath $written.ManifestPath -PathType Leaf)) { throw 'SelfTest: manifest file missing.' }
        $leftoverSql = @(
            Get-ChildItem -LiteralPath $outDir -Recurse -File |
                Where-Object { $_.Name -match '\.sql$' }
        )
        if ($leftoverSql.Count -ne 0) {
            throw 'SelfTest: plaintext SQL file found in backup output directory.'
        }

        $manifestText = [System.IO.File]::ReadAllText($written.ManifestPath)
        if ($manifestText.Contains($passphrase)) { throw 'SelfTest: passphrase leaked into manifest.' }
        if ($manifestText -match 'selftest@example\.invalid|SYNTHETIC CERTIFICATE|CREATE TABLE') {
            throw 'SelfTest: plaintext data leaked into manifest.'
        }
        $manifestObj = $manifestText | ConvertFrom-Json
        if ($manifestObj.format -ne 'WBA1') { throw 'SelfTest: manifest format mismatch.' }
        if ($manifestObj.database -ne 'webbotauth-licenses') { throw 'SelfTest: manifest database mismatch.' }
        if ($manifestObj.plaintextSha256 -ne (Get-Sha256Hex -Bytes $sqlBytes)) { throw 'SelfTest: manifest plaintext hash mismatch.' }

        $encFileBytes = [System.IO.File]::ReadAllBytes($written.EncryptedPath)
        if ($manifestObj.ciphertextSha256 -ne (Get-Sha256Hex -Bytes $encFileBytes)) { throw 'SelfTest: manifest ciphertext hash mismatch.' }
        if ([int64]$manifestObj.ciphertextBytes -ne [int64]$encFileBytes.Length) { throw 'SelfTest: manifest ciphertext size mismatch.' }
        if ([System.Text.Encoding]::ASCII.GetString($encFileBytes, 0, 4) -ne 'WBA1') { throw 'SelfTest: WBA1 header missing.' }

        Remove-Item -LiteralPath $tempSql -Force
        if (Test-Path -LiteralPath $tempSql) { throw 'SelfTest: plaintext temp SQL file was not removed.' }

        $decrypted = ConvertFrom-Wba1Bytes -Envelope $encFileBytes -Passphrase $passphrase
        if ((Get-Sha256Hex -Bytes $decrypted) -ne (Get-Sha256Hex -Bytes $readBack)) {
            throw 'SelfTest: decrypt roundtrip hash mismatch.'
        }

        $tampered = [byte[]]($encFileBytes.Clone())
        $tampered[40] = [byte]($tampered[40] -bxor 0x01)
        $tamperRejected = $false
        try {
            [void](ConvertFrom-Wba1Bytes -Envelope $tampered -Passphrase $passphrase)
        }
        catch {
            $tamperRejected = $true
        }
        if (-not $tamperRejected) {
            throw 'SelfTest: 1-byte ciphertext tamper was not rejected.'
        }

        $badMagic = [byte[]]($encFileBytes.Clone())
        $badMagic[0] = [byte]($badMagic[0] -bxor 0x01)
        $magicRejected = $false
        try {
            [void](ConvertFrom-Wba1Bytes -Envelope $badMagic -Passphrase $passphrase)
        }
        catch {
            $magicRejected = $true
        }
        if (-not $magicRejected) {
            throw 'SelfTest: tampered WBA1 header was not rejected.'
        }

        $badIterations = [byte[]]($encFileBytes.Clone())
        $badIterations[7] = [byte]($badIterations[7] -bxor 0x01)
        $iterationRejected = $false
        try {
            [void](ConvertFrom-Wba1Bytes -Envelope $badIterations -Passphrase $passphrase)
        }
        catch {
            $iterationRejected = $true
        }
        if (-not $iterationRejected) {
            throw 'SelfTest: tampered WBA1 iteration header was not rejected.'
        }

        $retentionDir = Join-Path $testRoot 'retention'
        New-Item -ItemType Directory -Path $retentionDir -Force | Out-Null
        $ownedBases = @(
            'webbotauth-licenses-20260101T000000Z.sql.enc',
            'webbotauth-licenses-20260102T000000Z.sql.enc',
            'webbotauth-licenses-20260103T000000Z.sql.enc'
        )
        foreach ($base in $ownedBases) {
            [System.IO.File]::WriteAllBytes((Join-Path $retentionDir $base), [byte[]]@(1))
            [System.IO.File]::WriteAllText((Join-Path $retentionDir ($base + '.json')), '{}')
        }
        [System.IO.File]::WriteAllText((Join-Path $retentionDir 'notes.txt'), 'keep me')
        [System.IO.File]::WriteAllBytes((Join-Path $retentionDir 'webbotauth-licenses-manual.sql.enc'), [byte[]]@(1))
        $removedCount = Remove-OldBackups -Directory $retentionDir -KeepCount 2
        if ($removedCount -ne 2) { throw "SelfTest: retention removed $removedCount file(s), expected 2." }
        if (Test-Path -LiteralPath (Join-Path $retentionDir $ownedBases[0])) { throw 'SelfTest: retention kept the oldest backup.' }
        if (Test-Path -LiteralPath (Join-Path $retentionDir ($ownedBases[0] + '.json'))) { throw 'SelfTest: retention kept the oldest manifest.' }
        if (-not (Test-Path -LiteralPath (Join-Path $retentionDir $ownedBases[2]))) { throw 'SelfTest: retention removed the newest backup.' }
        if (-not (Test-Path -LiteralPath (Join-Path $retentionDir 'notes.txt'))) { throw 'SelfTest: retention removed an unrelated file.' }
        if (-not (Test-Path -LiteralPath (Join-Path $retentionDir 'webbotauth-licenses-manual.sql.enc'))) { throw 'SelfTest: retention removed a non-owned backup file.' }

        Write-Host "SelfTest: WBA1 encrypted backup written ($($encFileBytes.Length) bytes), manifest hashes verified, plaintext temp removed."
        Write-Host 'SelfTest: decrypt roundtrip OK.'
        Write-Host 'SelfTest: 1-byte ciphertext tamper, header magic tamper and iteration tamper rejected.'
        Write-Host 'SelfTest: passphrase environment scrubbed; repo path and passphrase-file refusals OK.'
        Write-Host 'SelfTest: retention pruned only owned older backups.'
        Write-Host 'SelfTest passed.'
    }
    finally {
        try {
            Remove-TempPathStrict -Path $tempSql -Description 'self-test plaintext SQL file'
        }
        finally {
            Remove-TempPathStrict -Path $testRoot -Description 'self-test directory' -Recurse
        }
    }
}

try {
    if ($SelfTest) {
        Invoke-SelfTest
        exit 0
    }

    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        throw 'OutputDirectory is required (use -OutputDirectory pointing outside the repository).'
    }
    $repoRoot = Get-RepoRoot
    $output = Resolve-FullPath -Path $OutputDirectory
    Assert-SafeOutputDirectory -Directory $output -RepoRoot $repoRoot

    $configRelative = 'infra/paddle-worker/wrangler.toml'
    $configAbsolute = Join-Path $repoRoot 'infra\paddle-worker\wrangler.toml'
    if (-not (Test-Path -LiteralPath $configAbsolute -PathType Leaf)) {
        throw "Wrangler config not found: $configAbsolute"
    }
    $databaseName = Get-D1DatabaseName -ConfigPath $configAbsolute
    $passphrase = Get-BackupPassphrase -PassphraseFilePath $PassphraseFile -RepoRoot $repoRoot

    $tempRoot = [System.IO.Path]::GetTempPath()
    $tempSql = Join-Path $tempRoot ('webbotauth-d1-export-' + [Guid]::NewGuid().ToString('N') + '.sql')
    $tempLog = Join-Path $tempRoot ('webbotauth-d1-wrangler-' + [Guid]::NewGuid().ToString('N') + '.log')
    if (Test-PathInside -Candidate $tempSql -Root $repoRoot) {
        throw 'Temporary directory is inside the repository; refusing to write plaintext there.'
    }
    try {
        $npx = Get-Command npx -ErrorAction SilentlyContinue
        if ($null -eq $npx) {
            throw 'npx was not found on PATH; Node.js is required to run wrangler@4.'
        }
        Push-Location -LiteralPath $repoRoot
        try {
            $oldPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                & npx --yes wrangler@4 d1 export $databaseName --remote --config $configRelative --output $tempSql --skip-confirmation *> $tempLog
                $exportExit = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $oldPreference
            }
        }
        finally {
            Pop-Location
        }
        if ($exportExit -ne 0) {
            $tail = ''
            if (Test-Path -LiteralPath $tempLog) {
                $tail = ((Get-Content -LiteralPath $tempLog -Tail 20 -ErrorAction SilentlyContinue) -join [System.Environment]::NewLine)
            }
            throw "wrangler d1 export failed (exit code $exportExit). $tail"
        }
        if (-not (Test-Path -LiteralPath $tempSql -PathType Leaf)) {
            throw 'wrangler d1 export reported success but produced no SQL output file.'
        }

        $raw = [System.IO.File]::ReadAllBytes($tempSql)
        $normalized = ConvertTo-NormalizedSqlBytes -Raw $raw
        $sqlText = [System.Text.Encoding]::UTF8.GetString($normalized)
        Assert-D1SchemaMarkers -SqlText $sqlText

        if (-not (Test-Path -LiteralPath $output -PathType Container)) {
            New-Item -ItemType Directory -Path $output -Force | Out-Null
        }
        $written = Write-EncryptedBackup -PlaintextBytes $normalized -Passphrase $passphrase -OutputDirectory $output -DatabaseName $databaseName
        $removed = Remove-OldBackups -Directory $output -KeepCount $Keep

        Write-Host "Backup created: $($written.EncryptedPath)"
        Write-Host "Manifest: $($written.ManifestPath)"
        Write-Host "Database: $databaseName; format: WBA1; plaintext bytes: $($normalized.Length); ciphertext bytes: $($written.CiphertextBytes)"
        Write-Host "Plaintext SHA-256: $($written.PlaintextSha256)"
        Write-Host "Ciphertext SHA-256: $($written.CiphertextSha256)"
        if ($removed -gt 0) {
            Write-Host "Retention: removed $removed old backup file(s); kept newest $Keep."
        }
        else {
            Write-Host "Retention: kept newest $Keep (no old backups removed)."
        }
    }
    finally {
        try {
            Remove-TempPathStrict -Path $tempSql -Description 'plaintext SQL export'
        }
        finally {
            Remove-TempPathStrict -Path $tempLog -Description 'wrangler log'
        }
    }
    exit 0
}
catch {
    Clear-BackupPassphraseEnvironment
    [Console]::Error.WriteLine('d1-backup failed: ' + $_.Exception.Message)
    exit 1
}
finally {
    Clear-BackupPassphraseEnvironment
}
