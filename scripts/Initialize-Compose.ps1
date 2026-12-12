$ErrorActionPreference = 'Stop'

$composeEnvironment = Join-Path (Split-Path -Parent $PSScriptRoot) '.env'
if (Test-Path -LiteralPath $composeEnvironment -PathType Leaf) {
    Write-Host 'Compose settings already exist in .env.'
    return
}

$secretNames = @(
    'POSTGRES_PASSWORD',
    'FORENSICS_DB_PASSWORD',
    'FORENSICS_JWT_SECRET',
    'FORENSICS_AUDIT_SECRET',
    'FORENSICS_EVIDENCE_KEY',
    'FORENSICS_NEO4J_PASSWORD'
)

$random = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $settings = foreach ($name in $secretNames) {
        $bytes = New-Object byte[] 32
        $random.GetBytes($bytes)
        $hex = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
        "$name=$hex"
    }
    $settings += 'FORENSICS_WEB_PORT=5180'
}
finally {
    $random.Dispose()
}

$file = [IO.File]::Open($composeEnvironment, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $content = [Text.Encoding]::ASCII.GetBytes(($settings -join "`n") + "`n")
    $file.Write($content, 0, $content.Length)
}
finally {
    $file.Dispose()
}
Write-Host 'Created .env with local Compose settings.'
