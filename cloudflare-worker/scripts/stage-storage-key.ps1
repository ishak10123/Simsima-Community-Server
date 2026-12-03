param([Parameter(Mandatory)][Guid]$ExpectedVersion, [Security.SecureString]$StorageKey)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$wrangler = (Resolve-Path 'node_modules/wrangler/bin/wrangler.js').Path
$env:WRANGLER_SEND_METRICS = 'false'
$env:WRANGLER_LOG_SANITIZE = 'true'
# Windows treats NUL, including NUL.log, as the null device.
$env:WRANGLER_LOG_PATH = Join-Path ([IO.Path]::GetTempPath()) 'NUL.log'
$stateFile = Join-Path (Resolve-Path '.wrangler').Path ('storage-stage-' + $ExpectedVersion + '.json')
function Write-StageState([string]$state) {
    @{ state = $state; step = $step; candidate = $ExpectedVersion.ToString() } | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath $stateFile
}
$step = 'input'
Write-StageState 'waiting-for-key'
try {
    if (-not $StorageKey) {
        $Host.UI.RawUI.WindowTitle = 'Simsima - private storage setup'
        Write-Host 'Paste the Supabase backend secret for simsima-storage-test and press Enter.'
        Write-Host 'Input is hidden. Only a new test object will be written and deleted.'
    }
    while ($true) {
        if ($StorageKey) { $protected = $StorageKey.Copy() }
        else { $protected = Read-Host 'SUPABASE_STORAGE_KEY' -AsSecureString }
        $credential = [PSCredential]::new('storage', $protected)
        $key = $credential.GetNetworkCredential().Password.Trim()
        if ($key -match '^sb_secret_[a-zA-Z0-9_-]+$') { break }
        $protected.Dispose()
        if ($StorageKey) { throw 'Invalid storage key format.' }
        Write-Host 'Copy the full value beginning with sb_secret_ from Settings > API Keys > Secret keys. Press Ctrl+C to cancel.'
    }
    $step = 'private-storage-test'
    Write-StageState 'checking-private-storage'
    try {
        $env:SUPABASE_STORAGE_KEY = $key
        & node 'scripts/check-private-storage.mjs'
        if ($LASTEXITCODE -ne 0) { throw 'Live private-storage test failed.' }
    } finally {
        Remove-Item Env:SUPABASE_STORAGE_KEY -ErrorAction SilentlyContinue
    }
    $step = 'verify-preview-version'
    $raw = & node $wrangler versions list --json
    if ($LASTEXITCODE -ne 0) { throw 'Could not check the staged Worker.' }
    $versions = @(($raw -join [Environment]::NewLine | ConvertFrom-Json) | Sort-Object { [int]$_.number } -Descending)
    if ($versions.Count -eq 0 -or $versions[0].id -ne $ExpectedVersion.ToString()) {
        throw 'The latest Worker is not the expected candidate. Nothing was promoted.'
    }
    $step = 'stage-cloudflare-secret'
    $key | & node $wrangler versions secret put SUPABASE_STORAGE_KEY --tag supabase-storage-verified
    if ($LASTEXITCODE -ne 0) { throw 'Could not stage the secret.' }
    Write-StageState 'verified-key-staged'
} catch {
    Write-StageState 'failed'
    Write-Host 'Setup did not complete. No production traffic was switched.'
    exit 1
} finally {
    $key = $null
    $credential = $null
    if ($protected) { $protected.Dispose() }
}
