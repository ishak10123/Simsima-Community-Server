param(
    [string]$ServerHost = "127.0.0.1",
    [int]$Port = 8787
)

$ErrorActionPreference = "Stop"
$serverRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = Join-Path $serverRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $pythonExe)) {
    throw "Virtual environment not found at $pythonExe"
}

$env:SIMSIMA_SERVER_HOST = $ServerHost
$env:SIMSIMA_SERVER_PORT = "$Port"
Write-Host "Starting Simsima Community Server at http://$ServerHost`:$Port ..."
& $pythonExe -m simsima_community_server.main
