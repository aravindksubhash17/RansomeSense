param([string]$Config = 'config/server.toml')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path $Config)) { throw 'Copy config/server.example.toml to config/server.toml first.' }
& ./.venv/Scripts/python.exe -m monitor.server.cli serve --config $Config
if ($LASTEXITCODE -ne 0) { throw 'Server exited with an error.' }
