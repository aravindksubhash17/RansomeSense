param([string]$Config = 'config/agent.toml')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path $Config)) { throw 'Copy config/agent.example.toml to config/agent.toml and configure your watched folder.' }
& ./.venv/Scripts/python.exe -m monitor.agent.cli --config $Config
if ($LASTEXITCODE -ne 0) { throw 'Agent exited with an error.' }
