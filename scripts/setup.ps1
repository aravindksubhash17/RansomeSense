param([string]$Python = 'python', [switch]$Hybrid)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
& $Python -c 'import sys; assert sys.version_info >= (3,12), "Python 3.12 or later is required"'
if ($LASTEXITCODE -ne 0) { throw 'Install Python 3.12+ from python.org, then rerun with -Python pointing to python.exe.' }
& $Python -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
& ./.venv/Scripts/python.exe -m pip install -r requirements-lock.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed. Check network access to PyPI.' }
if ($Hybrid) {
    & ./.venv/Scripts/python.exe -m pip install -r requirements-hybrid-lock.txt
    if ($LASTEXITCODE -ne 0) { throw 'Hybrid dependency installation failed.' }
}
Write-Output 'Setup complete. Use .\.venv\Scripts\python.exe for the commands in README.md.'
