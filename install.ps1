# SENTINEL installer for Windows. Creates .venv in this folder and installs the pinned packages. No administrator rights needed.
# Run: powershell -ExecutionPolicy Bypass -File install.ps1
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$check = "import sys; sys.exit(sys.version_info < (3, 10))"
$exe = $null; $pre = @()
foreach ($c in @(@("py", "-3"), @("python"))) {
    if (-not (Get-Command $c[0] -ErrorAction SilentlyContinue)) { continue }
    $p = @($c | Select-Object -Skip 1)
    & $c[0] @p -c $check
    if ($LASTEXITCODE -eq 0) { $exe = $c[0]; $pre = $p; break }
}
if (-not $exe) { Write-Host "Python 3.10 or newer is required. Get it from https://www.python.org/downloads/ and tick 'Add python.exe to PATH'."; exit 1 }
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    & $exe @pre -m venv .venv
    if ($LASTEXITCODE -ne 0) { Write-Host "Could not create the virtual environment."; exit 1 }
}
& ".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if ($LASTEXITCODE -ne 0) { Write-Host "Package install failed."; exit 1 }
New-Item -ItemType Directory -Force data | Out-Null
Write-Host ""
Write-Host "Installed. Try the demo:      .\soc.cmd demo"
Write-Host "Monitor this computer:        .\soc.cmd"
