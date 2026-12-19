$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:PYTHONUSERBASE = Join-Path $PSScriptRoot '.work\local-python'
$env:PYINSTALLER_CONFIG_DIR = Join-Path $PSScriptRoot '.work\installer'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    python -m venv .venv
    & $python -m pip install -r requirements.txt
    if ($LASTEXITCODE) { throw 'Dependency installation failed' }
}
& $python -m unittest -v
if ($LASTEXITCODE) { throw 'Tests failed' }
& $python -m PyInstaller --windowed --onedir --name MalScope --icon assets/mark.ico --add-data 'assets:assets' --noconfirm --noupx main.py
if ($LASTEXITCODE) { throw 'Build failed' }
