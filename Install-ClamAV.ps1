# User-local, optional ClamAV 1.5.5 x64. No service or machine-wide settings.
[CmdletBinding()]
param([string]$Archive)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitOperatingSystem) { throw 'Windows x64 required.' }
$homeDir = if ($env:MALSCOPE_HOME) { $env:MALSCOPE_HOME } else { Join-Path $env:LOCALAPPDATA 'MalScope' }
$root = Join-Path $homeDir 'clamav'
$name = 'clamav-1.5.5.win.x64'
$dest = Join-Path $root $name
if (Test-Path -LiteralPath (Join-Path $dest 'libclamav.dll')) {
    Write-Output "Already installed at $dest. Use the update button in MalScope to refresh the databases."
    return
}
if (Test-Path -LiteralPath $dest) { throw "Installation folder already exists. Check $dest." }
New-Item -ItemType Directory -Force -Path $root | Out-Null
$tmp = $null
try {
    if (-not $Archive) {
        $tmp = Join-Path $root ([guid]::NewGuid().ToString()+'.zip')
        $Archive = $tmp
        $url = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/$name.zip"
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $Archive
    }
    $expected = '90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4'
    if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $expected) {
        throw 'Unexpected ClamAV archive SHA-256. No files were extracted.'
    }
    Expand-Archive -LiteralPath $Archive -DestinationPath $root
    foreach ($file in 'libclamav.dll','freshclam.exe','certs\clamav.crt') {
        if (-not (Test-Path -LiteralPath (Join-Path $dest $file))) { throw "Missing $file" }
    }
    Write-Output "Installed in $dest. Use the update button in MalScope to download the official databases."
} finally {
    if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp }
}
