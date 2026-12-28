$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force .tools, .work | Out-Null
function Install-QuicTool([string]$Release, [string]$Archive, [string]$Digest) {
    $path = Join-Path .tools $Archive
    if (!(Test-Path -LiteralPath $path)) {
        curl.exe -fLsS --retry 2 "https://github.com/$Release/$Archive" -o "$path.part"
        if ($LASTEXITCODE) { throw "Download failed for $Archive" }
        Move-Item -LiteralPath "$path.part" -Destination $path
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $Digest) {
        throw "Checksum mismatch for $Archive"
    }
    tar.exe -xf $path -C .tools
    if ($LASTEXITCODE) { throw "Extraction failed for $Archive" }
}

$release = 'rattle-foundation/rattle/releases/download/v0.1.0-preview.4'
Install-QuicTool $release 'rattle-x86_64-windows.zip' '3baf9be958781dfadeec90360c65c1978fa14f7f7686e62362973bbb6ccbb90a'
Install-QuicTool $release 'antt-x86_64-windows.zip' '727eca0bc18db157b511e32ac11fd3668e0022cab10a0b51a751ed6b8ae327ae'
Install-QuicTool 'anomalyco/blood/releases/download/v0.0.25' 'blood-0.0.25-windows-x86_64.zip' '5a1b0c39c73243f5371d05e60f9f9880255f1d8e3b5069a86c4c77f4bf81b914'
python spec/wycheproof.py
if ($LASTEXITCODE) { throw 'Download failed for the Wycheproof vectors' }
python spec/limbo.py
if ($LASTEXITCODE) { throw 'Download failed for the certificates of x509-limbo' }
Push-Location blood
..\.tools\bin\blood.exe pkg fetch
$fetched = $LASTEXITCODE
Pop-Location
if ($fetched) { throw 'Download failed for the Blood package verify' }
