# Makes the Linux in which `python rattle/prove.py` proves the contracts of the Rattle code. Rattle checks
# proofs on Linux only. It needs WSL 1, which works without virtualization, and about 4 GB in .tools.
#   wsl --unregister quiqed      removes it again
param([string]$Name = 'quiqed')
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force .tools/linux-archives | Out-Null
$env:WSL_UTF8 = '1'
if ((wsl.exe --list --quiet) -contains $Name) { "The WSL distribution $Name is there already."; exit }

function Get-Archive([string]$Url, [string]$Digest) {
    $path = Join-Path .tools/linux-archives (Split-Path -Leaf $Url)
    if (!(Test-Path -LiteralPath $path)) {
        curl.exe -fLsS --retry 2 $Url -o "$path.part"
        if ($LASTEXITCODE) { throw "Download failed for $Url" }
        Move-Item -LiteralPath "$path.part" -Destination $path
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $Digest) { throw "Checksum mismatch for $path" }
    (Resolve-Path -LiteralPath $path).Path
}

$ubuntu = Get-Archive 'https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz' 'e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86'
$rattle = Get-Archive 'https://github.com/rattle-foundation/rattle/releases/download/v0.1.0-preview.4/rattle-x86_64-linux.tar.xz' '28c8ecdd1abdf68c17d87b962b176458b3c00cf6e19b6eb7bab692b1baa77ef8'
wsl.exe --import $Name (Join-Path $PSScriptRoot ".tools/$Name") $ubuntu --version 1
if ($LASTEXITCODE) { throw 'WSL did not take the image' }
$archive = wsl.exe -d $Name --exec wslpath $rattle.Replace('\', '/')
wsl.exe -d $Name --exec bash -c "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 xz-utils ca-certificates > /dev/null 2>&1 && mkdir -p /opt/rattle && tar -xJf '$archive' -C /opt/rattle"
if ($LASTEXITCODE) { throw 'The prover could not be put into the distribution' }
"Ready: python rattle/prove.py"
