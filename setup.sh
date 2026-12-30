#!/bin/bash
# Puts what quiqed needs on a Mac with Apple silicon into .tools, as setup.ps1 does on Windows. Nothing outside of it
# changes but the cache of Blood in ~/.cache/blood. It needs the command line tools of Xcode (xcode-select --install)
# and Python 3.10 or newer, or uv, which can fetch one.
set -euo pipefail
cd "$(dirname "$0")"
[[ "$(uname -sm)" == "Darwin arm64" ]] || { echo "setup.sh is for macOS on Apple silicon. On Windows use setup.ps1." >&2; exit 1; }
xcode-select -p > /dev/null || { echo "Install the command line tools first: xcode-select --install" >&2; exit 1; }
mkdir -p .tools/bin .work

# Downloads an archive, checks it and unpacks it into a folder.
get() { # URL DIGEST FOLDER
    local path=".tools/${1##*/}"
    if [[ ! -f "$path" ]]; then
        curl -fLsS --retry 2 "$1" -o "$path.part"
        mv "$path.part" "$path"
    fi
    echo "$2  $path" | shasum -a 256 -c - > /dev/null || { echo "Checksum mismatch for $path" >&2; exit 1; }
    tar -xf "$path" -C "$3"
}

# Rattle itself has no release for macOS yet: rustc builds the Rattle version (rattle/rustc.py).
get https://github.com/rattle-foundation/rattle/releases/download/v0.1.0-preview.4/antt-aarch64-macos.tar.gz \
    1db16eb34c256f8da6d3f44d253f7f85192b7220d67733f1c32eefaae4791b56 .tools
# proof/antt-project.json finds the library of AnTT under the name that it has on Windows.
ln -sfn antt-aarch64-macos .tools/antt-x86_64-windows
get https://github.com/anomalyco/blood/releases/download/v0.0.25/blood-0.0.25-macos-arm64.tar.gz \
    d480f13c805a11a829297fd5dcc9cb0cef71fbcbbacae87725dd3edaabdbe566 .tools/bin

rust=1.101.0
recent() { # PROGRAM. Whether it runs, which that of a rustup without a toolchain does not, and is at least as new.
    local version
    version="$("$1" --version 2> /dev/null)" || return 1
    version="${version#* }"
    version="${version%%[ -]*}"
    [[ "$(printf '%s\n' "$rust" "$version" | sort -V | head -1)" == "$rust" ]]
}
if [[ ! -x .tools/rust/bin/cargo ]] && ! { recent rustc && recent cargo; }; then
    rust=rust-$rust-aarch64-apple-darwin
    get "https://static.rust-lang.org/dist/$rust.tar.xz" c0fdffa51b000e7f7a4bb80d3d230a83cf2da4d7161793093d379fe8c1ec2a9e .tools
    ".tools/$rust/install.sh" --prefix="$PWD/.tools/rust" --components=rustc,cargo,rust-std-aarch64-apple-darwin \
        --disable-ldconfig > .work/rust.log 2>&1 || { cat .work/rust.log >&2; exit 1; }
    rm -r ".tools/$rust"
fi

# For the certificates of the tests. The openssl of macOS is LibreSSL, which has no Ed25519.
if [[ ! -x .tools/openssl/bin/openssl && "$(openssl version)" != "OpenSSL "[3-9]* ]]; then
    openssl=openssl-3.5.10
    get "https://github.com/openssl/openssl/releases/download/$openssl/$openssl.tar.gz" \
        809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 .tools
    (
        cd ".tools/$openssl"
        ./Configure darwin64-arm64 no-shared no-tests no-docs --prefix="$PWD/../openssl" --openssldir="$OLDPWD/.tools/openssl"
        make -j"$(sysctl -n hw.ncpu)" build_programs
    ) > .work/openssl.log 2>&1 || { tail -20 .work/openssl.log >&2; exit 1; }
    mkdir -p .tools/openssl/bin
    cp ".tools/$openssl/apps/openssl" .tools/openssl/bin/
    cp ".tools/$openssl/apps/openssl.cnf" .tools/openssl/
    rm -r ".tools/$openssl"
fi

# The python3 of macOS is 3.9, which is too old.
if [[ ! -x .tools/python/bin/python ]]; then
    for python in python3 python3.14 python3.13 python3.12 python3.11 python3.10 ""; do
        [[ -n "$python" ]] && "$python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2> /dev/null && break
    done
    if [[ -n "$python" ]]; then
        "$python" -m venv --without-pip .tools/python
    elif command -v uv > /dev/null; then
        uv venv --quiet --no-project --python 3.12 .tools/python
    else
        echo "Python 3.10 or newer is needed, or uv, which can fetch one." >&2
        exit 1
    fi
fi
.tools/python/bin/python spec/wycheproof.py
.tools/python/bin/python spec/limbo.py
(cd blood && ../.tools/bin/blood pkg fetch)
echo "Ready: .tools/python/bin/python verify.py"
