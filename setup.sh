#!/bin/bash
# Installs the tools of quiqed under .tools. Blood also uses ~/.cache/blood.
set -euo pipefail
cd "$(dirname "$0")"
case "$(uname -sm)" in
    "Darwin arm64")
        xcode-select -p > /dev/null || { echo "Install the command line tools first: xcode-select --install" >&2; exit 1; }
        checksum=(shasum -a 256)
        antt=antt-aarch64-macos
        antt_sha=1db16eb34c256f8da6d3f44d253f7f85192b7220d67733f1c32eefaae4791b56
        blood=macos-arm64
        blood_sha=d480f13c805a11a829297fd5dcc9cb0cef71fbcbbacae87725dd3edaabdbe566
        target=aarch64-apple-darwin
        rust_sha=c0fdffa51b000e7f7a4bb80d3d230a83cf2da4d7161793093d379fe8c1ec2a9e
        ;;
    "Linux x86_64")
        [[ "$(openssl version)" == "OpenSSL "[3-9]* ]] || { echo "Install OpenSSL 3 or newer" >&2; exit 1; }
        checksum=(sha256sum)
        antt=antt-x86_64-linux
        antt_sha=58c3b0c221d93696d17c6ba6f247399ae1dd7b561efd3242cf2f4f0254533e54
        blood=linux-x86_64
        blood_sha=0c5e90877eda2a174500dbe02f37b35b0c5e771a7e60919b3eb42cb517fd7e84
        target=x86_64-unknown-linux-gnu
        rust_sha=1ca5a637c974ee38f38baf6d2bc697d87dc9c221579982d00b44a179f67a8858
        ;;
    *) echo "Use Linux x86-64 or macOS on Apple silicon. On Windows use setup.ps1." >&2; exit 1 ;;
esac
mkdir -p .tools/bin .work

# Downloads an archive, checks it and unpacks it into a folder.
get() { # URL DIGEST FOLDER
    local path=".tools/${1##*/}"
    if [[ ! -f "$path" ]]; then
        curl -fLsS --retry 2 "$1" -o "$path.part"
        mv "$path.part" "$path"
    fi
    echo "$2  $path" | "${checksum[@]}" -c - > /dev/null || { echo "Checksum mismatch for $path" >&2; exit 1; }
    tar -xf "$path" -C "$3"
}

get "https://github.com/rattle-foundation/rattle/releases/download/v0.1.0-preview.4/$antt.tar.gz" "$antt_sha" .tools
# proof/antt-project.json finds the library of AnTT under the name that it has on Windows.
ln -sfn "$antt" .tools/antt-x86_64-windows
get "https://github.com/anomalyco/blood/releases/download/v0.0.25/blood-0.0.25-$blood.tar.gz" "$blood_sha" .tools/bin

# Lyren has no release that runs on both systems. The name of the commit is the SHA-256 of all its files, so git checks them.
lyren=c6255d93025d3e89d4e695f3a510e60c7818fce687951639a4a0dbde9137506b
# After a boot that failed, the compiler from before is still there. So what counts is the commit of the last one that worked.
if [[ "$(cat .tools/lyren/.work/built 2> /dev/null)" != "$lyren" ]]; then
    rm -f .tools/lyren/.work/built
    git init --quiet --object-format=sha256 .tools/lyren
    git -C .tools/lyren fetch --quiet --depth 1 https://github.com/lyren-lang/lyren "$lyren"
    git -C .tools/lyren checkout --quiet --detach "$lyren"
    (cd .tools/lyren && ./x boot) > .work/lyren.log 2>&1 || { tail -20 .work/lyren.log >&2; exit 1; }
    echo "$lyren" > .tools/lyren/.work/built
fi

rust=1.101.0
recent() { # PROGRAM. Whether it runs, which that of a rustup without a toolchain does not, and is at least as new.
    local version
    version="$("$1" --version 2> /dev/null)" || return 1
    version="${version#* }"
    version="${version%%[ -]*}"
    [[ "$(printf '%s\n' "$rust" "$version" | sort -V | head -1)" == "$rust" ]]
}
if [[ ! -x .tools/rust/bin/cargo ]] && ! { recent rustc && recent cargo; }; then
    rust=rust-$rust-$target
    get "https://static.rust-lang.org/dist/$rust.tar.xz" "$rust_sha" .tools
    ".tools/$rust/install.sh" --prefix="$PWD/.tools/rust" --components="rustc,cargo,rust-std-$target" \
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
