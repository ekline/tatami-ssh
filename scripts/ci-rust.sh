#!/bin/sh
# Debian interop jobs use the same MSRV even after runuser resets the environment.
set -eu

if [ "${1:-}" = install ]; then
    prefix=$2
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cd "$work"
    umask 022
    # SHA-256 from https://static.rust-lang.org/dist/channel-rust-1.88.0.toml
    component() {
        name=$1-1.88.0-x86_64-unknown-linux-gnu
        curl --fail --silent --show-error --retry 3 -o "$name.tar.xz" \
            "https://static.rust-lang.org/dist/2025-06-26/$name.tar.xz"
        printf '%s  %s.tar.xz\n' "$2" "$name" | sha256sum -c -
        tar -xJf "$name.tar.xz"
        "$name/install.sh" --prefix="$prefix" --disable-ldconfig
    }
    component rustc b049fd57fce274d10013e2cf0e05f215f68f6580865abc52178f66ae9bf43fd8
    component rust-std 36d7eacf46bd5199cb433e49a9ed9c9b380d82f8a0ebc05e89b43b51c070c955
    component cargo 856962610ee821648cee32e3d6abac667af7bb7ea6ec6f3d184cc31e66044f6b
    chmod -R a+rX,go-w "$prefix"
fi

rustc -Vv
cargo -V
rustc -Vv | grep -Fx 'release: 1.88.0'
cargo -V | grep -E '^cargo 1\.88\.0 '
