#!/usr/bin/env bash
# Usage: scripts/build-openssh-composite.sh target/openssh-9d2
# Linux CI: C toolchain, OpenSSL and zlib development files, curl, GNU coreutils.
# For extracted headers/linker symlinks, pass absolute CPPFLAGS and LDFLAGS.
set -euo pipefail
umask 077
unset SSH_AUTH_SOCK SSH_AGENT_PID SSH_ASKPASS
export LC_ALL=C
if (( $# != 1 || EUID == 0 )) || [[ -z $1 ]]; then
    echo "usage (unprivileged): $0 NEW_INSTALL_PREFIX" >&2
    exit 2
fi
prefix=$(realpath -m -- "$1")
# configure and the generated makefiles interpolate installation paths.
if [[ ! $prefix =~ ^/[a-zA-Z0-9_./+-]+$ || -e $prefix || -L $1 ]]; then
    echo 'expected a new prefix without spaces or shell metacharacters' >&2
    exit 2
fi
version=10.7p2
archive=openssh-$version.tar.gz
sha=16f91007ae0b9730bafaa2d5f2ecf085e03e815d2c4283c325b4bfbb20d12460
target=$(realpath "$(dirname "$0")/..")/target
mkdir -p "$target" "$(dirname "$prefix")"
work=$(mktemp -d "$target/openssh-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export HOME=$work TMPDIR=$work
if [[ -f $target/$archive ]]; then
    cp -- "$target/$archive" "$work/$archive"
else
    curl --fail --location --proto '=https' --max-time 120 --retry 2 \
        "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$archive" -o "$work/$archive"
fi
cd "$work"
printf '%s  %s\n' "$sha" "$archive" | sha256sum --check -
# The verified p2 archive has an openssh-10.7p1 top-level directory.
mkdir src
tar -xzf "$archive" -C src --strip-components=1
cd src
./configure --prefix="$prefix" --libexecdir="$prefix/libexec" --without-pam
make -j4 ssh sshd sshd-session sshd-auth ssh-keygen ssh-agent ssh-add
# Avoid make install's host keys, privileged helpers and configuration files.
mkdir "$prefix"
mkdir "$prefix"/{bin,sbin,libexec}
install -m 755 ssh ssh-keygen ssh-agent ssh-add "$prefix/bin/"
install -m 755 sshd "$prefix/sbin/"
install -m 755 sshd-session sshd-auth "$prefix/libexec/"
cd "$prefix"
for tool in bin/ssh sbin/sshd libexec/sshd-session; do
    release=$(timeout 10 "./$tool" -V 2>&1)
    [[ $release == "OpenSSH_$version,"* ]] || { echo "unexpected $tool: $release" >&2; exit 1; }
done
keys=$(timeout 10 bin/ssh -Q key)
for key in ssh-mldsa44-ed25519 ssh-mldsa87-p384; do
    grep -Fxq "$key" <<< "$keys" || { echo "missing $key" >&2; exit 1; }
done
# Some tools have no -V or omit the portable patch level. Bind the set together.
sha256sum bin/ssh bin/ssh-keygen bin/ssh-agent bin/ssh-add sbin/sshd \
    libexec/sshd-session libexec/sshd-auth > openssh-10.7p2.sha256
printf 'TATAMI_OPENSSH_PREFIX=%s\n' "$prefix"
