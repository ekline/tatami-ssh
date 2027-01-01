#!/bin/sh
# Local and CI build/feature verification for the Tatami workspace.
#
# Usage: scripts/check-workspace.sh [--no-embedded]
#
# Runs formatting, clippy, the feature matrix of the `tatami_ssh` library
# facade and of `tatami_ssh_cli` (the command-line crate, whose features
# mirror the facade's by name), tests, docs, and a
# core/alloc-only check against a target with no standard library. The
# embedded check is skipped with a notice if that target's `rust-std` is not
# installed (install it with `rustup target add thumbv7em-none-eabi`); pass
# --no-embedded to skip it silently. Set CHECK_EMBEDDED_REQUIRED=1 to make a
# missing target a hard failure, which CI does.

set -eu

cd "$(dirname "$0")/.."

EMBEDDED_TARGET=thumbv7em-none-eabi
run_embedded=1
for arg in "$@"; do
    case "$arg" in
        --no-embedded) run_embedded=0 ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

step() {
    printf '\n==> %s\n' "$*"
    "$@"
}

# The fuzz harnesses must stay out of the production workspace; a stray
# member would drag nightly-only build flags and harness deps into it.
printf '\n==> verify fuzz workspaces are not production members\n'
if cargo metadata --no-deps --format-version 1 | grep -q 'tatami_ssh_fuzz_'; then
    echo "error: a fuzz harness package is a member of the production workspace" >&2
    exit 1
fi

step cargo fmt --all -- --check
step cargo clippy --workspace --all-targets --no-default-features -- -D warnings
step cargo clippy --workspace --all-targets --all-features -- -D warnings
# `--all-features` enables openssh-hashed-hosts; lint the code paths of the
# ordinary build (hashed entries unsupported) too.
step cargo clippy -p tatami_ssh_keys --all-targets --no-default-features --features known-hosts,openssh-key -- -D warnings
step cargo clippy -p tatami_ssh --all-targets --no-default-features --features std,tcp,kex,quic-diag -- -D warnings
step cargo clippy -p tatami_ssh_cli --all-targets --no-default-features --features std,tcp,kex,quic-diag -- -D warnings
# Round 6 key types, one at a time (Ed25519-only is the two lines above).
step cargo clippy -p tatami_ssh_keys --all-targets --no-default-features --features rsa -- -D warnings
step cargo clippy -p tatami_ssh_keys --all-targets --no-default-features --features ecdsa-p256 -- -D warnings
step cargo clippy -p tatami_ssh_keys --all-targets --no-default-features --features known-hosts,openssh-key,ecdsa-p256 -- -D warnings
step cargo clippy -p tatami_ssh --all-targets --no-default-features --features std,tcp,kex,quic-diag,rsa -- -D warnings
step cargo clippy -p tatami_ssh_cli --all-targets --no-default-features --features std,tcp,kex,quic-diag,rsa -- -D warnings
step cargo clippy -p tatami_ssh --all-targets --no-default-features --features std,tcp,kex,quic-diag,ecdsa-p256 -- -D warnings
step cargo clippy -p tatami_ssh_cli --all-targets --no-default-features --features std,tcp,kex,quic-diag,ecdsa-p256 -- -D warnings

# tatami_ssh_wire is the only shared package with a feature; check both states.
# The allocation-free path is checked in isolation: when other workspace
# members are selected they enable `tatami_ssh_wire/alloc`, which would mask an
# accidental alloc dependency. Verify the resolved feature set is empty.
step cargo check -p tatami_ssh_wire --no-default-features
step cargo test -p tatami_ssh_wire --no-default-features
printf '\n==> verify tatami_ssh_wire resolves with no features when checked alone\n'
wire_features=$(cargo tree -p tatami_ssh_wire --no-default-features -e features --depth 0 -f '{f}')
if [ -n "$wire_features" ]; then
    echo "error: tatami_ssh_wire unexpectedly has features enabled: $wire_features" >&2
    exit 1
fi
step cargo check -p tatami_ssh_wire --no-default-features --features alloc

# Bindings: portable state with and without host io modules.
for crate in tatami_ssh_tcp tatami_ssh_quic; do
    step cargo check -p "$crate" --no-default-features
    step cargo check -p "$crate" --no-default-features --features std
done

# Portable crypto profile (round 4): must not pull std. The graph check
# tolerates only the `semver` edge, which is curve25519-dalek's build script.
step cargo check -p tatami_ssh_keys --no-default-features --features ed25519
step cargo check -p tatami_ssh_tcp --no-default-features --features kex
step cargo check -p tatami_ssh_tcp --no-default-features --features std,kex
printf '\n==> verify the kex feature graph enables no std feature\n'
if cargo tree -p tatami_ssh_tcp --no-default-features --features kex -e normal,build -e features -f '{p} {f}' \
    | grep -E 'feature "std"' | grep -v semver; then
    echo "error: a std feature is enabled in the portable kex graph" >&2
    exit 1
fi

# Portable host-identity features (round 5): known_hosts policy and OpenSSH
# private-key decoding. Neither may pull std, a TLS stack, a resolver or
# file I/O; the facade's host layer does the file reads.
step cargo check -p tatami_ssh_keys --no-default-features --features known-hosts
step cargo check -p tatami_ssh_keys --no-default-features --features openssh-key
step cargo check -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key
# Legacy hashed known_hosts names (round 6): the only SHA-1 user is the
# portable tatami_ssh_openssh_compat crate, behind openssh-hashed-hosts.
step cargo check -p tatami_ssh_openssh_compat
step cargo check -p tatami_ssh_keys --no-default-features --features openssh-hashed-hosts
step cargo check -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,openssh-hashed-hosts
# RSA / ECDSA P-256 host keys (round 6): portable parsing and policy; the
# final signature check is a host-supplied provider, so no C/asm here.
step cargo check -p tatami_ssh_keys --no-default-features --features fingerprint
step cargo check -p tatami_ssh_keys --no-default-features --features rsa
step cargo check -p tatami_ssh_keys --no-default-features --features ecdsa-p256
step cargo check -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,rsa,ecdsa-p256
printf '\n==> verify portable RSA/P-256 key support pulls no C/asm provider or std\n'
if cargo tree -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,rsa,ecdsa-p256 -e normal \
    | grep -qE 'ring|rustls|aws-lc|openssl|getrandom|[^-]rsa v'; then
    echo "error: a host-only provider (or the rsa crate) in the portable key graph" >&2
    exit 1
fi
if cargo tree -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,rsa,ecdsa-p256 \
    -e normal,build -e features -f '{p} {f}' | grep -E 'feature "std"' | grep -v semver; then
    echo "error: a std feature is enabled in the portable RSA/P-256 graph" >&2
    exit 1
fi
# Both application roots: the library facade and the command-line crate.
for root in tatami_ssh tatami_ssh_cli; do
    if cargo tree -p "$root" --no-default-features --features std,tcp,kex,quic-diag,rsa,ecdsa-p256 -e normal \
        | grep -qE '(^|[^_-])rsa v[0-9]'; then
        echo "error: the rsa crate (RUSTSEC-2023-0071) is in the $root graph" >&2
        exit 1
    fi
done
printf '\n==> verify the host-identity feature graph enables no std feature\n'
if cargo tree -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,openssh-hashed-hosts \
    -e normal,build -e features -f '{p} {f}' | grep -E 'feature "std"' | grep -v semver; then
    echo "error: a std feature is enabled in the portable host-identity graph" >&2
    exit 1
fi
printf '\n==> verify portable key/trust builds pull no TLS, resolver or key-file crates\n'
if cargo tree -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,openssh-hashed-hosts -e normal \
    | grep -qE 'rustls|ring|quinn|getrandom|hickory|trust-dns'; then
    echo "error: host-only crates in the portable host-identity graph" >&2
    exit 1
fi
if cargo tree -p tatami_ssh_keys --no-default-features -e normal | grep -qE 'hmac|sha1|ssh-key|tatami_ssh_openssh_compat'; then
    echo "error: known_hosts/openssh-key crates present without their features" >&2
    exit 1
fi
if cargo tree -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key -e normal \
    | grep -qE 'hmac|sha1|tatami_ssh_openssh_compat'; then
    echo "error: HMAC/SHA-1 present in known-hosts without openssh-hashed-hosts" >&2
    exit 1
fi

# SHA-1 boundary (round 6): resolved application graphs (roots tatami_ssh and
# tatami_ssh_cli) with compatibility on and
# off, allowed dependents and call sites, the compat crate's public API; the
# self-test proves each rule reports a representative violation. See the
# rule list at the top of the script and docs/crypto-provider-audit.md.
step python3 scripts/check-sha1-boundary.py --self-test
step python3 scripts/check-sha1-boundary.py
for root in tatami_ssh tatami_ssh_cli; do
    if cargo tree -p "$root" --no-default-features --features kex -e normal | grep -qE 'ssh-key|rustls|ring'; then
        echo "error: private-key or TLS crates present in the portable kex graph of $root" >&2
        exit 1
    fi
done

# Host-only QUIC diagnostic backend (needs a C compiler for ring).
step cargo check -p tatami_ssh_quic --no-default-features --features quinn-backend
printf '\n==> verify the QUIC backend is absent without its feature\n'
if cargo tree -p tatami_ssh_quic --no-default-features --features std -e normal | grep -qE 'quinn|rustls|ring'; then
    echo "error: QUIC backend crates present without quinn-backend" >&2
    exit 1
fi

# Round 9E experiments: the bootstrap state machine and binding profiles are
# portable and must not need the backend; the shipped backend builds without
# the test harness; offline vectors agree with an independent implementation.
step cargo clippy -p tatami_ssh_quic --no-default-features --features test-util -- -D warnings
step cargo test -p tatami_ssh_quic --no-default-features
step cargo test -p tatami_ssh_quic --no-default-features --features quinn-backend
step python3 scripts/session-binding-vectors.py --check
printf '\n==> verify the experiments add no TLS or QUIC crate on their own\n'
if cargo tree -p tatami_ssh_quic --no-default-features --features test-util -e normal | grep -qE 'quinn|rustls|ring'; then
    echo "error: QUIC backend crates present with test-util alone" >&2
    exit 1
fi

# Facade feature matrix from docs/architecture.md, for the library facade
# and for the command-line crate that mirrors its feature names.
for features in "" std tcp quic tcp,quic std,tcp std,quic std,tcp,quic kex std,kex std,tcp,kex quic-diag quic-diag,tcp std,tcp,kex,quic-diag \
    openssh-hashed-hosts kex,openssh-hashed-hosts std,tcp,kex,quic-diag,openssh-hashed-hosts \
    rsa ecdsa-p256 rsa,ecdsa-p256 std,tcp,kex,rsa std,tcp,kex,quic-diag,rsa,ecdsa-p256 quic-diag,rsa; do
    for crate in tatami_ssh tatami_ssh_cli; do
        if [ -z "$features" ]; then
            step cargo check -p "$crate" --no-default-features
        else
            step cargo check -p "$crate" --no-default-features --features "$features"
        fi
    done
done

# Check each composite feature owner separately so workspace feature
# unification cannot hide a dependency on the other ML-DSA level.
for crate in tatami_ssh_keys tatami_ssh_tcp tatami_ssh; do
    step cargo check --locked -p "$crate" --no-default-features --all-targets
    for features in composite-44 composite-87 composite-44,composite-87; do
        step cargo check --locked -p "$crate" --no-default-features --features "$features" --all-targets
    done
    step cargo check --locked -p "$crate" --all-features --all-targets
done

# Run facade policy and trust tests in isolation: workspace unification can
# otherwise mask disabled-scheme regressions. kex alone is portable.
for features in kex composite-44 composite-87 composite-44,composite-87; do
    step cargo test --locked -p tatami_ssh --lib --no-default-features --features "$features" policy::
done
step cargo test --locked -p tatami_ssh --lib --all-features policy::

# Binaries (in tatami_ssh_cli) exist only with std,tcp; cargo skips them
# otherwise. Build them explicitly so a broken bin cannot hide behind
# required-features.
step cargo build -p tatami_ssh_cli --no-default-features --features std,tcp --bins
step cargo build -p tatami_ssh_cli --no-default-features --features std,tcp,kex --bins
step cargo build -p tatami_ssh_cli --no-default-features --features std,tcp,quic-diag --bins
step cargo build -p tatami_ssh_cli --no-default-features --features std,tcp,kex,quic-diag --bins
step cargo build -p tatami_ssh_cli --no-default-features --features std,tcp,kex,quic-diag,rsa,ecdsa-p256 --bins

# Default features (W-49): one complete client and server. The default set
# must be exactly the full feature list checked above, and must not link
# SHA-1; hashed known_hosts names stay opt-in (W-42).
step cargo build -p tatami_ssh_cli --bins
printf '\n==> verify the default command-line features are complete and SHA-1 free\n'
default_features=$(cargo tree -p tatami_ssh_cli -e normal -e features --depth 0 -f '{f}')
if [ "$default_features" != "default,ecdsa-p256,kex,quic,quic-diag,rsa,std,tcp" ]; then
    echo "error: unexpected default features for tatami_ssh_cli: $default_features" >&2
    exit 1
fi
if cargo tree -p tatami_ssh_cli -e normal | grep -qE 'sha1|sha-1|tatami_ssh_openssh_compat'; then
    echo "error: SHA-1 or the compatibility crate is in the default command-line graph" >&2
    exit 1
fi

step cargo test --workspace --all-features
# `--all-features` enables openssh-hashed-hosts; also test the ordinary
# configuration where a hashed known_hosts entry is an unsupported-format
# error (unit tests, facade trust and, in tatami_ssh_cli, the OpenSSH
# identity tests).
step cargo test -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key
step cargo test -p tatami_ssh --no-default-features --features std,kex
step cargo test -p tatami_ssh --no-default-features --features std,tcp,kex,quic-diag
step cargo test -p tatami_ssh_cli --no-default-features --features std,tcp,kex,quic-diag
# The programs as built by default.
step cargo test -p tatami_ssh_cli
# Each key type on its own, and the portable key crate without a provider.
step cargo test -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,rsa
step cargo test -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,ecdsa-p256
# Optional modules must not leave broken links when their features are off.
step env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-default-features --no-deps
step env RUSTDOCFLAGS="-D warnings" cargo doc -p tatami_ssh_keys --no-default-features --features openssh-key --no-deps
step env RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps

# Core/alloc-only check: catches accidental transitive std use that a host
# target check cannot see, because std is always present on the host.
if [ "$run_embedded" -eq 1 ]; then
    if rustc --print sysroot >/dev/null 2>&1 \
        && [ -d "$(rustc --print sysroot)/lib/rustlib/$EMBEDDED_TARGET" ]; then
        step cargo check --workspace --no-default-features --target "$EMBEDDED_TARGET"
        # Isolated allocation-free check: the workspace build above unifies
        # `alloc` into tatami_ssh_wire through its dependents.
        step cargo check -p tatami_ssh_wire --no-default-features --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh_wire --no-default-features --features alloc --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh --no-default-features --features tcp,quic --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh_quic --no-default-features --features test-util --target "$EMBEDDED_TARGET"
        # The command-line crate's library (json, text) must stay no_std-clean.
        step cargo check -p tatami_ssh_cli --no-default-features --target "$EMBEDDED_TARGET"
        # Portable crypto profile on a target with no std at all.
        step cargo check -p tatami_ssh_keys --no-default-features --features ed25519 --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh_tcp --no-default-features --features kex --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh --no-default-features --features kex --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh_cli --no-default-features --features kex --target "$EMBEDDED_TARGET"
        # Portable host-identity features (round 5) with no std at all.
        step cargo check -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key --target "$EMBEDDED_TARGET"
        # Legacy hashed-hostname compatibility (round 6) with no std at all.
        step cargo check -p tatami_ssh_openssh_compat --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,openssh-hashed-hosts --target "$EMBEDDED_TARGET"
        step cargo check -p tatami_ssh --no-default-features --features kex,openssh-hashed-hosts --target "$EMBEDDED_TARGET"
        # RSA / ECDSA P-256 parsing, policy and import (round 6), no std.
        step cargo check -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key,rsa,ecdsa-p256 --target "$EMBEDDED_TARGET"
    elif [ "${CHECK_EMBEDDED_REQUIRED:-0}" = 1 ]; then
        echo "error: target $EMBEDDED_TARGET is not installed" >&2
        exit 1
    else
        echo "notice: skipping $EMBEDDED_TARGET check; target not installed" >&2
    fi
fi

printf '\nworkspace checks passed\n'
