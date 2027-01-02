# Optional shortcuts. Cargo owns the build; scripts own the CI and fuzz matrices.
CARGO ?= cargo
MSRV_CARGO ?= rustup run 1.88.0 cargo
SECONDS ?= 60

.PHONY: help build release clean check fmt fmt-check clippy doc doc-open
.PHONY: test test-auth test-agent test-login test-login-composite test-openssh test-tcp test-quic test-keys test-cli
.PHONY: audit check-portable check-msrv ci fuzz-list fuzz-lint fuzz-build fuzz-replay fuzz-run fuzz-reproduce

help: ## List developer commands
	@awk 'BEGIN { print "Tatami SSH — developer commands" } \
	    /^## / { print "\n" substr($$0, 4) } \
	    /^[a-z-]+:.*## / { split($$0, parts, "## "); sub(/:$$/, "", $$1); printf "  %-17s %s\n", $$1, parts[2] }' Makefile

## Build
build: ## Build tatami and tatamid
	$(CARGO) build --locked -p tatami_ssh_cli --bins

release: ## Build optimized binaries
	$(CARGO) build --locked -p tatami_ssh_cli --bins --release

clean: ## Remove Cargo build artifacts
	$(CARGO) clean

## Quality and documentation
check: ## Check the workspace
	$(CARGO) check --locked --workspace

fmt: ## Format Rust sources
	$(CARGO) fmt --all

fmt-check: ## Check formatting without editing
	$(CARGO) fmt --all -- --check

clippy: ## Lint all workspace targets, denying warnings
	$(CARGO) clippy --locked --workspace --all-targets -- -D warnings

doc: ## Generate workspace API documentation
	$(CARGO) doc --locked --workspace --all-features --no-deps

doc-open: ## Generate and open the facade API documentation
	$(CARGO) doc --locked -p tatami_ssh --all-features --no-deps --open

## Tests
test: ## Run workspace tests with default features
	$(CARGO) test --locked --workspace

test-auth: ## Test portable authentication and the facade
	$(CARGO) test --locked -p tatami_ssh_auth --no-default-features --features ed25519
	$(CARGO) test --locked -p tatami_ssh --no-default-features --features kex --test publickey

test-agent: ## Test the Unix agent adapter and scripted authentication
	$(CARGO) test --locked -p tatami_ssh --no-default-features --features std,kex --lib --test publickey

test-login: ## Require live OpenSSH agent login on Unix
	TATAMI_REQUIRE_OPENSSH=1 $(CARGO) test --locked -p tatami_ssh --no-default-features --features std,kex --test openssh_agent_login -- --nocapture

test-login-composite: export TATAMI_OPENSSH_PREFIX ?= $(CURDIR)/target/openssh-9d2
test-login-composite: ## Require compatibility and strict logins with pinned composite OpenSSH
	@set -eu; \
	case "$$TATAMI_OPENSSH_PREFIX" in /*) ;; *) echo 'TATAMI_OPENSSH_PREFIX must be absolute' >&2; exit 2;; esac; \
	logs=$$(mktemp -d); trap 'rm -rf "$$logs"' EXIT; \
	status=0; \
	TATAMI_REQUIRE_OPENSSH=1 TATAMI_REQUIRE_OPENSSH_HYBRID=1 TATAMI_REQUIRE_OPENSSH_COMPOSITE=1 \
		$(CARGO) test --locked -p tatami_ssh --no-default-features --features std,kex,composite-44,composite-87 \
		--test openssh_agent_login -- --nocapture >"$$logs/out" 2>"$$logs/err" || status=$$?; \
	cat "$$logs/out"; cat "$$logs/err" >&2; \
	if [ "$$status" -ne 0 ]; then exit "$$status"; fi; \
	for level in 44 87; do \
		for role in host user combined; do \
			marker="9D.2 OK $$level $$role"; \
			grep -Fxq "$$marker" "$$logs/out" "$$logs/err" || { echo "Missing: $$marker" >&2; exit 1; }; \
		done; \
		marker="9D.3 OK $$level strict"; \
		grep -Fxq "$$marker" "$$logs/out" "$$logs/err" || { echo "Missing: $$marker" >&2; exit 1; }; \
	done

test-openssh: test-login ## Require OpenSSH login and handshake interoperability
	TATAMI_REQUIRE_OPENSSH=1 $(CARGO) test --locked -p tatami_ssh_tcp --no-default-features --features std,kex --test openssh_handshake

test-tcp: ## Test TCP transport and handshake
	$(CARGO) test --locked -p tatami_ssh_tcp --no-default-features --features std,kex

test-quic: ## Test the QUIC diagnostic backend
	$(CARGO) test --locked -p tatami_ssh_quic --all-features

test-keys: ## Test key formats, verification and trust policies
	$(CARGO) test --locked -p tatami_ssh_keys --all-features

test-cli: ## Test the default CLI
	$(CARGO) test --locked -p tatami_ssh_cli

## Verification
audit: ## Scan all tracked Cargo locks against fresh RustSec and crates.io yank data
	python3 -I scripts/dependency_audit.py

check-portable: ## Check minimal workspace, allocator-free wire and portable KEX
	$(CARGO) check --locked --workspace --no-default-features
	$(CARGO) check --locked -p tatami_ssh_wire --no-default-features
	$(CARGO) check --locked -p tatami_ssh --no-default-features --features kex

check-msrv: ## Check all features on Rust 1.88.0
	$(MSRV_CARGO) check --locked --workspace --all-features

ci: ## Run the full workspace verification script
	scripts/check-workspace.sh

## Fuzzing
fuzz-list: ## List harnesses and seed counts
	scripts/fuzz.sh list

fuzz-lint: ## Check fuzz harnesses
	scripts/fuzz.sh lint

fuzz-build: ## Build all harnesses or just TARGET=name
	scripts/fuzz.sh build $${TARGET:+"$$TARGET"}

fuzz-replay: ## Replay committed seeds for all harnesses or TARGET=name
	scripts/fuzz.sh replay $${TARGET:+"$$TARGET"}

# Use a separate shell variable: some shells maintain SECONDS themselves.
fuzz-run: export FUZZ_SECONDS := $(SECONDS)
fuzz-run: ## Run TARGET=name for SECONDS=60 (default)
	@case "$$FUZZ_SECONDS" in ''|*[!0-9]*|0*) echo 'Set SECONDS to a positive integer without leading zeros' >&2; exit 2;; esac
	scripts/fuzz.sh run "$${TARGET:?set TARGET=name}" -- -max_total_time="$$FUZZ_SECONDS"

fuzz-reproduce: ## Replay one INPUT=path with TARGET=name
	scripts/fuzz.sh reproduce "$${TARGET:?set TARGET=name}" "$${INPUT:?set INPUT=path}"
