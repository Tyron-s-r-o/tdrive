# `make help` lists the commands. CARGO can name another cargo, for example CARGO="cargo +1.98".

SHELL := /bin/bash
.DEFAULT_GOAL := help
CARGO ?= cargo
WASM := server/share-viewer/wasm
# The compiler the checked-in module was built with.
WASM_TOOLCHAIN ?= 1.98.1

.PHONY: help test test-core test-server test-tools test-viewer lint doc fmt share-wasm check-wasm docker

help: ## List the commands
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

test: test-core test-server test-tools ## Run the Rust tests

test-core: ## Test the core (its end-to-end tests build and start the server)
	cd core && $(CARGO) test --workspace --locked --no-fail-fast

test-server: ## Test the server
	cd server && $(CARGO) test --locked --no-fail-fast

test-tools: ## Test tools/takeout-import
	cd tools/takeout-import && $(CARGO) test --all-features --locked

test-viewer: ## Test the share pages (needs Node.js)
	node --test server/share-viewer/test/*.test.mjs $(WASM)/test/*.test.mjs

lint: ## rustfmt and clippy; warnings are errors
	cd core && $(CARGO) fmt --all --check
	cd server && $(CARGO) fmt --check
	cd tools/takeout-import && $(CARGO) fmt --check
	cd core && $(CARGO) clippy --workspace --all-targets --locked -- -D warnings
	cd server && $(CARGO) clippy --all-targets --locked -- -D warnings
	cd tools/takeout-import && $(CARGO) clippy --all-targets --all-features --locked -- -D warnings

doc: ## Build the API documentation; warnings are errors
	cd core && RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps --locked
	cd server && RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --locked
	cd tools/takeout-import && RUSTDOCFLAGS="-D warnings" $(CARGO) doc --no-deps --locked

fmt: ## Format the Rust code
	cd core && $(CARGO) fmt --all
	cd server && $(CARGO) fmt
	cd tools/takeout-import && $(CARGO) fmt

# The remapped paths keep the builder's directories out of the module, so that everyone gets the
# same bytes from the same compiler.
share-wasm: ## Build the WebAssembly module of the share pages and test it (needs Node.js)
	cd core && RUSTFLAGS="--remap-path-prefix=$${CARGO_HOME:-$$HOME/.cargo}=/cargo --remap-path-prefix=$$PWD=/tdrive/core" \
	  $(CARGO) build -p tcore-share-wasm --target wasm32-unknown-unknown --profile wasm --locked
	cp "$${CARGO_TARGET_DIR:-core/target}/wasm32-unknown-unknown/wasm/tcore_share_wasm.wasm" $(WASM)/tshare.wasm
	cd $(WASM) && shasum -a 256 tshare.wasm | tee tshare.wasm.sha256
	node --test $(WASM)/test/*.test.mjs

# rustup toolchain install 1.98.1 --profile minimal --target wasm32-unknown-unknown
check-wasm: ## Rebuild the module with the pinned compiler; fails if it differs from the checked-in one
	RUSTUP_TOOLCHAIN=$(WASM_TOOLCHAIN) $(MAKE) share-wasm
	git diff --exit-code --stat HEAD -- $(WASM)
	@echo "the module matches the checked-in file"

docker: ## Build the server's image
	docker build --file server/Dockerfile --tag tdrive-server .
