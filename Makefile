LINT = CARGO_BUILD_WARNINGS=deny $(CARGO) check --all-targets
KACHE_BIN_DIR ?= $(patsubst %/,%,$(dir $(shell command -v kache 2>/dev/null)))
KACHE_CACHE_DIR ?=
KACHE_DOCKER_ARGS := $(if $(KACHE_BIN_DIR),-v "$(KACHE_BIN_DIR)/kache:/usr/local/bin/kache:ro" -v "$(KACHE_BIN_DIR)/kache-engine:/usr/local/bin/kache-engine:ro" -e RUSTC_WRAPPER=kache) $(if $(KACHE_CACHE_DIR),-v "$(KACHE_CACHE_DIR):/kache" -e KACHE_CACHE_DIR=/kache --tmpfs /kache-runtime -e KACHE_RUNTIME_DIR=/kache-runtime)

.PHONY: test lint test-ci coverage

# Builds use Forge when it is on PATH (the buildlib forge tool installs it),
# and plain cargo otherwise.
CARGO ?= $(if $(shell command -v forge 2>/dev/null),forge,cargo)

test:
	$(CARGO) test

lint:
	$(LINT)

test-ci:
	docker run --rm $(KACHE_DOCKER_ARGS) doas-dev sh -lc '$(LINT) && cargo test'

coverage:
	mkdir -p .work/tmp .work/coverage
	TMPDIR="$(CURDIR)/.work/tmp" cargo llvm-cov --locked --branch --json --output-path .work/coverage/report.json
	cargo llvm-cov report --branch --summary-only

.PHONY: clean
clean:
	@if test -L ./target || { test -e ./target && ! test -d ./target; }; then \
	  printf '%s\n' 'make clean: ./target must be a local build directory' >&2; exit 1; \
	fi
	rm -rf -- ./target
