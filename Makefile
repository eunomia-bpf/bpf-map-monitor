CARGO ?= cargo
PREFIX ?= /usr/local
BIN := $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)/release/bpf-map-monitor
.DEFAULT_GOAL := help
.PHONY: help build install test test-list check package clean

help:
	@echo "build       Build the Linux executable with embedded BPF probes"
	@echo "test        Run functional and recording compatibility tests"
	@echo "test-list   List individual test names"
	@echo "check       Check formatting, lint, functional tests and docs"
	@echo "package     Build a Linux binary archive with the tutorial workload"

build:
	$(CARGO) build --locked --release

install: build
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 755 "$(BIN)" "$(DESTDIR)$(PREFIX)/bin/bpf-map-monitor"

test:
	$(CARGO) test --locked $(TEST)

test-list:
	$(CARGO) test --locked -- --list

check:
	$(CARGO) fmt --all --check
	$(CARGO) clippy --locked --all-targets -- -D warnings
	$(MAKE) test

package: build
	sh scripts/package "$(BIN)" dist

clean:
	$(CARGO) clean
