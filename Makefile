# urMQTT build entry point. Run `make help` for the target list.
#
# Targets that belong to a later milestone exit non-zero with a clear message
# instead of pretending to work (PROMPT.md §0.5).

SHELL       := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

ENV       ?= dev
N         ?= 8
T         ?= config_parse
FUZZ_TIME ?= 600
DATA_SIZE ?= 1G

# ARCH=aarch64 (default) or x86_64. The x86_64 kernel is built for the custom
# target targets/x86_64-urmqtt-none.json (hard-float, x86-64-v2; ADR-042).
ARCH        ?= aarch64
ifeq ($(ARCH),aarch64)
TARGET      := aarch64-unknown-none
TARGET_FLAGS :=
else ifeq ($(ARCH),x86_64)
TARGET      := targets/x86_64-urmqtt-none.json
TARGET_FLAGS := -Zjson-target-spec
else
$(error ARCH must be aarch64 or x86_64)
endif
TARGET_DIR  := $(basename $(notdir $(TARGET)))
CARGO       := cargo
CARGO_FLAGS := --locked
# core/alloc rebuilt with the kernel's branch protection (ADR-002).
KERNEL_FLAGS := -Zbuild-std=core,compiler_builtins,alloc -Zbuild-std-features=compiler-builtins-mem $(TARGET_FLAGS)
VERSION     := $(shell git describe --tags --always --dirty 2>/dev/null || echo unknown)
BUILD_DIR   := build
KERNEL_ELF  := target/$(TARGET_DIR)/release/urmqtt
ISO         := $(BUILD_DIR)/urmqtt-$(ENV)-$(VERSION).iso
DISK_IMG    := $(BUILD_DIR)/disk-$(ENV).img

# Reproducible images (M17): paths of the toolchain, the crate cache and the
# checkout are remapped, so neither the home directory nor the checkout
# location ends up in the kernel. Cargo merges this with the rustflags of
# .cargo/config.toml (branch protection).
SYSROOT     := $(shell rustc --print sysroot 2>/dev/null)
CARGO_DIR   := $(or $(CARGO_HOME),$(HOME)/.cargo)
REMAP       := --remap-path-prefix=$(SYSROOT)=/rustc --remap-path-prefix=$(CARGO_DIR)=/cargo \
	--remap-path-prefix=$(CURDIR)=/urmqtt
# Exploit mitigations compiled into the kernel (H4, ADR-171).
HARDEN      := -Zstack-protector=strong
# A position-independent kernel, so that Limine can slide it (KASLR, ADR-173).
PIE_AARCH64 := -Crelocation-model=pie -Clink-arg=-pie
PIE_X86_64  := -Crelocation-model=pie -Clink-arg=-pie
export CARGO_TARGET_AARCH64_UNKNOWN_NONE_RUSTFLAGS := $(REMAP) $(HARDEN) $(PIE_AARCH64)
export CARGO_TARGET_X86_64_URMQTT_NONE_RUSTFLAGS := $(REMAP) $(HARDEN) $(PIE_X86_64)
# The virtio drivers (ADR-257): VIRTIO=vps (the default: the kernel's default
# feature, the set of the MQTT image, the template and the builder) or
# VIRTIO=all (every driver, `--features virtio-all`, for custom images).
VIRTIO      ?= vps
ifeq ($(filter vps all,$(VIRTIO)),)
$(error VIRTIO must be vps or all)
endif
VIRTIO_FEATURES := $(if $(filter all,$(VIRTIO)),--features virtio-all)
# Dev images carry the in-guest benchmark and its TLS client; others do not.
KERNEL_FEATURES := $(if $(filter dev,$(ENV)),--features selftest) $(VIRTIO_FEATURES)
export URMQTT_ENV := $(ENV)
export URMQTT_VERSION := $(VERSION)
# The commit time: reproducible (M17) and the kernel's lower bound for the
# wall clock (H7). The ISO tools use the same value.
export SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
ACCEL ?=
QEMU_ARGS ?=

define not_yet
	@echo "make $@: not implemented yet — arrives in $(1) (see docs/PROGRESS.md)" >&2
	@exit 1
endef

.PHONY: help
help: ## Show this help
	@awk 'BEGIN{FS=":.*## "; printf "urMQTT %s — make <target> [ENV=dev|prod] [N=8] [T=fuzz-target]\n\n", "$(VERSION)"} \
	  /^[a-zA-Z_-]+:.*## /{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: certs
certs: ## Generate development certificates into deploy/dev/ (idempotent)
	@scripts/gen-dev-certs.sh

# The flags the kernel is built with beyond .cargo/config.toml, for builds
# run from a nested checkout where cargo sees two config files and merges
# the same rustflags twice (use as RUSTFLAGS="<config flags> $(make -s print-rustflags)").
.PHONY: print-rustflags
print-rustflags:
	@echo '$(REMAP) $(HARDEN) $(if $(filter aarch64,$(ARCH)),$(PIE_AARCH64),$(PIE_X86_64))'

# An x86_64 image may hold no AVX-512 IFMA instruction: curve25519-dalek 4 is
# built with its serial backend (.cargo/config.toml; RUSTSEC-2026-0620,
# ADR-396). Checked on every x86_64 kernel this Makefile builds.
IFMA_CHECK := $(if $(filter x86_64,$(ARCH)),scripts/check-no-ifma.sh)

.PHONY: build
build: $(if $(filter dev,$(ENV)),certs) ## Build the kernel ELF (release, LTO, panic=abort)
	$(CARGO) build $(CARGO_FLAGS) $(KERNEL_FLAGS) $(KERNEL_FEATURES) --release -p urmqtt-kernel --target $(TARGET)
	$(IFMA_CHECK) $(if $(IFMA_CHECK),$(KERNEL_ELF))
	@printf 'kernel: %s (%s bytes)\n' "$(KERNEL_ELF)" "$$(wc -c < $(KERNEL_ELF) | tr -d ' ')"

# The example edition (NOW-18, ADR-335): a second kernel image built from the
# kernel library in its own Cargo workspace (examples/edition), plus its
# configuration packer. Same flags as `make build`; the outputs land in this
# workspace's target directory.
EDITION_DIR := examples/edition
EDITION_ELF := target/$(TARGET_DIR)/release/urmqtt-example
EDITION_TARGET := $(if $(filter x86_64,$(ARCH)),$(CURDIR)/$(TARGET),$(TARGET))

.PHONY: edition-example
edition-example: $(if $(filter dev,$(ENV)),certs) ## Build the example edition's kernel and packer (examples/edition: the kernel library plus a PCI driver)
	cd $(EDITION_DIR) && $(CARGO) build $(CARGO_FLAGS) $(KERNEL_FLAGS) $(if $(filter dev,$(ENV)),--features selftest) \
		--release --bin urmqtt-example --target $(EDITION_TARGET) --target-dir $(CURDIR)/target
	$(IFMA_CHECK) $(if $(IFMA_CHECK),$(EDITION_ELF))
	cd $(EDITION_DIR) && $(CARGO) build $(CARGO_FLAGS) --bin urmqtt-example-config --target-dir $(CURDIR)/target
	@printf 'kernel: %s (%s bytes)\n' "$(EDITION_ELF)" "$$(wc -c < $(EDITION_ELF) | tr -d ' ')"

.PHONY: iso
iso: build ## Build the bootable UEFI ISO for deploy/<ENV>/
	scripts/mkiso.sh --kernel $(KERNEL_ELF) --out $(ISO)
	@ln -sf $(notdir $(ISO)) $(BUILD_DIR)/urmqtt-$(ENV).iso

# One ISO for aarch64 UEFI, x86_64 UEFI and x86_64 BIOS, and the matching
# raw disk image (X10, ADR-043). Builds both kernels. `make iso` and
# `make raw` stay the aarch64-only artifacts.
UNIVERSAL_KERNELS := --kernel-aarch64 target/aarch64-unknown-none/release/urmqtt \
	--kernel-x86_64 target/x86_64-urmqtt-none/release/urmqtt
UNIVERSAL_ISO := $(BUILD_DIR)/urmqtt-$(ENV)-$(VERSION)-universal.iso
UNIVERSAL_RAW := $(BUILD_DIR)/urmqtt-$(ENV)-$(VERSION)-universal.img
# The template ISO (C1, ADR-218): the universal ISO with the release kernels
# (every ENV but dev builds the same one) and the EMPTY configuration. The
# customer's configuration goes into it afterwards, without a toolchain:
# `urmqtt-config pack my.toml --iso <template> --out my.iso`.
TEMPLATE_ISO := $(BUILD_DIR)/urmqtt-template-$(VERSION)-universal.iso

.PHONY: universal
universal: ## One ISO (and raw image) that boots on aarch64 UEFI, x86_64 UEFI and x86_64 BIOS
	$(MAKE) --no-print-directory build ARCH=aarch64
	$(MAKE) --no-print-directory build ARCH=x86_64
	scripts/mkiso.sh --universal $(UNIVERSAL_KERNELS) --out $(UNIVERSAL_ISO) --disk-out $(UNIVERSAL_RAW) $(MKISO_ARGS)
	@ln -sf $(notdir $(UNIVERSAL_ISO)) $(BUILD_DIR)/urmqtt-$(ENV)-universal.iso

# A release (ROADMAP NOW-2): the release kernels and the EMPTY configuration, no
# certificates of any kind. The template ISO and the raw disk image come out of one
# mkiso run; `urmqtt-config pack --iso` / `--image` configure them.
RELEASE_RAW := $(BUILD_DIR)/urmqtt-template-$(VERSION)-universal.img

.PHONY: release-images
release-images: ## The release kernels, the template ISO and its raw disk image (empty configuration; what a release ships)
	$(MAKE) --no-print-directory build ARCH=aarch64 ENV=release
	$(MAKE) --no-print-directory build ARCH=x86_64 ENV=release
	scripts/mkiso.sh --universal $(UNIVERSAL_KERNELS) --empty-config --out $(TEMPLATE_ISO) --disk-out $(RELEASE_RAW)

.PHONY: template
template: ## The template ISO (release kernels, empty configuration) for `urmqtt-config pack --iso`
	$(MAKE) --no-print-directory build ARCH=aarch64 ENV=release
	$(MAKE) --no-print-directory build ARCH=x86_64 ENV=release
	scripts/mkiso.sh --universal $(UNIVERSAL_KERNELS) --empty-config --out $(TEMPLATE_ISO)

.PHONY: run
run: disk ## Boot the dev disk in QEMU (HVF on macOS), 4 vCPU, 512 MB, serial on stdio
	scripts/run-qemu.sh --disk $(DISK_IMG) $(if $(ACCEL),--accel $(ACCEL)) -- $(QEMU_ARGS)

.PHONY: run-tcg
run-tcg: disk ## Same as run, with TCG instead of HVF
	scripts/run-qemu.sh --disk $(DISK_IMG) --accel tcg -- $(QEMU_ARGS)

.PHONY: run-smp
run-smp: disk ## Boot with N vCPUs (make run-smp N=8)
	scripts/run-qemu.sh --disk $(DISK_IMG) --smp $(N) $(if $(ACCEL),--accel $(ACCEL)) -- $(QEMU_ARGS)

.PHONY: debug
debug: disk ## Boot QEMU halted with a gdb stub (-s -S)
	scripts/run-qemu.sh --disk $(DISK_IMG) --gdb $(if $(ACCEL),--accel $(ACCEL)) -- $(QEMU_ARGS)

.PHONY: disk
disk: raw ## The VM's only disk (single-disk model, S1): created from the raw image, or its ESP updated in place (data kept)
	@if [[ -e $(DISK_IMG) ]]; then \
	 scripts/mkiso.sh --kernel $(KERNEL_ELF) --out $(BUILD_DIR)/.disk-tmp.iso --esp-out $(BUILD_DIR)/.disk-esp.img >/dev/null && \
	 dd if=$(BUILD_DIR)/.disk-esp.img of=$(DISK_IMG) bs=1048576 seek=1 conv=notrunc status=none && \
	 rm -f $(BUILD_DIR)/.disk-tmp.iso $(BUILD_DIR)/.disk-esp.img && \
	 echo "$(DISK_IMG): kernel updated, data partition kept"; \
	 else cp $(RAW) $(DISK_IMG) && truncate -s $(DATA_SIZE) $(DISK_IMG) && \
	 echo "created $(DATA_SIZE) $(DISK_IMG) (the first boot creates the data partition)"; fi

.PHONY: fmt
fmt: ## Format all Rust code
	$(CARGO) fmt --all
	cd fuzz && $(CARGO) fmt

.PHONY: check
check: certs ## fmt --check, typos, clippy -D warnings (host + bare metal), host tests
	$(CARGO) fmt --all --check
	@if command -v typos >/dev/null; then typos; else echo "check: typos not installed, skipped (CI runs it)"; fi
	cd fuzz && $(CARGO) fmt --check
	scripts/check-arch-leaks.sh
	scripts/check-no-ifma.sh --self-test
	@if command -v cargo-vet >/dev/null; then $(CARGO) vet --locked; else echo "check: cargo-vet not installed, skipped (CI runs it)"; fi
	$(CARGO) clippy $(CARGO_FLAGS) --workspace --all-targets -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) -p urmqtt-kernel --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) --features selftest -p urmqtt-kernel --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) -p urmqtt-dbworker --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) --features selftest -p urmqtt-dbworker --target $(TARGET) -- -D warnings
	$(MAKE) --no-print-directory check-x86
	$(CARGO) test $(CARGO_FLAGS) --workspace
	python3 -I scripts/test-mirror-releases.py
	scripts/test-check-release-key.sh
	python3 -I scripts/check-release-workflow.py
	scripts/test-release-pipeline.sh
	scripts/test-pki.sh
	python3 -I scripts/test-caddy-apply.py
	python3 -I deploy/demo-bridge/test_bridge.py
	python3 -I tools/builder/site/test_demo_site.py
	@if command -v node >/dev/null && rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$$'; then \
	 $(MAKE) --no-print-directory builder-test; \
	 else echo "check: node or the wasm32 target (rustup target add wasm32-unknown-unknown) missing, the builder tests are skipped (CI runs them)"; fi

# The web builder (C1e, C1g, ADR-225..228): the WebAssembly module and the page in
# build/builder/, and its tests. `make builder` needs the wasm32 target and node.
.PHONY: builder
builder: ## The web builder (WebAssembly module and page) in build/builder/
	tools/builder/build.sh

.PHONY: demo-page
demo-page: ## The "Try urMQTT live" page (D1b) in build/demo/ (with the certificate download if scripts/demo-certs.sh ran)
	node tools/builder/demo/bundle.mjs

.PHONY: builder-emulator
builder-emulator: ## The web builder with the emulator of "Try in the emulator" (downloads and patches qemu-wasm, GPL-2.0; see tools/builder/emulator/SOURCE.txt)
	tools/builder/build.sh --emulator

.PHONY: builder-test
builder-test: ## The builder's tests: the module against the command line tool, the form logic, the page in a headless browser
	$(CARGO) build $(CARGO_FLAGS) -p urmqtt-config-tool
	tools/builder/build.sh
	node --test tools/builder/test/*.test.mjs

.PHONY: check-x86
check-x86: ## clippy -D warnings for the x86_64 kernel (X1)
	$(MAKE) --no-print-directory ARCH=x86_64 clippy-kernel

.PHONY: clippy-kernel
clippy-kernel:
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) -p urmqtt-kernel --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) --features virtio-all -p urmqtt-kernel --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) --no-default-features -p urmqtt-kernel --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) --features selftest -p urmqtt-kernel --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) -p urmqtt-dbworker --target $(TARGET) -- -D warnings
	$(CARGO) clippy $(CARGO_FLAGS) $(KERNEL_FLAGS) --features selftest -p urmqtt-dbworker --target $(TARGET) -- -D warnings

.PHONY: conformance interop
conformance: build certs ## tlsfuzzer TLS 1.3 conformance probes against a dev VM (H2)
	scripts/conformance.sh

interop: build certs ## Interop matrix: OpenSSL, wolfSSL, mbedTLS clients against a dev VM (H2)
	scripts/interop.sh

.PHONY: ct
ct: ## Constant-time (dudect-style) timing tests, release build (H2)
	$(CARGO) test $(CARGO_FLAGS) --release -p urmqtt-tls --test constant_time -- --ignored --test-threads=1 --nocapture

# Verification tooling (H5): docs/VERIFICATION.md says what each one covers.
ACL_FUZZ_SECS ?= 600

.PHONY: miri
miri: ## Miri on the host crates (scripts/miri.sh [crate...])
	scripts/miri.sh

.PHONY: kani
kani: ## Kani proofs: parsers and timer wheel (cargo install --locked kani-verifier)
	scripts/kani.sh

.PHONY: sanitize
sanitize: ## ASan (Rust and C) and trapping UBSan (C) host test runs, incl. SQLite and the VFS
	scripts/sanitize.sh

.PHONY: acl-fuzz
acl-fuzz: ## Stateful ACL fuzzer for ACL_FUZZ_SECS seconds (default 600)
	ACL_FUZZ_SECS=$(ACL_FUZZ_SECS) $(CARGO) test $(CARGO_FLAGS) --release -p urmqtt-broker --test acl_model -- --nocapture

.PHONY: coverage
coverage: ## Line coverage of the fuzz targets over corpus and seeds (scripts/fuzz-coverage.sh)
	scripts/fuzz-coverage.sh

# The RustCrypto backends the kernel uses (X0b), so the differential fuzz
# targets compare them, not the portable code. RUSTFLAGS replaces the flags of
# .cargo/config.toml, so the dalek backend of x86_64 is repeated here
# (RUSTSEC-2026-0620, ADR-396; it is the default on every other host).
FUZZ_RUSTFLAGS := --cfg aes_armv8 --cfg polyval_armv8 --cfg chacha20_force_neon --cfg curve25519_dalek_backend=\"serial\"

.PHONY: fuzz
fuzz: ## Run fuzz target T for FUZZ_TIME seconds (default 600)
	@command -v cargo-fuzz >/dev/null || { echo "install cargo-fuzz: cargo install cargo-fuzz --locked" >&2; exit 1; }
	@mkdir -p fuzz/corpus/$(T)
	RUSTFLAGS="$(FUZZ_RUSTFLAGS)" $(CARGO) fuzz run $(T) fuzz/corpus/$(T) $(wildcard fuzz/seeds/$(T)) -- -max_total_time=$(FUZZ_TIME)

.PHONY: smoke
smoke: ## Boot headless (HVF+TCG on macOS, TCG elsewhere) and check the serial log
	@$(MAKE) --no-print-directory build ENV=dev
	scripts/smoke.sh $(if $(ACCELS),--accels "$(ACCELS)")

.PHONY: loadtest
loadtest: certs ## Host-side load generator, e.g. ARGS="handshake --port 18883 --threads 32 --duration 10"
	$(CARGO) run $(CARGO_FLAGS) --release -p urmqtt-loadgen -- $(ARGS)

.PHONY: bench
bench: build certs ## Multicore benchmarks (in-guest dp-bench + network handshakes), table to stdout; BENCH_ARGS=--relaxed lifts the handshake limits (dev only)
	scripts/bench.sh $(BENCH_ARGS)

.PHONY: bench-iso
bench-iso: ## BENCHMARK universal ISO with relaxed handshake limits (deploy/bench), e.g. BENCH_ISO_ARGS='--static 10.0.0.5/24 10.0.0.1'. Never for devices.
	scripts/mkbench.sh $(BENCH_ISO_ARGS)

RAW := $(BUILD_DIR)/urmqtt-$(ENV)-$(VERSION).img

.PHONY: raw
raw: build ## Build a raw GPT disk image (EFI system partition) for KVM/Proxmox/cloud disks
	@mkdir -p $(BUILD_DIR)
	scripts/mkiso.sh --kernel $(KERNEL_ELF) --out $(BUILD_DIR)/.raw-tmp.iso --esp-out $(BUILD_DIR)/.esp.img >/dev/null
	scripts/mkraw.py $(BUILD_DIR)/.esp.img $(RAW)
	@rm -f $(BUILD_DIR)/.raw-tmp.iso $(BUILD_DIR)/.esp.img

# ENV=release is what the Release workflow publishes: urmqtt-<version>.elf (the aarch64
# release kernel), .iso (the universal ISO with the empty configuration: the same bytes
# as the template), .img (its raw disk image), the template ISO, the SBOM, SHA256SUMS.
# No certificate is in any of them. Any other ENV is an operator's own configured image
# from deploy/<ENV>/ (urmqtt-<env>-<version>.*, aarch64; docs/DEPLOY.md), never a release.
.PHONY: dist
ifeq ($(ENV),release)
dist: release-images
	@rm -rf $(BUILD_DIR)/dist && mkdir -p $(BUILD_DIR)/dist
	cp target/aarch64-unknown-none/release/urmqtt $(BUILD_DIR)/dist/urmqtt-$(VERSION).elf
	cp $(TEMPLATE_ISO) $(BUILD_DIR)/dist/urmqtt-$(VERSION).iso
	cp $(RELEASE_RAW) $(BUILD_DIR)/dist/urmqtt-$(VERSION).img
	cp $(TEMPLATE_ISO) $(BUILD_DIR)/dist/
	scripts/sbom.py --strict --version $(VERSION) --out $(BUILD_DIR)/dist/urmqtt-$(VERSION).cdx.json
	cd $(BUILD_DIR)/dist && shasum -a 256 * > SHA256SUMS && cat SHA256SUMS
else
dist: iso raw ## ENV=release: the release assets (release kernel, ISO, raw image, template, SBOM) and SHA256SUMS in build/dist/; other ENV: your configured image
	@rm -rf $(BUILD_DIR)/dist && mkdir -p $(BUILD_DIR)/dist
	cp $(KERNEL_ELF) $(BUILD_DIR)/dist/urmqtt-$(ENV)-$(VERSION).elf
	cp $(ISO) $(RAW) $(BUILD_DIR)/dist/
	$(MAKE) --no-print-directory template
	cp $(TEMPLATE_ISO) $(BUILD_DIR)/dist/
	scripts/sbom.py --strict --version $(VERSION) --out $(BUILD_DIR)/dist/urmqtt-$(ENV)-$(VERSION).cdx.json
	cd $(BUILD_DIR)/dist && shasum -a 256 * > SHA256SUMS && cat SHA256SUMS
endif

.PHONY: dist-universal
dist-universal: universal ## Both ELFs, the universal ISO and raw image, SHA256SUMS in build/dist-universal/
	@rm -rf $(BUILD_DIR)/dist-universal && mkdir -p $(BUILD_DIR)/dist-universal
	cp target/aarch64-unknown-none/release/urmqtt $(BUILD_DIR)/dist-universal/urmqtt-$(ENV)-$(VERSION)-aarch64.elf
	cp target/x86_64-urmqtt-none/release/urmqtt $(BUILD_DIR)/dist-universal/urmqtt-$(ENV)-$(VERSION)-x86_64.elf
	cp $(UNIVERSAL_ISO) $(UNIVERSAL_RAW) $(BUILD_DIR)/dist-universal/
	$(MAKE) --no-print-directory template
	cp $(TEMPLATE_ISO) $(BUILD_DIR)/dist-universal/
	scripts/sbom.py --strict --version $(VERSION) --out $(BUILD_DIR)/dist-universal/urmqtt-$(ENV)-$(VERSION).cdx.json
	cd $(BUILD_DIR)/dist-universal && shasum -a 256 * > SHA256SUMS && cat SHA256SUMS

# A release dist (make dist ENV=release) is signed with the project's release key only:
# scripts/check-release-key.sh refuses the placeholder minisign.pub, the trusted comment is
# "urMQTT <version> release <commit>" (what the workflow writes), and the signature must
# verify with minisign.pub. An operator's own dist is signed with whatever key they pass.
.PHONY: sign
sign: ## Sign build/dist/SHA256SUMS with minisign (MINISIGN_KEY=path to the secret key)
	@test -s $(BUILD_DIR)/dist/SHA256SUMS || { echo "make sign: run make dist first" >&2; exit 1; }
	@command -v minisign >/dev/null || { echo "make sign: install minisign" >&2; exit 1; }
	@release=0; \
	for t in $(BUILD_DIR)/dist/urmqtt-template-*-universal.iso; do \
		v=$${t##*/urmqtt-template-}; v=$${v%-universal.iso}; \
		if [[ -e $(BUILD_DIR)/dist/urmqtt-$$v.elf ]] && cmp -s "$$t" $(BUILD_DIR)/dist/urmqtt-$$v.iso; then release=1; break; fi; \
	done; \
	if ((release)); then \
		scripts/check-release-key.sh || { echo "make sign: refusing to sign a release" >&2; exit 1; }; \
		comment="urMQTT $$v release $$(git rev-parse HEAD)"; \
	else \
		comment="urMQTT $$(cd $(BUILD_DIR)/dist && ls *.elf | sed 's/^urmqtt-//; s/\.elf$$//') $$(git rev-parse HEAD)"; \
	fi; \
	minisign -S -s "$(or $(MINISIGN_KEY),$(HOME)/.minisign/minisign.key)" -m $(BUILD_DIR)/dist/SHA256SUMS -t "$$comment"; \
	if ((release)); then \
		minisign -Vm $(BUILD_DIR)/dist/SHA256SUMS -p minisign.pub >/dev/null \
			|| { rm -f $(BUILD_DIR)/dist/SHA256SUMS.minisig; echo "make sign: the signature does not verify with minisign.pub: that secret key is not the release key" >&2; exit 1; }; \
	fi
	@echo "verify: minisign -Vm SHA256SUMS -p minisign.pub && shasum -a 256 -c SHA256SUMS"

.PHONY: repro
repro: ## Build HEAD twice in separate worktrees and compare ELF and ISO (ENV=prod by default; ENV=release: the release assets)
	scripts/repro.sh $(if $(filter command line,$(origin ENV)),$(ENV),prod)

.PHONY: pki-test
pki-test: ## Host test of scripts/pki.sh (production PKI): issue, revoke, check, pack into the release images if built
	scripts/test-pki.sh

.PHONY: audit
audit: ## Regenerate the TCB and unsafe inventory (docs/audit/, referenced by docs/AUDIT.md)
	scripts/audit-inventory.py

.PHONY: sbom
sbom: ## CycloneDX SBOM (Rust crates, SQLite, Limine, nistz256, patched crates) to build/urmqtt-VERSION.cdx.json; needs cargo fetch once, then works offline
	scripts/sbom.py --version $(VERSION) --out $(BUILD_DIR)/urmqtt-$(VERSION).cdx.json

.PHONY: supply-chain
supply-chain: ## cargo-vet, cargo-deny (advisories, bans, licenses, sources) and the SBOM check; the deny database is fetched
	$(CARGO) vet --locked
	scripts/vet-exemptions.py --check
	@v=$$($(CARGO) deny --version | awk '{print $$2}'); case "$$v" in \
	 0.2[1-9].*|0.[3-9]*|[1-9]*) ;; \
	 *) echo "supply-chain: cargo-deny $$v is too old: deny.toml gives its ignore entry an expiry date, which needs 0.21 or later (CI runs 0.22.0; cargo install cargo-deny --locked)" >&2; exit 1 ;; \
	 esac
	$(CARGO) deny check advisories bans licenses sources
	$(CARGO) deny --manifest-path fuzz/Cargo.toml check advisories
	scripts/sbom.py --check

.PHONY: clean
clean: ## Remove build outputs (keeps certificates and data.img)
	$(CARGO) clean
	rm -rf $(BUILD_DIR)/dist $(BUILD_DIR)/smoke $(BUILD_DIR)/*.iso fuzz/target
