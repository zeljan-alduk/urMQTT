#!/usr/bin/env bash
# Fails if an x86_64 ELF contains an AVX-512 IFMA instruction (vpmadd52luq,
# vpmadd52huq).
#
# Why (RUSTSEC-2026-0620, ADR-396): the AVX-512 IFMA scalar multiplication of
# curve25519-dalek 4 computes wrong results for some points. The kernel is
# built with that crate's serial backend (.cargo/config.toml), so no IFMA
# instruction may be in an image: nothing else in the kernel uses them, and
# the kernel keeps no AVX state (ADR-042). `make build ARCH=x86_64` runs this
# on the kernel it built; an image built without the flag fails here.
#
#   scripts/check-no-ifma.sh ELF...        exit 1 if one of them has IFMA code
#   scripts/check-no-ifma.sh --self-test   prove the check fires (needs clang)
#
# Needs llvm-objdump: the pinned toolchain's `llvm-tools` component
# (rust-toolchain.toml), or one on PATH.
set -euo pipefail

HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
OBJDUMP="$(rustc --print sysroot 2>/dev/null)/lib/rustlib/$HOST/bin/llvm-objdump"
[[ -x "$OBJDUMP" ]] || OBJDUMP="$(command -v llvm-objdump || true)"
[[ -n "$OBJDUMP" && -x "$OBJDUMP" ]] || {
    echo "check-no-ifma: no llvm-objdump (rustup component add llvm-tools)" >&2
    exit 2
}

# Prints the number of IFMA instructions in $1; fails if $1 is not an x86_64
# ELF or if nothing could be disassembled (a check that reads nothing must
# not pass).
count_ifma() {
    local elf="$1" dis total
    "$OBJDUMP" --file-headers "$elf" | grep -q 'architecture: x86_64' || {
        echo "check-no-ifma: $elf is not an x86_64 object" >&2
        return 2
    }
    dis="$(mktemp)"
    "$OBJDUMP" -d --no-show-raw-insn "$elf" > "$dis"
    total="$(grep -cE '^ *[0-9a-f]+:' "$dis" || true)"
    if [[ "$total" -eq 0 ]]; then
        rm -f "$dis"
        echo "check-no-ifma: $elf: no instruction disassembled" >&2
        return 2
    fi
    grep -cE '\bvpmadd52[lh]uq\b' "$dis" || true
    rm -f "$dis"
}

check() {
    local elf="$1" n
    # Explicit: `set -e` does not apply inside a function called under `||`.
    n="$(count_ifma "$elf")" || return 2
    [[ "$n" =~ ^[0-9]+$ ]] || return 2
    if [[ "$n" -ne 0 ]]; then
        echo "check-no-ifma: $elf has $n AVX-512 IFMA instructions: it was built without" >&2
        echo "  --cfg curve25519_dalek_backend=\"serial\" (.cargo/config.toml; RUSTSEC-2026-0620, ADR-396)" >&2
        return 1
    fi
    echo "check-no-ifma: $elf: no AVX-512 IFMA instruction"
}

self_test() {
    local cc="${URMQTT_CLANG:-clang}" dir rc=0
    command -v "$cc" >/dev/null || { echo "check-no-ifma: --self-test needs clang" >&2; exit 2; }
    dir="$(mktemp -d)"
    printf '.text\nf:\n\tvpmadd52luq %%zmm2, %%zmm1, %%zmm0\n\tvpmadd52huq %%ymm2, %%ymm1, %%ymm0\n\tret\n' > "$dir/ifma.s"
    printf '.text\nf:\n\tvpaddq %%zmm2, %%zmm1, %%zmm0\n\tret\n' > "$dir/plain.s"
    "$cc" --target=x86_64-unknown-none-elf -c "$dir/ifma.s" -o "$dir/ifma.o"
    "$cc" --target=x86_64-unknown-none-elf -c "$dir/plain.s" -o "$dir/plain.o"
    "$cc" --target=aarch64-unknown-none-elf -c -x assembler /dev/null -o "$dir/arm.o"
    if check "$dir/ifma.o" >/dev/null 2>&1; then
        echo "check-no-ifma: self-test FAILED: two IFMA instructions were not found" >&2
        rc=1
    fi
    [[ "$(count_ifma "$dir/ifma.o")" == 2 ]] || { echo "check-no-ifma: self-test FAILED: count is not 2" >&2; rc=1; }
    check "$dir/plain.o" >/dev/null || { echo "check-no-ifma: self-test FAILED: an object without IFMA was refused" >&2; rc=1; }
    if check "$dir/arm.o" >/dev/null 2>&1; then
        echo "check-no-ifma: self-test FAILED: an object of another architecture passed" >&2
        rc=1
    fi
    rm -rf "$dir"
    [[ "$rc" -eq 0 ]] && echo "check-no-ifma: self-test ok"
    return "$rc"
}

[[ $# -gt 0 ]] || { echo "usage: $0 ELF... | --self-test" >&2; exit 2; }
if [[ "$1" == "--self-test" ]]; then
    self_test
    exit $?
fi
rc=0
for elf in "$@"; do
    check "$elf" || rc=$?
done
exit "$rc"
