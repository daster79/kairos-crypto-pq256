#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Cryptography Contributors
#
# Full reproducible cross-platform (macOS + Linux) verification & benchmark harness
# for kairos-crypto-pq256 across all 8 language/assembly targets:
#   1. Clean-room MIT open-source license & IP hygiene audit
#   2. Go 1.24+ stdlib-only vet, -race unit/adversarial/vector tests, and benchmarks
#   3. ISO C11 ARMv8-A FEAT_SHA256 HW SHA-256 + portable -DKAIROS_DISABLE_HW scalar fallback
#   4. Hand-written native Assembly (ARM64 FEAT_SHA256 / x86_64 SHA-NI with CPUID guard)
#   5. ISO C++20 1,000,000-leaf RFC 6962 Merkle engine (-O3, ASan/UBSan, scalar fallback)
#   6. Zero-dependency Rust (rustc --test -D warnings & rustc -O -D warnings)
#   7. Zero-dependency Java 21 (javac --release 21 -Xlint:all -Werror)
#   8. Zero-dependency Node.js 20+ / TypeScript (node --test, TS native smoke, npm pack)
#   9. Zero-dependency Python 3 (stdlib unittest suite)
#  10. 7-Way Cross-Language RFC 6962 Root Parity (JSON == Go == C++20 == Rust == Java 21 == Node/TS == Python 3)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PYTHONDONTWRITEBYTECODE=1

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"

HW_CFLAGS=()
if [[ "$OS_NAME" == "Linux" && ( "$ARCH_NAME" == "aarch64" || "$ARCH_NAME" == "arm64" ) ]]; then
    HW_CFLAGS=(-march=armv8-a+sha2)
fi

# Resolve JDK 21 (prefer PATH, then JAVA_HOME, then standard macOS Homebrew OpenJDK 21 locations)
JAVAC_BIN=""
JAVA_BIN=""
if command -v javac >/dev/null 2>&1 && javac -version >/dev/null 2>&1; then
    JAVAC_BIN="$(command -v javac)"
    JAVA_BIN="$(command -v java)"
else
    for cand in \
        "${JAVA_HOME:-}/bin" \
        "/opt/homebrew/opt/openjdk@21/bin" \
        "/usr/local/opt/openjdk@21/bin" \
        "/opt/homebrew/opt/openjdk/bin"
    do
        if [[ -x "${cand}/javac" && -x "${cand}/java" ]]; then
            JAVAC_BIN="${cand}/javac"
            JAVA_BIN="${cand}/java"
            break
        fi
    done
fi
if [[ -z "$JAVAC_BIN" || -z "$JAVA_BIN" ]]; then
    echo "ERROR: Java 21 JDK (javac/java) not found in PATH or standard OpenJDK 21 locations." >&2
    exit 1
fi

BUILD_DIR="$(mktemp -d)"

cleanup() {
    rm -rf \
        "$BUILD_DIR" \
        c11-hw-sha256/kairos_sha256_bench \
        c11-hw-sha256/kairos_sha256_bench_scalar \
        c11-hw-sha256/*.dSYM \
        cpp20-merkle/kairos_merkle_1m \
        cpp20-merkle/kairos_merkle_1m_asan \
        cpp20-merkle/kairos_merkle_1m_scalar \
        cpp20-merkle/*.dSYM \
        asm/test_asm \
        asm/*.o \
        asm/*.dSYM \
        rust/kairos_crypto_pq256 \
        rust/kairos_crypto_pq256_test \
        rust/*.dSYM \
        java/*.class \
        python/__pycache__
}
trap cleanup EXIT

echo "Host: ${OS_NAME} ${ARCH_NAME} | C/C++ HW flags: ${HW_CFLAGS[*]:-(compiler default)}"
echo ""

echo "========================================================================"
echo " [1/10] Clean-Room MIT Open-Source Hygiene & License Verification"
echo "========================================================================"
test -f LICENSE && grep -q "MIT License" LICENSE
test -f js-npm/LICENSE && grep -q "MIT License" js-npm/LICENSE
FORBIDDEN_PATTERNS=(
    'Apache-2\.0'
    'Apache License'
    'LicenseRef-'
    'BEGIN .*PRIVATE KEY'
    '/Users/'
    '/home/'
)
if [[ -n "${KAIROS_EXTRA_FORBIDDEN_FILE:-}" ]]; then
    if [[ ! -f "$KAIROS_EXTRA_FORBIDDEN_FILE" ]]; then
        echo "ERROR: KAIROS_EXTRA_FORBIDDEN_FILE not found: $KAIROS_EXTRA_FORBIDDEN_FILE" >&2
        exit 1
    fi
    while IFS= read -r extra_pat || [[ -n "$extra_pat" ]]; do
        [[ -z "$extra_pat" || "$extra_pat" == \#* ]] && continue
        FORBIDDEN_PATTERNS+=("$extra_pat")
    done < "$KAIROS_EXTRA_FORBIDDEN_FILE"
fi
for pat in "${FORBIDDEN_PATTERNS[@]}"; do
    if grep -RInEi --exclude-dir=.git --exclude='verify_all.sh' -- "$pat" .; then
        echo "ERROR: Forbidden hygiene or legacy-license pattern matched: $pat" >&2
        exit 1
    fi
done
echo "PASS: Clean-room MIT hygiene check (0 secret leaks, 0 local paths, 0 legacy license tags)."

echo ""
echo "========================================================================"
echo " [2/10] Go 1.24+ Stdlib-Only Test (-race), Vector Parity & Benchmarks"
echo "========================================================================"
GO_TEST_LOG="$BUILD_DIR/go_test.log"
(
    cd go
    go vet ./...
    go test -v -race -count=1 ./... | tee "$GO_TEST_LOG"
    echo ""
    echo "--- Go Cryptographic Benchmarks (-bench=. -benchmem -count=1) ---"
    go test -run='^$' -bench=. -benchmem -count=1 ./...
)
GO_VEC100="$(sed -n 's/.*vector100_root_hex=\([0-9a-f]\{64\}\).*/\1/p' "$GO_TEST_LOG" | tail -n 1)"

echo ""
echo "========================================================================"
echo " [3/10] ISO C11 Hardware-Accelerated SHA-256 (HW + Portable Scalar Fallback)"
echo "========================================================================"
cc -std=c11 -O3 ${HW_CFLAGS[@]+"${HW_CFLAGS[@]}"} -Wall -Wextra -Werror -pthread \
    c11-hw-sha256/kairos_sha256_bench.c \
    -o "$BUILD_DIR/kairos_sha256_bench"
echo "--- C11 Native Build ---"
C11_HW_OUT="$("$BUILD_DIR/kairos_sha256_bench")"
echo "$C11_HW_OUT"

cc -std=c11 -O3 -Wall -Wextra -Werror -pthread -DKAIROS_DISABLE_HW \
    c11-hw-sha256/kairos_sha256_bench.c \
    -o "$BUILD_DIR/kairos_sha256_bench_scalar"
echo "--- C11 Portable Scalar Fallback (-DKAIROS_DISABLE_HW) ---"
C11_SCALAR_OUT="$("$BUILD_DIR/kairos_sha256_bench_scalar")"
echo "$C11_SCALAR_OUT"

HW_TAG="$(printf '%s\n' "$C11_HW_OUT" | sed -n 's/.*"sha256_tag":"\([^"]*\)".*/\1/p')"
SC_TAG="$(printf '%s\n' "$C11_SCALAR_OUT" | sed -n 's/.*"sha256_tag":"\([^"]*\)".*/\1/p')"
if [[ -z "$HW_TAG" || "$HW_TAG" != "$SC_TAG" ]]; then
    echo "ERROR: C11 HW vs Scalar digest tag mismatch: hw=$HW_TAG scalar=$SC_TAG" >&2
    exit 1
fi
echo "PASS: C11 HW and Scalar fallback produced identical SHA-256 tag ($HW_TAG)."

echo ""
echo "========================================================================"
echo " [4/10] Hand-Written Assembly SHA-256 (ARM64 FEAT_SHA256 & x86_64 SHA-NI)"
echo "========================================================================"
if [[ "$ARCH_NAME" == "arm64" || "$ARCH_NAME" == "aarch64" ]]; then
    cc -std=c11 -O3 ${HW_CFLAGS[@]+"${HW_CFLAGS[@]}"} -Wall -Wextra -Werror \
        asm/test_asm.c asm/kairos_sha256_arm64.S \
        -o "$BUILD_DIR/test_asm_arm64"
    ASM_OUT="$("$BUILD_DIR/test_asm_arm64")"
    echo "$ASM_OUT"
    if [[ "$OS_NAME" == "Darwin" ]]; then
        cc -arch x86_64 -c asm/kairos_sha256_x86_64.S -o "$BUILD_DIR/kairos_sha256_x86_64.o"
        echo "PASS: Cross-assembled asm/kairos_sha256_x86_64.S (x86_64 SHA-NI Mach-O)."
    fi
elif [[ "$ARCH_NAME" == "x86_64" || "$ARCH_NAME" == "amd64" ]]; then
    cc -std=c11 -O3 -Wall -Wextra -Werror \
        asm/test_asm.c asm/kairos_sha256_x86_64.S \
        -o "$BUILD_DIR/test_asm_x86_64"
    ASM_OUT="$("$BUILD_DIR/test_asm_x86_64")"
    echo "$ASM_OUT"
else
    cc -std=c11 -O3 -Wall -Wextra -Werror \
        asm/test_asm.c \
        -o "$BUILD_DIR/test_asm_generic"
    ASM_OUT="$("$BUILD_DIR/test_asm_generic")"
    echo "$ASM_OUT"
fi

echo ""
echo "========================================================================"
echo " [5/10] ISO C++20 1,000,000-Leaf RFC 6962 Merkle Engine (-O3, ASan/UBSan, Scalar)"
echo "========================================================================"
c++ -std=c++20 -O3 ${HW_CFLAGS[@]+"${HW_CFLAGS[@]}"} -Wall -Wextra -Werror -pthread \
    cpp20-merkle/kairos_merkle_1m.cpp \
    -o "$BUILD_DIR/kairos_merkle_1m"
echo "--- C++20 Full 1,000,000-Leaf Benchmark (-O3) ---"
CPP_1M_OUT="$("$BUILD_DIR/kairos_merkle_1m")"
echo "$CPP_1M_OUT"

echo "--- C++20 AddressSanitizer + UndefinedBehaviorSanitizer Verification ---"
c++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    ${HW_CFLAGS[@]+"${HW_CFLAGS[@]}"} -Wall -Wextra -Werror -pthread \
    cpp20-merkle/kairos_merkle_1m.cpp \
    -o "$BUILD_DIR/kairos_merkle_1m_asan"
"$BUILD_DIR/kairos_merkle_1m_asan" --leaves=10000 --inclusion=1000 --consistency=200 --tamper=1000
CPP_EDGE_OUT="$("$BUILD_DIR/kairos_merkle_1m_asan" --leaves=100 --inclusion=2 --consistency=2 --tamper=0)"
node -e 'const d = JSON.parse(process.argv[1]); if (d.inclusion_proofs_verified !== 2 || d.consistency_proofs_verified !== 2 || d.tamper_trials !== 0 || !Number.isFinite(d.tamper_rejection_pct)) process.exit(1);' "$CPP_EDGE_OUT"
CPP_ZERO_OUT="$("$BUILD_DIR/kairos_merkle_1m_asan" --leaves=100 --inclusion=0 --consistency=0 --tamper=10)"
node -e 'const d = JSON.parse(process.argv[1]); if (d.inclusion_proofs_verified !== 0 || d.consistency_proofs_verified !== 0 || d.tamper_rejected !== 10) process.exit(1);' "$CPP_ZERO_OUT"

echo "--- C++20 Portable Scalar Fallback (-DKAIROS_DISABLE_HW) ---"
c++ -std=c++20 -O3 -Wall -Wextra -Werror -pthread -DKAIROS_DISABLE_HW \
    cpp20-merkle/kairos_merkle_1m.cpp \
    -o "$BUILD_DIR/kairos_merkle_1m_scalar"
"$BUILD_DIR/kairos_merkle_1m_scalar" --leaves=10000 --inclusion=1000 --consistency=200 --tamper=1000

echo ""
echo "========================================================================"
echo " [6/10] Zero-Dependency Rust (rustc --test -D warnings & rustc -O -D warnings)"
echo "========================================================================"
rustc --test -D warnings rust/kairos_crypto_pq256.rs -o "$BUILD_DIR/kairos_rs_test"
"$BUILD_DIR/kairos_rs_test"
rustc -O -D warnings rust/kairos_crypto_pq256.rs -o "$BUILD_DIR/kairos_rs"
RUST_OUT="$("$BUILD_DIR/kairos_rs" vectors/crypto_test_vectors.json)"
echo "$RUST_OUT"

echo ""
echo "========================================================================"
echo " [7/10] Zero-Dependency Java 21 (javac --release 21 -Xlint:all -Werror)"
echo "========================================================================"
mkdir -p "$BUILD_DIR/java_classes"
"$JAVAC_BIN" --release 21 -Xlint:all -Werror -d "$BUILD_DIR/java_classes" java/KairosCryptoPQ256.java
JAVA_OUT="$("$JAVA_BIN" -cp "$BUILD_DIR/java_classes" KairosCryptoPQ256 vectors/crypto_test_vectors.json)"
echo "$JAVA_OUT"

echo ""
echo "========================================================================"
echo " [8/10] Node.js 20+ / TypeScript Zero-Dependency Package (js-npm/)"
echo "========================================================================"
(
    cd js-npm
    node --test test/*.test.mjs
    npm pack --dry-run --cache "$BUILD_DIR/npm-cache" >/dev/null
    echo "PASS: js-npm package tarball dry-run verified clean."
)
if NODE_TS_OUT="$(node js-npm/test/typescript_smoke.ts 2>/dev/null)"; then
    echo "$NODE_TS_OUT"
else
    NODE_TS_OUT="$(node --experimental-strip-types js-npm/test/typescript_smoke.ts)"
    echo "$NODE_TS_OUT"
fi

echo ""
echo "========================================================================"
echo " [9/10] Zero-Dependency Python 3 (stdlib unittest suite)"
echo "========================================================================"
python3 -m unittest discover -s python -p 'test_*.py' -v
PY_OUT="$(python3 python/kairos_crypto_pq256.py)"
echo "$PY_OUT"

echo ""
echo "========================================================================"
echo " [10/10] 7-Way Cross-Language RFC 6962 Root Parity"
echo "         (JSON == Go == C++20 == Rust == Java 21 == Node/TS == Python 3)"
echo "========================================================================"
JSON_VEC100="$(grep -E '"100":' vectors/crypto_test_vectors.json | sed -n 's/.*"100":[[:space:]]*"\([^"]*\)".*/\1/p')"
CPP_VEC100="$(printf '%s\n' "$CPP_1M_OUT" | sed -n 's/.*"vector100_root_hex":"\([^"]*\)".*/\1/p')"
RUST_VEC100="$(printf '%s\n' "$RUST_OUT" | sed -n 's/.*"vector100_root_hex":"\([^"]*\)".*/\1/p')"
JAVA_VEC100="$(printf '%s\n' "$JAVA_OUT" | sed -n 's/.*"vector100_root_hex":"\([^"]*\)".*/\1/p')"
NODE_VEC100="$(printf '%s\n' "$NODE_TS_OUT" | sed -n 's/.*"vector100_root_hex":"\([^"]*\)".*/\1/p')"
PY_VEC100="$(printf '%s\n' "$PY_OUT" | sed -n 's/.*"vector100_root_hex":[[:space:]]*"\([^"]*\)".*/\1/p')"

check_parity() {
    local name="$1"
    local got="$2"
    if [[ -z "$got" || "$got" != "$JSON_VEC100" ]]; then
        echo "ERROR: Cross-language RFC 6962 root(100) mismatch for ${name}: got=${got:-<empty>} json=${JSON_VEC100}" >&2
        exit 1
    fi
}

if [[ -z "$JSON_VEC100" ]]; then
    echo "ERROR: Failed to parse expected root(100) from vectors/crypto_test_vectors.json" >&2
    exit 1
fi
check_parity "Go"      "$GO_VEC100"
check_parity "C++20"   "$CPP_VEC100"
check_parity "Rust"    "$RUST_VEC100"
check_parity "Java 21" "$JAVA_VEC100"
check_parity "Node/TS" "$NODE_VEC100"
check_parity "Python3" "$PY_VEC100"

echo "  JSON    : $JSON_VEC100"
echo "  Go      : $GO_VEC100"
echo "  C++20   : $CPP_VEC100"
echo "  Rust    : $RUST_VEC100"
echo "  Java 21 : $JAVA_VEC100"
echo "  Node/TS : $NODE_VEC100"
echo "  Python 3: $PY_VEC100"
echo "PASS: Exact 256-bit 7-way cross-language RFC 6962 parity confirmed."
echo ""
echo "ALL 10 VERIFICATION GATES PASSED (100%)."
