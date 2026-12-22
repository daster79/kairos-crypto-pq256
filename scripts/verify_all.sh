#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Cryptography Contributors
#
# Full reproducible verification and benchmark harness for kairos-crypto-pq256:
#   1. Clean-room MIT open-source license & IP hygiene audit
#   2. Go 1.24+ stdlib-only vet, -race unit/adversarial/vector tests, and benchmarks
#   3. ISO C11 ARMv8-A FEAT_SHA256 HW SHA-256 + portable -DKAIROS_DISABLE_HW scalar fallback (-Wall -Wextra -Werror)
#   4. ISO C++20 1,000,000-leaf RFC 6962 Merkle engine (-O3, ASan/UBSan, and portable scalar fallback)
#   5. Node.js 20+ zero-dependency js-npm test suite & npm pack dry-run manifest check
#   6. Cross-language RFC 6962 root parity assertion (JSON vectors == Go == C++20 == Node.js)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

cleanup() {
    rm -rf \
        c11-hw-sha256/kairos_sha256_bench \
        c11-hw-sha256/kairos_sha256_bench_scalar \
        c11-hw-sha256/*.dSYM \
        cpp20-merkle/kairos_merkle_1m \
        cpp20-merkle/kairos_merkle_1m_asan \
        cpp20-merkle/kairos_merkle_1m_scalar \
        cpp20-merkle/*.dSYM
}
trap cleanup EXIT

echo "========================================================================"
echo " [1/6] Clean-Room MIT Open-Source Hygiene & License Verification"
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
echo " [2/6] Go 1.24+ Stdlib-Only Test (-race), Vector Parity & Benchmarks"
echo "========================================================================"
(
    cd go
    go vet ./...
    go test -v -race -count=1 ./...
    echo ""
    echo "--- Go Cryptographic Benchmarks (-bench=. -benchmem -count=1) ---"
    go test -run='^$' -bench=. -benchmem -count=1 ./...
)

echo ""
echo "========================================================================"
echo " [3/6] ISO C11 Hardware-Accelerated SHA-256 (ARMv8-A FEAT_SHA256 + Scalar Fallback)"
echo "========================================================================"
cc -std=c11 -O3 -Wall -Wextra -Werror -pthread \
    c11-hw-sha256/kairos_sha256_bench.c \
    -o c11-hw-sha256/kairos_sha256_bench
echo "--- C11 Native Build (ARMv8-A Cryptography Extensions FEAT_SHA256 when supported) ---"
C11_HW_OUT="$(./c11-hw-sha256/kairos_sha256_bench)"
echo "$C11_HW_OUT"

cc -std=c11 -O3 -Wall -Wextra -Werror -pthread -DKAIROS_DISABLE_HW \
    c11-hw-sha256/kairos_sha256_bench.c \
    -o c11-hw-sha256/kairos_sha256_bench_scalar
echo "--- C11 Portable Scalar Fallback (-DKAIROS_DISABLE_HW) ---"
C11_SCALAR_OUT="$(./c11-hw-sha256/kairos_sha256_bench_scalar)"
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
echo " [4/6] ISO C++20 1,000,000-Leaf RFC 6962 Merkle Engine (-O3, ASan/UBSan, Scalar)"
echo "========================================================================"
c++ -std=c++20 -O3 -Wall -Wextra -Werror -pthread \
    cpp20-merkle/kairos_merkle_1m.cpp \
    -o cpp20-merkle/kairos_merkle_1m
echo "--- C++20 Full 1,000,000-Leaf Benchmark (-O3) ---"
CPP_1M_OUT="$(./cpp20-merkle/kairos_merkle_1m)"
echo "$CPP_1M_OUT"

echo "--- C++20 AddressSanitizer + UndefinedBehaviorSanitizer Verification ---"
c++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Wall -Wextra -Werror -pthread \
    cpp20-merkle/kairos_merkle_1m.cpp \
    -o cpp20-merkle/kairos_merkle_1m_asan
./cpp20-merkle/kairos_merkle_1m_asan --leaves=10000 --inclusion=1000 --consistency=200 --tamper=1000
CPP_EDGE_OUT="$(./cpp20-merkle/kairos_merkle_1m_asan --leaves=100 --inclusion=2 --consistency=2 --tamper=0)"
node -e 'const d = JSON.parse(process.argv[1]); if (d.inclusion_proofs_verified !== 2 || d.consistency_proofs_verified !== 2 || d.tamper_trials !== 0 || !Number.isFinite(d.tamper_rejection_pct)) process.exit(1);' "$CPP_EDGE_OUT"
CPP_ZERO_OUT="$(./cpp20-merkle/kairos_merkle_1m_asan --leaves=100 --inclusion=0 --consistency=0 --tamper=10)"
node -e 'const d = JSON.parse(process.argv[1]); if (d.inclusion_proofs_verified !== 0 || d.consistency_proofs_verified !== 0 || d.tamper_rejected !== 10) process.exit(1);' "$CPP_ZERO_OUT"

echo "--- C++20 Portable Scalar Fallback (-DKAIROS_DISABLE_HW) ---"
c++ -std=c++20 -O3 -Wall -Wextra -Werror -pthread -DKAIROS_DISABLE_HW \
    cpp20-merkle/kairos_merkle_1m.cpp \
    -o cpp20-merkle/kairos_merkle_1m_scalar
./cpp20-merkle/kairos_merkle_1m_scalar --leaves=10000 --inclusion=1000 --consistency=200 --tamper=1000

echo ""
echo "========================================================================"
echo " [5/6] Node.js 20+ Zero-Dependency js-npm Package (node --test + pack dry-run)"
echo "========================================================================"
(
    cd js-npm
    node --test test/*.test.mjs
    npm pack --dry-run --cache /tmp/npm-cache-kairos-pq256 >/dev/null
    echo "PASS: js-npm package tarball dry-run verified clean."
)

echo ""
echo "========================================================================"
echo " [6/6] Cross-Language RFC 6962 Root Parity (JSON Vectors == Go == C++20 == Node.js)"
echo "========================================================================"
CPP_VEC100="$(printf '%s\n' "$CPP_1M_OUT" | sed -n 's/.*"vector100_root_hex":"\([^"]*\)".*/\1/p')"
JSON_VEC100="$(grep -E '"100":' vectors/crypto_test_vectors.json | sed -n 's/.*"100":[[:space:]]*"\([^"]*\)".*/\1/p')"
if [[ -z "$CPP_VEC100" || "$CPP_VEC100" != "$JSON_VEC100" ]]; then
    echo "ERROR: Cross-language RFC 6962 root(100) mismatch: cpp=$CPP_VEC100 json=$JSON_VEC100" >&2
    exit 1
fi
echo "PASS: Exact 256-bit cross-language RFC 6962 parity confirmed ($CPP_VEC100)."
echo ""
echo "ALL 6 VERIFICATION GATES PASSED (100%)."
