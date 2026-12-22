# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Cryptography Contributors

.PHONY: verify test clean

verify:
	bash scripts/verify_all.sh

test: verify

clean:
	rm -rf \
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
