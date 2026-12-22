// SPDX-License-Identifier: MIT
// Copyright 2026 Kairos Rails Cryptography Contributors
//
// Kairos C++20 RFC 6962 / RFC 9162 1,000,000-Leaf Tamper-Evident Merkle Audit Engine
// Zero external dependencies; leverages ARMv8-A Cryptography Extensions (FEAT_SHA256) with scalar fallback.
//
// Compile & run (on Linux arm64, add -march=armv8-a+sha2 to enable FEAT_SHA256):
//   c++ -std=c++20 -O3 -Wall -Wextra -Werror -pthread kairos_merkle_1m.cpp -o kairos_merkle_1m && ./kairos_merkle_1m
// Quick ASan/UBSan verification:
//   c++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pthread \
//       kairos_merkle_1m.cpp -o kairos_merkle_1m_asan && ./kairos_merkle_1m_asan --leaves=10000 --inclusion=1000 --consistency=200 --tamper=1000

#include "../c11-hw-sha256/kairos_sha256.h"

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace kairos {

using Hash32 = std::array<uint8_t, 32>;

static constexpr uint64_t kMaxLeaves = 1'048'576ULL;  // 2^20 fail-closed capacity cap
static constexpr size_t kMaxHeight = 21;              // covers levels 0..20
static constexpr size_t kMaxProofHashes = 64;         // strict anti-DoS bound

inline bool constant_time_equal(const Hash32& a, const Hash32& b) noexcept {
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

inline Hash32 empty_tree_root() noexcept {
    Hash32 out{};
    kairos_sha256(nullptr, 0, out.data());
    return out;
}

inline Hash32 hash_leaf(const uint8_t* data, size_t len) noexcept {
    Hash32 out{};
    kairos_sha256_merkle_leaf(data, len, out.data());
    return out;
}

inline Hash32 hash_leaf(std::string_view sv) noexcept {
    return hash_leaf(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
}

inline Hash32 hash_node(const Hash32& left, const Hash32& right) noexcept {
    Hash32 out{};
    kairos_sha256_merkle_node(left.data(), right.data(), out.data());
    return out;
}

inline uint64_t largest_power_of_two_less_than(uint64_t n) noexcept {
    return uint64_t{1} << (std::bit_width(n - 1) - 1);
}

inline std::string to_hex(const Hash32& h) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[2 * i] = kHex[(h[i] >> 4) & 0x0f];
        out[2 * i + 1] = kHex[h[i] & 0x0f];
    }
    return out;
}

struct InclusionProof {
    uint64_t leaf_index = 0;
    uint64_t tree_size = 0;
    std::vector<Hash32> hashes;
};

struct ConsistencyProof {
    uint64_t old_size = 0;
    uint64_t new_size = 0;
    std::vector<Hash32> hashes;
};

class MerkleAuditTree {
public:
    explicit MerkleAuditTree(uint64_t max_leaves = kMaxLeaves)
        : max_leaves_(std::min(max_leaves, kMaxLeaves)) {}

    void reserve(uint64_t expected_leaves) {
        uint64_t n = std::min(expected_leaves, max_leaves_);
        for (size_t lvl = 0; lvl < kMaxHeight && n > 0; ++lvl, n >>= 1) {
            levels_[lvl].reserve(static_cast<size_t>(n));
        }
    }

    uint64_t size() const noexcept { return size_; }

    size_t total_stored_nodes() const noexcept {
        size_t total = 0;
        for (const auto& lv : levels_) {
            total += lv.size();
        }
        return total;
    }

    size_t memory_bytes() const noexcept {
        return total_stored_nodes() * sizeof(Hash32);
    }

    bool append_leaf_hash(const Hash32& leaf_hash) {
        if (size_ >= max_leaves_) {
            return false;
        }
        size_++;
        levels_[0].push_back(leaf_hash);

        Hash32 cur = leaf_hash;
        for (size_t lvl = 0; lvl + 1 < kMaxHeight; ++lvl) {
            const size_t n = levels_[lvl].size();
            if ((n & 1U) != 0U) {
                break;
            }
            const Hash32 parent = hash_node(levels_[lvl][n - 2], cur);
            levels_[lvl + 1].push_back(parent);
            cur = parent;
        }
        return true;
    }

    bool append(const uint8_t* payload, size_t len) {
        return append_leaf_hash(hash_leaf(payload, len));
    }

    bool append(std::string_view sv) {
        return append(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
    }

    // Parallel deterministic batch builder producing the exact same level-cached
    // RFC 6962 binary subtrees as sequential append().
    template <typename LeafGenerator>
    bool build_parallel(uint64_t count, unsigned num_threads, LeafGenerator&& gen) {
        if (count > max_leaves_) {
            return false;
        }
        for (auto& lv : levels_) {
            lv.clear();
        }
        size_ = count;
        if (count == 0) {
            return true;
        }
        if (num_threads == 0) {
            num_threads = 1;
        }

        levels_[0].resize(static_cast<size_t>(count));
        {
            unsigned t_count = std::min<unsigned>(num_threads, static_cast<unsigned>(std::max<uint64_t>(1, count / 4096)));
            if (t_count <= 1) {
                for (uint64_t i = 0; i < count; ++i) {
                    levels_[0][static_cast<size_t>(i)] = gen(i);
                }
            } else {
                std::vector<std::thread> pool;
                pool.reserve(t_count);
                const uint64_t chunk = (count + t_count - 1) / t_count;
                for (unsigned t = 0; t < t_count; ++t) {
                    const uint64_t begin = t * chunk;
                    const uint64_t end = std::min(count, begin + chunk);
                    if (begin >= end) break;
                    pool.emplace_back([this, begin, end, &gen]() {
                        for (uint64_t i = begin; i < end; ++i) {
                            levels_[0][static_cast<size_t>(i)] = gen(i);
                        }
                    });
                }
                for (auto& th : pool) th.join();
            }
        }

        for (size_t lvl = 0; lvl + 1 < kMaxHeight; ++lvl) {
            const size_t parent_n = levels_[lvl].size() / 2;
            if (parent_n == 0) {
                break;
            }
            levels_[lvl + 1].resize(parent_n);
            unsigned t_count = std::min<unsigned>(num_threads, static_cast<unsigned>(parent_n / 4096));
            if (t_count <= 1) {
                const auto& src = levels_[lvl];
                auto& dst = levels_[lvl + 1];
                for (size_t j = 0; j < parent_n; ++j) {
                    dst[j] = hash_node(src[2 * j], src[2 * j + 1]);
                }
            } else {
                std::vector<std::thread> pool;
                pool.reserve(t_count);
                const size_t chunk = (parent_n + t_count - 1) / t_count;
                for (unsigned t = 0; t < t_count; ++t) {
                    const size_t begin = t * chunk;
                    const size_t end = std::min(parent_n, begin + chunk);
                    if (begin >= end) break;
                    pool.emplace_back([this, lvl, begin, end]() {
                        const auto& src = levels_[lvl];
                        auto& dst = levels_[lvl + 1];
                        for (size_t j = begin; j < end; ++j) {
                            dst[j] = hash_node(src[2 * j], src[2 * j + 1]);
                        }
                    });
                }
                for (auto& th : pool) th.join();
            }
        }
        return true;
    }

    Hash32 root() const noexcept {
        if (size_ == 0) {
            return empty_tree_root();
        }
        return subtree_hash(0, size_);
    }

    bool root_at(uint64_t tree_size, Hash32& out) const noexcept {
        if (tree_size > size_) {
            return false;
        }
        out = (tree_size == 0) ? empty_tree_root() : subtree_hash(0, tree_size);
        return true;
    }

    bool generate_inclusion_proof(uint64_t leaf_index, uint64_t tree_size, InclusionProof& out) const {
        if (tree_size == 0 || tree_size > size_ || leaf_index >= tree_size) {
            return false;
        }
        out.leaf_index = leaf_index;
        out.tree_size = tree_size;
        out.hashes.clear();
        out.hashes.reserve(static_cast<size_t>(std::bit_width(tree_size)));
        build_inclusion_path(leaf_index, 0, tree_size, out.hashes);
        return true;
    }

    bool generate_consistency_proof(uint64_t old_size, uint64_t new_size, ConsistencyProof& out) const {
        if (old_size > new_size || new_size > size_) {
            return false;
        }
        out.old_size = old_size;
        out.new_size = new_size;
        out.hashes.clear();
        if (old_size == 0 || old_size == new_size) {
            return true;
        }
        out.hashes.reserve(static_cast<size_t>(std::bit_width(new_size)) + 1);
        build_consistency_path(old_size, 0, new_size, true, out.hashes);
        return true;
    }

    static bool verify_inclusion_by_hash(
        const InclusionProof& proof, const Hash32& leaf_hash, const Hash32& expected_root) noexcept {
        if (proof.tree_size == 0 || proof.leaf_index >= proof.tree_size ||
            proof.hashes.size() > kMaxProofHashes) {
            return false;
        }
        uint64_t fn = proof.leaf_index;
        uint64_t sn = proof.tree_size - 1;
        Hash32 r = leaf_hash;

        for (const Hash32& p : proof.hashes) {
            if (sn == 0) {
                return false;
            }
            if ((fn & 1ULL) == 1ULL || fn == sn) {
                r = hash_node(p, r);
                while ((fn & 1ULL) == 0ULL && fn != 0ULL) {
                    fn >>= 1;
                    sn >>= 1;
                }
            } else {
                r = hash_node(r, p);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && constant_time_equal(r, expected_root);
    }

    static bool verify_inclusion(
        const InclusionProof& proof, const uint8_t* payload, size_t len, const Hash32& expected_root) noexcept {
        return verify_inclusion_by_hash(proof, hash_leaf(payload, len), expected_root);
    }

    static bool verify_consistency(
        const ConsistencyProof& proof, const Hash32& old_root, const Hash32& new_root) noexcept {
        if (proof.old_size > proof.new_size || proof.hashes.size() > kMaxProofHashes) {
            return false;
        }
        const Hash32 empty = empty_tree_root();
        if (proof.old_size == 0) {
            if (!proof.hashes.empty() || !constant_time_equal(old_root, empty)) {
                return false;
            }
            return proof.new_size != 0 || constant_time_equal(new_root, empty);
        }
        if (proof.old_size == proof.new_size) {
            return proof.hashes.empty() && constant_time_equal(old_root, new_root);
        }
        if (proof.hashes.empty()) {
            return false;
        }

        const uint64_t first = proof.old_size;
        const uint64_t second = proof.new_size;

        Hash32 fr{}, sr{};
        size_t start_idx = 0;
        if ((first & (first - 1)) == 0) {
            fr = old_root;
            sr = old_root;
            start_idx = 0;
        } else {
            fr = proof.hashes[0];
            sr = proof.hashes[0];
            start_idx = 1;
        }

        uint64_t fn = first - 1;
        uint64_t sn = second - 1;
        while ((fn & 1ULL) == 1ULL) {
            fn >>= 1;
            sn >>= 1;
        }

        for (size_t i = start_idx; i < proof.hashes.size(); ++i) {
            if (sn == 0) {
                return false;
            }
            const Hash32& c = proof.hashes[i];
            if ((fn & 1ULL) == 1ULL || fn == sn) {
                fr = hash_node(c, fr);
                sr = hash_node(c, sr);
                while ((fn & 1ULL) == 0ULL && fn != 0ULL) {
                    fn >>= 1;
                    sn >>= 1;
                }
            } else {
                sr = hash_node(sr, c);
            }
            fn >>= 1;
            sn >>= 1;
        }

        return sn == 0 &&
               constant_time_equal(fr, old_root) &&
               constant_time_equal(sr, new_root);
    }

private:
    Hash32 subtree_hash(uint64_t start, uint64_t end) const noexcept {
        uint64_t rem = end - start;
        uint64_t cur = end;

        unsigned h = static_cast<unsigned>(std::countr_zero(rem));
        uint64_t step = uint64_t{1} << h;
        cur -= step;
        Hash32 acc = levels_[h][static_cast<size_t>(cur >> h)];
        rem ^= step;

        while (rem > 0) {
            h = static_cast<unsigned>(std::countr_zero(rem));
            step = uint64_t{1} << h;
            cur -= step;
            const Hash32& left = levels_[h][static_cast<size_t>(cur >> h)];
            acc = hash_node(left, acc);
            rem ^= step;
        }
        return acc;
    }

    void build_inclusion_path(
        uint64_t leaf_index, uint64_t start, uint64_t size, std::vector<Hash32>& out) const {
        if (size <= 1) {
            return;
        }
        const uint64_t k = largest_power_of_two_less_than(size);
        if (leaf_index < k) {
            build_inclusion_path(leaf_index, start, k, out);
            out.push_back(subtree_hash(start + k, start + size));
        } else {
            build_inclusion_path(leaf_index - k, start + k, size - k, out);
            out.push_back(subtree_hash(start, start + k));
        }
    }

    void build_consistency_path(
        uint64_t m, uint64_t start, uint64_t size, bool complete, std::vector<Hash32>& out) const {
        if (m == size) {
            if (!complete) {
                out.push_back(subtree_hash(start, start + size));
            }
            return;
        }
        const uint64_t k = largest_power_of_two_less_than(size);
        if (m <= k) {
            build_consistency_path(m, start, k, complete, out);
            out.push_back(subtree_hash(start + k, start + size));
        } else {
            build_consistency_path(m - k, start + k, size - k, false, out);
            out.push_back(subtree_hash(start, start + k));
        }
    }

    uint64_t max_leaves_ = kMaxLeaves;
    uint64_t size_ = 0;
    std::array<std::vector<Hash32>, kMaxHeight> levels_{};
};

// Independent recursive RFC 6962 §2.1 reference MTH for differential verification.
static Hash32 reference_mth(const std::vector<std::string>& leaves, size_t lo, size_t hi) {
    const size_t n = hi - lo;
    if (n == 0) return empty_tree_root();
    if (n == 1) return hash_leaf(leaves[lo]);
    const size_t k = static_cast<size_t>(largest_power_of_two_less_than(n));
    return hash_node(reference_mth(leaves, lo, lo + k), reference_mth(leaves, lo + k, hi));
}

// Deterministic 64-byte synthetic audit event generator for leaf index i.
inline std::array<uint8_t, 64> make_event_payload(uint64_t i) noexcept {
    std::array<uint8_t, 64> buf{};
    // Big-endian sequence number + fixed domain prefix + deterministic pattern.
    static constexpr char kPrefix[16] = {'k','a','i','r','o','s','-','a','u','d','i','t','-','v','2',':'};
    std::memcpy(buf.data(), kPrefix, 16);
    for (int b = 0; b < 8; ++b) {
        buf[16 + b] = static_cast<uint8_t>((i >> (56 - 8 * b)) & 0xffULL);
    }
    uint64_t x = i * 0x9e3779b97f4a7c15ULL ^ 0xbf58476d1ce4e5b9ULL;
    for (size_t j = 24; j < 64; ++j) {
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        buf[j] = static_cast<uint8_t>(x & 0xffULL);
    }
    return buf;
}

static bool run_rfc6962_self_tests(std::string& vector100_root_hex) {
    // 1. Empty tree root == SHA-256("")
    const Hash32 empty = empty_tree_root();
    if (to_hex(empty) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
        std::fprintf(stderr, "Empty tree root mismatch\n");
        return false;
    }

    // 2. Second-preimage resistance check
    const Hash32 l0 = hash_leaf("kairos-record-0");
    const Hash32 l1 = hash_leaf("kairos-record-1");
    const Hash32 internal = hash_node(l0, l1);
    std::array<uint8_t, 64> concat64{};
    std::memcpy(concat64.data(), l0.data(), 32);
    std::memcpy(concat64.data() + 32, l1.data(), 32);
    if (constant_time_equal(hash_leaf(concat64.data(), 64), internal)) {
        std::fprintf(stderr, "Second-preimage failure: HashLeaf(l0||l1) == HashNode(l0,l1)\n");
        return false;
    }
    std::array<uint8_t, 65> with_tag{};
    with_tag[0] = 0x01;
    std::memcpy(with_tag.data() + 1, concat64.data(), 64);
    if (constant_time_equal(hash_leaf(with_tag.data(), 65), internal)) {
        std::fprintf(stderr, "Second-preimage failure: HashLeaf(0x01||l0||l1) == HashNode(l0,l1)\n");
        return false;
    }

    // 3. Differential check against recursive RFC 6962 reference for N = 0..65 + 100 cross-language vector.
    MerkleAuditTree tree(100);
    std::vector<std::string> vec_leaves;
    vec_leaves.reserve(100);
    for (int n = 1; n <= 100; ++n) {
        std::string s = "kairos-vector-leaf-" + std::to_string(n - 1);
        vec_leaves.push_back(s);
        if (!tree.append(s)) {
            std::fprintf(stderr, "Failed append at n=%d\n", n);
            return false;
        }
        if (n <= 65 || n == 100) {
            const Hash32 got = tree.root();
            const Hash32 want = reference_mth(vec_leaves, 0, static_cast<size_t>(n));
            if (!constant_time_equal(got, want)) {
                std::fprintf(stderr, "Differential MTH mismatch at n=%d\n", n);
                return false;
            }
        }
    }
    // Fail-closed capacity test at limit=100
    if (tree.append("overflow")) {
        std::fprintf(stderr, "MerkleAuditTree failed to reject append past max_leaves\n");
        return false;
    }
    vector100_root_hex = to_hex(tree.root());
    return true;
}

}  // namespace kairos

static uint64_t parse_u64_arg(int argc, char** argv, std::string_view prefix, uint64_t fallback) {
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg.starts_with(prefix)) {
            return std::strtoull(std::string(arg.substr(prefix.size())).c_str(), nullptr, 10);
        }
    }
    return fallback;
}

int main(int argc, char** argv) {
    using clock = std::chrono::steady_clock;

    const uint64_t num_leaves = parse_u64_arg(argc, argv, "--leaves=", 1'000'000ULL);
    const uint64_t num_inclusion = parse_u64_arg(argc, argv, "--inclusion=", 10'000ULL);
    const uint64_t num_consistency = parse_u64_arg(argc, argv, "--consistency=", 1'000ULL);
    const uint64_t num_tamper = parse_u64_arg(argc, argv, "--tamper=", 1'000ULL);

    if (num_leaves < 2 || num_leaves > kairos::kMaxLeaves) {
        std::fprintf(stderr, "--leaves must be in [2, %llu]\n",
                     static_cast<unsigned long long>(kairos::kMaxLeaves));
        return 1;
    }

    std::string vec100_root_hex;
    if (!kairos::run_rfc6962_self_tests(vec100_root_hex)) {
        return 1;
    }

    // 1. Sequential append-only RFC 6962 tree build (measuring exact streaming build latency).
    kairos::MerkleAuditTree seq_tree(num_leaves);
    seq_tree.reserve(num_leaves);
    const auto t_seq_start = clock::now();
    for (uint64_t i = 0; i < num_leaves; ++i) {
        const auto ev = kairos::make_event_payload(i);
        if (!seq_tree.append(ev.data(), ev.size())) {
            std::fprintf(stderr, "Sequential append failed at %llu\n",
                         static_cast<unsigned long long>(i));
            return 1;
        }
    }
    const kairos::Hash32 seq_root = seq_tree.root();
    const double seq_build_ms =
        std::chrono::duration<double, std::milli>(clock::now() - t_seq_start).count();

    // 2. Parallel multi-core RFC 6962 tree build + byte-for-byte root parity assertion.
    const unsigned hw_threads = std::max(1u, std::thread::hardware_concurrency());
    kairos::MerkleAuditTree par_tree(num_leaves);
    const auto t_par_start = clock::now();
    const bool ok_par = par_tree.build_parallel(num_leaves, hw_threads, [](uint64_t i) {
        const auto ev = kairos::make_event_payload(i);
        return kairos::hash_leaf(ev.data(), ev.size());
    });
    const kairos::Hash32 par_root = par_tree.root();
    const double par_build_ms =
        std::chrono::duration<double, std::milli>(clock::now() - t_par_start).count();
    if (!ok_par || !kairos::constant_time_equal(seq_root, par_root)) {
        std::fprintf(stderr, "Parallel vs sequential 1M Merkle root parity FAILED!\n");
        return 1;
    }

    // 3. Inclusion proofs benchmark (generate + verify across boundary and pseudo-random leaves).
    kairos::InclusionProof inc_proof;
    size_t max_inc_hashes = 0;
    uint64_t total_inc_hashes = 0;
    std::vector<uint64_t> sample_indices;
    sample_indices.reserve(static_cast<size_t>(num_inclusion));
    const std::array<uint64_t, 5> boundary_indices = {
        0, 1, num_leaves / 2 - 1, num_leaves / 2, num_leaves - 1
    };
    for (uint64_t bi : boundary_indices) {
        if (sample_indices.size() >= static_cast<size_t>(num_inclusion)) {
            break;
        }
        sample_indices.push_back(bi);
    }
    uint64_t rng = 0x243f6a8885a308d3ULL;
    while (sample_indices.size() < static_cast<size_t>(num_inclusion)) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        sample_indices.push_back(rng % num_leaves);
    }

    const auto t_inc_start = clock::now();
    for (uint64_t idx : sample_indices) {
        if (!par_tree.generate_inclusion_proof(idx, num_leaves, inc_proof)) {
            std::fprintf(stderr, "generate_inclusion_proof(%llu) failed\n",
                         static_cast<unsigned long long>(idx));
            return 1;
        }
        const auto ev = kairos::make_event_payload(idx);
        if (!kairos::MerkleAuditTree::verify_inclusion(inc_proof, ev.data(), ev.size(), par_root)) {
            std::fprintf(stderr, "verify_inclusion(%llu) failed\n",
                         static_cast<unsigned long long>(idx));
            return 1;
        }
        max_inc_hashes = std::max(max_inc_hashes, inc_proof.hashes.size());
        total_inc_hashes += inc_proof.hashes.size();
    }
    const double inc_total_ms =
        std::chrono::duration<double, std::milli>(clock::now() - t_inc_start).count();
    const uint64_t inc_count = static_cast<uint64_t>(sample_indices.size());
    const double inc_proofs_per_sec =
        (inc_count > 0) ? (static_cast<double>(inc_count) / std::max(inc_total_ms * 1e-3, 1e-9)) : 0.0;

    // 4. Consistency proofs benchmark (generate + verify across power-of-two and odd boundaries).
    std::vector<std::pair<uint64_t, uint64_t>> cons_pairs;
    cons_pairs.reserve(static_cast<size_t>(num_consistency));
    auto push_cons_pair = [&](uint64_t a, uint64_t b) {
        if (cons_pairs.size() < static_cast<size_t>(num_consistency) && a >= 1 && a < b && b <= num_leaves) {
            cons_pairs.emplace_back(a, b);
        }
    };
    push_cons_pair(1, num_leaves);
    if (num_leaves > 524288) push_cons_pair(524288, num_leaves);
    if (num_leaves > 65536) push_cons_pair(65536, num_leaves);
    push_cons_pair(num_leaves / 2, num_leaves);
    push_cons_pair(num_leaves - 1, num_leaves);
    while (cons_pairs.size() < static_cast<size_t>(num_consistency)) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        uint64_t a = 1 + (rng % (num_leaves - 1));
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        uint64_t b = a + 1 + (rng % (num_leaves - a));
        cons_pairs.emplace_back(a, b);
    }

    kairos::ConsistencyProof cons_proof;
    size_t max_cons_hashes = 0;
    const auto t_cons_start = clock::now();
    for (const auto& [old_sz, new_sz] : cons_pairs) {
        kairos::Hash32 old_r{}, new_r{};
        if (!par_tree.root_at(old_sz, old_r) || !par_tree.root_at(new_sz, new_r)) {
            std::fprintf(stderr, "root_at failed\n");
            return 1;
        }
        if (!par_tree.generate_consistency_proof(old_sz, new_sz, cons_proof)) {
            std::fprintf(stderr, "generate_consistency_proof(%llu, %llu) failed\n",
                         static_cast<unsigned long long>(old_sz),
                         static_cast<unsigned long long>(new_sz));
            return 1;
        }
        if (!kairos::MerkleAuditTree::verify_consistency(cons_proof, old_r, new_r)) {
            std::fprintf(stderr, "verify_consistency(%llu, %llu) failed\n",
                         static_cast<unsigned long long>(old_sz),
                         static_cast<unsigned long long>(new_sz));
            return 1;
        }
        max_cons_hashes = std::max(max_cons_hashes, cons_proof.hashes.size());
    }
    const double cons_total_ms =
        std::chrono::duration<double, std::milli>(clock::now() - t_cons_start).count();
    const uint64_t cons_count = static_cast<uint64_t>(cons_pairs.size());
    const double cons_proofs_per_sec =
        (cons_count > 0) ? (static_cast<double>(cons_count) / std::max(cons_total_ms * 1e-3, 1e-9)) : 0.0;

    // 5. 1-bit tamper rejection torture test across 5 distinct bit-flip modes:
    //    mode 0: inclusion leaf payload bit, mode 1: inclusion sibling hash bit,
    //    mode 2: inclusion expected root bit, mode 3: consistency proof hash bit,
    //    mode 4: consistency new_root bit.
    uint64_t tamper_rejected = 0;
    for (uint64_t t = 0; t < num_tamper; ++t) {
        const uint64_t mode = t % 5;
        if (mode < 3) {
            const uint64_t idx = sample_indices.empty()
                ? (t % num_leaves)
                : sample_indices[static_cast<size_t>(t % sample_indices.size())];
            if (!par_tree.generate_inclusion_proof(idx, num_leaves, inc_proof)) {
                return 1;
            }
            auto ev = kairos::make_event_payload(idx);
            auto root_copy = par_root;
            if (mode == 0) {
                ev[static_cast<size_t>(t % ev.size())] ^= static_cast<uint8_t>(1U << (t % 8));
            } else if (mode == 1 && !inc_proof.hashes.empty()) {
                const size_t h_i = static_cast<size_t>(t % inc_proof.hashes.size());
                inc_proof.hashes[h_i][static_cast<size_t>((t * 7) % 32)] ^=
                    static_cast<uint8_t>(1U << (t % 8));
            } else {
                root_copy[static_cast<size_t>(t % 32)] ^= static_cast<uint8_t>(1U << (t % 8));
            }
            if (kairos::MerkleAuditTree::verify_inclusion(inc_proof, ev.data(), ev.size(), root_copy)) {
                std::fprintf(stderr, "SECURITY FAILURE: 1-bit inclusion tamper accepted at t=%llu\n",
                             static_cast<unsigned long long>(t));
                return 1;
            }
            tamper_rejected++;
        } else {
            const uint64_t old_sz = cons_pairs.empty()
                ? (1ULL + (t % (num_leaves - 1)))
                : cons_pairs[static_cast<size_t>(t % cons_pairs.size())].first;
            const uint64_t new_sz = cons_pairs.empty()
                ? num_leaves
                : cons_pairs[static_cast<size_t>(t % cons_pairs.size())].second;
            kairos::Hash32 old_r{}, new_r{};
            if (!par_tree.root_at(old_sz, old_r) || !par_tree.root_at(new_sz, new_r)) {
                return 1;
            }
            if (!par_tree.generate_consistency_proof(old_sz, new_sz, cons_proof)) {
                return 1;
            }
            if (mode == 3 && !cons_proof.hashes.empty()) {
                const size_t h_i = static_cast<size_t>(t % cons_proof.hashes.size());
                cons_proof.hashes[h_i][static_cast<size_t>((t * 11) % 32)] ^=
                    static_cast<uint8_t>(1U << (t % 8));
            } else {
                new_r[static_cast<size_t>(t % 32)] ^= static_cast<uint8_t>(1U << (t % 8));
            }
            if (kairos::MerkleAuditTree::verify_consistency(cons_proof, old_r, new_r)) {
                std::fprintf(stderr, "SECURITY FAILURE: 1-bit consistency tamper accepted at t=%llu\n",
                             static_cast<unsigned long long>(t));
                return 1;
            }
            tamper_rejected++;
        }
    }

    const size_t total_nodes = par_tree.total_stored_nodes();
    const size_t ram_bytes = par_tree.memory_bytes();
    const double avg_inc_bytes =
        (inc_count > 0)
            ? (static_cast<double>(total_inc_hashes) / static_cast<double>(inc_count)) * 32.0
            : 0.0;
    const double tamper_rejection_pct =
        (num_tamper > 0)
            ? (static_cast<double>(tamper_rejected) / static_cast<double>(num_tamper)) * 100.0
            : 0.0;

    std::printf(
        "{"
        "\"arch\":\"%s\","
        "\"sha256_hw_accel\":%s,"
        "\"hw_threads\":%u,"
        "\"leaves\":%llu,"
        "\"total_stored_nodes\":%zu,"
        "\"ram_bytes\":%zu,"
        "\"ram_mib\":%.3f,"
        "\"seq_build_ms\":%.2f,"
        "\"par_build_ms\":%.2f,"
        "\"seq_leaves_per_sec\":%.0f,"
        "\"par_leaves_per_sec\":%.0f,"
        "\"root_hex\":\"%s\","
        "\"seq_par_root_parity_ok\":true,"
        "\"vector100_root_hex\":\"%s\","
        "\"inclusion_proofs_verified\":%llu,"
        "\"inclusion_total_ms\":%.2f,"
        "\"inclusion_proofs_per_sec\":%.0f,"
        "\"inclusion_max_hashes\":%zu,"
        "\"inclusion_max_proof_bytes\":%zu,"
        "\"inclusion_avg_proof_bytes\":%.1f,"
        "\"consistency_proofs_verified\":%llu,"
        "\"consistency_total_ms\":%.2f,"
        "\"consistency_proofs_per_sec\":%.0f,"
        "\"consistency_max_hashes\":%zu,"
        "\"tamper_trials\":%llu,"
        "\"tamper_rejected\":%llu,"
        "\"tamper_rejection_pct\":%.2f"
        "}\n",
        KAIROS_SHA256_ARCH,
        KAIROS_HAS_ARMV8_SHA256 ? "true" : "false",
        hw_threads,
        static_cast<unsigned long long>(num_leaves),
        total_nodes,
        ram_bytes,
        static_cast<double>(ram_bytes) / (1024.0 * 1024.0),
        seq_build_ms,
        par_build_ms,
        static_cast<double>(num_leaves) / std::max(seq_build_ms * 1e-3, 1e-9),
        static_cast<double>(num_leaves) / std::max(par_build_ms * 1e-3, 1e-9),
        kairos::to_hex(par_root).c_str(),
        vec100_root_hex.c_str(),
        static_cast<unsigned long long>(inc_count),
        inc_total_ms,
        inc_proofs_per_sec,
        max_inc_hashes,
        max_inc_hashes * 32,
        avg_inc_bytes,
        static_cast<unsigned long long>(cons_count),
        cons_total_ms,
        cons_proofs_per_sec,
        max_cons_hashes,
        static_cast<unsigned long long>(num_tamper),
        static_cast<unsigned long long>(tamper_rejected),
        tamper_rejection_pct
    );
    return 0;
}
