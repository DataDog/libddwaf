// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_MSC_VER) && !defined(__clang__) && defined(_M_X64)
#  include <intrin.h>
#endif

#include "target_address.hpp"

namespace ddwaf {

// Immutable map of address names to ids, snapshotted from the builder's
// address_registry into each ruleset and used to resolve the addresses of the
// inputs. The ids are those of the registry, so a table may hold any subset of
// them, e.g. only the addresses used by the ruleset.
//
// It's an open addressing table with linear probing over a power of two number
// of slots, whose load factor is kept at or below 50% so that probing remains
// short and always ends at an empty slot. Each slot holds the high 32 bits of
// the hash of its name, compared before the name itself, and its id, through
// which the name is found in a buffer owned by the table. The table thus
// resolves ids back to names too.
class address_table {
public:
    // An address of the table: its name and its id in the registry
    struct entry {
        target_index id;
        std::string_view name;
    };

    address_table() = default;
    // Builds the table of the entries; their ids and their names must be unique
    explicit address_table(std::span<const entry> entries);

    ~address_table() = default;
    address_table(const address_table &) = default;
    address_table &operator=(const address_table &) = default;
    // Moves leave the source empty
    address_table(address_table &&other) noexcept
        : slots_(std::exchange(other.slots_, {})), mask_(std::exchange(other.mask_, 0)),
          size_(std::exchange(other.size_, 0)), names_(std::exchange(other.names_, {})),
          offsets_(std::exchange(other.offsets_, {}))
    {}
    address_table &operator=(address_table &&other) noexcept
    {
        slots_ = std::exchange(other.slots_, {});
        mask_ = std::exchange(other.mask_, 0);
        size_ = std::exchange(other.size_, 0);
        names_ = std::exchange(other.names_, {});
        offsets_ = std::exchange(other.offsets_, {});
        return *this;
    }

    // Returns the id of the address, or nullopt if it isn't in the table
    [[nodiscard]] std::optional<target_index> find(std::string_view name) const
    {
        if (slots_.empty()) {
            return std::nullopt;
        }

        const auto name_hash = hash(name);
        const auto name_tag = tag(name_hash);
        for (auto i = name_hash & mask_;; i = (i + 1) & mask_) {
            const auto s = slots_[i];
            if (s.id == empty_slot) {
                return std::nullopt;
            }
            if (s.tag == name_tag && this->name(s.id) == name) {
                return s.id;
            }
        }
    }

    // Returns the name of the address with the given id, which must be in the
    // table. The name is followed by a NUL character, so its data() is also a
    // C string; both remain valid for the lifetime of the table.
    [[nodiscard]] std::string_view name(target_index id) const
    {
        const auto begin = offsets_[id];
        // The next name starts after the NUL character ending this one
        const auto length = offsets_[id + 1] - begin - 1;
        return {names_.data() + begin, length};
    }

    // One past the largest id in the table, or 0 if it's empty: the number of
    // ids that the structures indexed by the ids of the table must hold
    [[nodiscard]] std::size_t size() const { return size_; }

protected:
    static constexpr target_index empty_slot = std::numeric_limits<target_index>::max();

    struct slot {
        // High 32 bits of the hash of the name, the low ones selecting the slot
        uint32_t tag{0};
        target_index id{empty_slot};
    };

    static uint32_t tag(uint64_t hash) { return static_cast<uint32_t>(hash >> 32); }

    static uint64_t hash(std::string_view name);
    static uint64_t fold_multiply(uint64_t a, uint64_t b);
    static uint64_t load64(const char *p);
    static uint64_t load32(const char *p);

    std::vector<slot> slots_;
    std::size_t mask_{0};
    std::size_t size_{0};
    // Concatenated NUL-terminated names, in increasing order of id
    std::vector<char> names_;
    // Offset into names_ of the name of each id below size(), followed by the
    // size of names_, so that name i spans [offsets_[i], offsets_[i + 1] - 1).
    // The ids absent from the table span no characters, not even a NUL.
    std::vector<uint32_t> offsets_;
};

// Hash of the name, in the style of wyhash and rapidhash: the name is read in
// 8-byte chunks, the last one overlapping the previous one if the length isn't
// a multiple of 8, and names shorter than 8 bytes are read in one or two
// smaller loads. Each chunk is mixed into the state by a folded multiply, the
// XOR of the halves of the 128-bit product of two 64-bit words, which spreads
// every input bit over all the output bits. The result is deterministic, but
// since chunks are loaded in native byte order, it depends on the endianness.
// It's not meant to resist collision attacks: a collision only costs probes.
inline uint64_t address_table::hash(std::string_view name)
{
    // The constants of wyhash
    constexpr uint64_t k0 = 0x2d358dccaa6c78a5ULL;
    constexpr uint64_t k1 = 0x8bb84b93962eacc9ULL;
    constexpr uint64_t k2 = 0x4b33a62ed433d4a3ULL;

    const char *p = name.data();
    const std::size_t length = name.size();

    uint64_t seed = k0 ^ length;
    uint64_t a = 0;
    if (length >= 8) {
        std::size_t i = 0;
        for (; length - i > 8; i += 8) { seed = fold_multiply(load64(p + i) ^ k1, seed ^ k2); }
        // The last chunk ends at the end of the name, overlapping the previous
        // one unless the length is a multiple of 8
        a = load64(p + length - 8);
    } else if (length >= 4) {
        // Two possibly overlapping loads cover the 4 to 7 bytes
        a = (load32(p) << 32) | load32(p + length - 4);
    } else if (length > 0) {
        // The first, middle and last bytes cover the 1 to 3 bytes
        a = (static_cast<uint64_t>(static_cast<uint8_t>(p[0])) << 16) |
            (static_cast<uint64_t>(static_cast<uint8_t>(p[length / 2])) << 8) |
            static_cast<uint64_t>(static_cast<uint8_t>(p[length - 1]));
    }

    return fold_multiply(a ^ k1, seed ^ k2);
}

// XOR of the low and high halves of the 128-bit product of a and b
inline uint64_t address_table::fold_multiply(uint64_t a, uint64_t b)
{
#if defined(__SIZEOF_INT128__)
    __extension__ using uint128 = unsigned __int128;
    const auto product = static_cast<uint128>(a) * b;
    return static_cast<uint64_t>(product) ^ static_cast<uint64_t>(product >> 64);
#elif defined(_MSC_VER) && defined(_M_X64)
    uint64_t high = 0;
    const uint64_t low = _umul128(a, b, &high);
    return low ^ high;
#else
    // Schoolbook multiplication of the 32-bit halves
    const uint64_t a_low = a & 0xffffffffULL;
    const uint64_t a_high = a >> 32;
    const uint64_t b_low = b & 0xffffffffULL;
    const uint64_t b_high = b >> 32;

    const uint64_t low_low = a_low * b_low;
    const uint64_t low_high = a_low * b_high;
    const uint64_t high_low = a_high * b_low;
    const uint64_t high_high = a_high * b_high;

    // Sum of the middle partial products and the carry out of the low word
    const uint64_t middle = (low_low >> 32) + (low_high & 0xffffffffULL) + high_low;
    const uint64_t low = (middle << 32) | (low_low & 0xffffffffULL);
    const uint64_t high = high_high + (low_high >> 32) + (middle >> 32);
    return low ^ high;
#endif
}

inline uint64_t address_table::load64(const char *p)
{
    uint64_t value = 0;
    std::memcpy(&value, p, sizeof(value));
    return value;
}

inline uint64_t address_table::load32(const char *p)
{
    uint32_t value = 0;
    std::memcpy(&value, p, sizeof(value));
    return value;
}

} // namespace ddwaf
