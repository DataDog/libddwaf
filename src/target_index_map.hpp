// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <bit>
#include <cstddef>
#include <span>
#include <utility>
#include <vector>

#include "target_address.hpp"

namespace ddwaf {

// Immutable map keyed by target index, built once from its entries. As target
// indexes are already hashes, it uses them as is in an open addressing table
// with linear probing, whose load factor is kept at or below 50% so that
// probing remains short and always ends at an empty slot.
template <typename T> class target_index_map {
public:
    target_index_map() = default;

    // The keys of the entries must be unique
    explicit target_index_map(std::span<const std::pair<target_index, T>> entries)
    {
        if (entries.empty()) {
            return;
        }

        const auto capacity = std::bit_ceil(entries.size() * 2);
        slots_.resize(capacity);
        mask_ = capacity - 1;

        for (const auto &[key, value] : entries) {
            auto &slot = slots_[probe(key)];
            slot = {.key = key, .value = value, .used = true};
        }
    }

    // Returns the value of the key, or nullptr if the key isn't in the map
    [[nodiscard]] const T *find(target_index key) const
    {
        if (slots_.empty()) {
            return nullptr;
        }

        const auto &slot = slots_[probe(key)];
        return slot.used ? &slot.value : nullptr;
    }

protected:
    struct slot {
        target_index key{0};
        T value{};
        bool used{false};
    };

    // Returns the slot of the key, or the empty slot where it would be inserted
    [[nodiscard]] std::size_t probe(target_index key) const
    {
        auto i = key & mask_;
        while (slots_[i].used && slots_[i].key != key) { i = (i + 1) & mask_; }
        return i;
    }

    std::vector<slot> slots_;
    std::size_t mask_{0};
};

} // namespace ddwaf
