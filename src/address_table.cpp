// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include "address_table.hpp"

namespace ddwaf {

address_table::address_table(std::span<const entry> entries)
{
    if (entries.empty()) {
        return;
    }

    // The names are stored in increasing order of id
    std::vector<entry> sorted{entries.begin(), entries.end()};
    std::sort(sorted.begin(), sorted.end(),
        [](const entry &lhs, const entry &rhs) { return lhs.id < rhs.id; });
    size_ = static_cast<std::size_t>(sorted.back().id) + 1;

    std::size_t total_length = 0;
    // Each name is followed by a NUL character
    for (const auto &e : sorted) { total_length += e.name.size() + 1; }
    if (total_length > std::numeric_limits<uint32_t>::max()) {
        throw std::length_error("address names exceed the capacity of the address table");
    }
    names_.reserve(total_length);
    offsets_.reserve(size_ + 1);

    const auto capacity = std::bit_ceil(sorted.size() * 2);
    slots_.resize(capacity);
    mask_ = capacity - 1;

    for (const auto &[id, name] : sorted) {
        // The ids absent from the table, below this one, span no characters
        offsets_.resize(id, static_cast<uint32_t>(names_.size()));
        offsets_.push_back(static_cast<uint32_t>(names_.size()));
        names_.insert(names_.end(), name.begin(), name.end());
        names_.push_back('\0');

        const auto name_hash = hash(name);
        auto i = name_hash & mask_;
        while (slots_[i].id != empty_slot) { i = (i + 1) & mask_; }
        slots_[i] = {.tag = tag(name_hash), .id = id};
    }
    offsets_.push_back(static_cast<uint32_t>(names_.size()));
}

} // namespace ddwaf
