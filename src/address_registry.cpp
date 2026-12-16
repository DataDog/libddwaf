// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <cassert>
#include <cstddef>
#include <optional>
#include <string_view>
#include <vector>

#include "address_bitset.hpp"
#include "address_registry.hpp"
#include "address_table.hpp"
#include "target_address.hpp"

namespace ddwaf {

address_registry::address_registry()
{
    [[maybe_unused]] const auto index = register_address(context_event_address);
    assert(index == context_event_index);
}

target_index address_registry::register_address(std::string_view name)
{
    if (auto it = ids_.find(name); it != ids_.end()) {
        return it->second;
    }

    const auto index = static_cast<target_index>(names_.size());
    const auto &stored_name = names_.emplace_back(name);
    try {
        ids_.emplace(stored_name, index);
    } catch (...) {
        // Unregister the name, so that the registry remains consistent
        names_.pop_back();
        throw;
    }
    return index;
}

std::optional<target_index> address_registry::find(std::string_view name) const
{
    if (auto it = ids_.find(name); it != ids_.end()) {
        return it->second;
    }
    return std::nullopt;
}

address_table address_registry::snapshot() const
{
    std::vector<address_table::entry> entries;
    entries.reserve(names_.size());
    for (std::size_t id = 0; id < names_.size(); ++id) {
        entries.push_back({.id = static_cast<target_index>(id), .name = names_[id]});
    }
    return address_table{entries};
}

address_table address_registry::snapshot(const std_address_bitset &ids) const
{
    std::vector<address_table::entry> entries;
    for (const auto id : ids) { entries.push_back({.id = id, .name = names_.at(id)}); }
    return address_table{entries};
}

} // namespace ddwaf
