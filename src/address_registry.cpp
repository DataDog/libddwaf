// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <cassert>
#include <optional>
#include <string>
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
    const auto next_id = static_cast<target_index>(ids_.size());
    return ids_.try_emplace(std::string{name}, next_id).first->second;
}

std::optional<target_index> address_registry::find(std::string_view name) const
{
    if (auto it = ids_.find(std::string{name}); it != ids_.end()) {
        return it->second;
    }
    return std::nullopt;
}

address_table address_registry::snapshot() const
{
    std::vector<address_table::entry> entries;
    entries.reserve(ids_.size());
    for (const auto &[name, id] : ids_) { entries.push_back({.id = id, .name = name}); }
    return address_table{entries};
}

address_table address_registry::snapshot(const address_bitset &ids) const
{
    std::vector<address_table::entry> entries;
    for (const auto &[name, id] : ids_) {
        if (ids.test(id)) {
            entries.push_back({.id = id, .name = name});
        }
    }
    return address_table{entries};
}

} // namespace ddwaf
