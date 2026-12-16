// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <cstddef>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "address_bitset.hpp"
#include "address_table.hpp"
#include "target_address.hpp"

namespace ddwaf {

// Append-only map of address names to dense ids, owned by the builder. The
// parsers register every address they come across, so that ids remain stable
// across rebuilds: parsed specifications, and the expressions within them, are
// kept by the builder and shared by the rulesets built from them. Each ruleset
// gets a frozen snapshot of the addresses it uses, its address_table, to
// resolve the addresses of its inputs.
class address_registry {
public:
    // waf.context.event, registered by the evaluation engine on the first
    // event of a context, always has this id
    static constexpr std::string_view context_event_address = "waf.context.event";
    static constexpr target_index context_event_index = 0;

    address_registry();
    ~address_registry() = default;
    address_registry(const address_registry &) = delete;
    address_registry &operator=(const address_registry &) = delete;
    address_registry(address_registry &&) = delete;
    address_registry &operator=(address_registry &&) = delete;

    // Returns the id of the address, registering it first if it's unknown
    target_index register_address(std::string_view name);

    [[nodiscard]] std::optional<target_index> find(std::string_view name) const;

    // Number of registered addresses, i.e. the id the next one would get
    [[nodiscard]] std::size_t size() const { return names_.size(); }

    // Frozen lookup table of the addresses registered so far
    [[nodiscard]] address_table snapshot() const;
    // Frozen lookup table of the registered addresses with the given ids
    [[nodiscard]] address_table snapshot(const std_address_bitset &ids) const;

protected:
    // Names by id; a deque so that the views into them, used as the keys of
    // ids_, remain valid as names are appended
    std::deque<std::string> names_;
    std::unordered_map<std::string_view, target_index> ids_;
};

} // namespace ddwaf
