// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>

#include "address_bitset.hpp"
#include "bitset.hpp"
#include "module.hpp"
#include "module_category.hpp"
#include "rule_selection.hpp"

namespace ddwaf {

rule_selection::index::index(const std::array<rule_module, rule_module_count> &modules)
{
    using bitset = basic_bitset<std::allocator<uint64_t>>;

    std::size_t bits = 0;
    for (std::size_t m = 0; m < modules.size(); ++m) {
        offsets_[m] = static_cast<uint32_t>(bits);
        bits += bitset::view_aligned(modules[m].get_rules().size());
    }
    offsets_.back() = static_cast<uint32_t>(bits);

    // Set each rule's bit in the bitsets of its targets
    std_address_bitset addresses;
    for (std::size_t m = 0; m < modules.size(); ++m) {
        const auto rules = modules[m].get_rules();
        for (std::size_t i = 0; i < rules.size(); ++i) {
            addresses.reset();
            rules[i]->get_addresses(addresses);
            for (const auto target : addresses) {
                if (target >= target_rules_.size()) {
                    target_rules_.resize(static_cast<std::size_t>(target) + 1);
                }
                target_rules_[target].set(offsets_[m] + i);
            }
        }
    }
}

} // namespace ddwaf
