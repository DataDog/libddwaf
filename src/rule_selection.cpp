// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "module.hpp"
#include "module_category.hpp"
#include "rule_selection.hpp"
#include "target_address.hpp"
#include "target_index_map.hpp"

namespace ddwaf {

rule_selection::index::index(const std::array<rule_module, rule_module_count> &modules)
{
    uint32_t words = 0;
    for (std::size_t m = 0; m < modules.size(); ++m) {
        offsets_[m] = words;
        words += (modules[m].get_rules().size() + selected_rules::word_bits - 1) /
                 selected_rules::word_bits;
    }
    offsets_.back() = words;

    // Rules are visited in word order, so a rule can only share the word of
    // the last mask of its target, if any
    std::map<target_index, std::vector<word_mask>> masks_by_target;
    auto add_rule = [](std::vector<word_mask> &masks, uint32_t word_idx, uint64_t bit) {
        if (!masks.empty() && masks.back().word_idx == word_idx) {
            masks.back().mask |= bit;
        } else {
            masks.push_back(word_mask{.word_idx = word_idx, .mask = bit});
        }
    };
    std::unordered_map<target_index, std::string> addresses;
    for (std::size_t m = 0; m < modules.size(); ++m) {
        const auto rules = modules[m].get_rules();
        for (std::size_t i = 0; i < rules.size(); ++i) {
            const auto word_idx =
                static_cast<uint32_t>(offsets_[m] + (i / selected_rules::word_bits));
            const auto bit = uint64_t{1} << (i % selected_rules::word_bits);

            addresses.clear();
            rules[i]->get_addresses(addresses);
            for (const auto &[target, name] : addresses) {
                add_rule(masks_by_target[target], word_idx, bit);
            }
        }
    }

    std::vector<std::pair<target_index, range>> ranges;
    ranges.reserve(masks_by_target.size());
    for (const auto &[target, masks] : masks_by_target) {
        ranges.emplace_back(
            target, range{.begin = static_cast<uint32_t>(masks_.size()),
                        .end = static_cast<uint32_t>(masks_.size() + masks.size())});
        masks_.insert(masks_.end(), masks.begin(), masks.end());
    }
    ranges_ = target_index_map<range>{ranges};
}

} // namespace ddwaf
