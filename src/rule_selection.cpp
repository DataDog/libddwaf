// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <utility>
#include <vector>

#include "address_bitset.hpp"
#include "module.hpp"
#include "module_category.hpp"
#include "rule_selection.hpp"
#include "target_address.hpp"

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

    // Collect the bit each rule sets for each of its targets, then sort them
    // by target and word, so that each target's masks are contiguous and its
    // bits sharing a word are adjacent
    struct target_bit {
        target_index target;
        word_mask bit;
    };
    std::vector<target_bit> bits;
    std_address_bitset addresses;
    for (std::size_t m = 0; m < modules.size(); ++m) {
        const auto rules = modules[m].get_rules();
        for (std::size_t i = 0; i < rules.size(); ++i) {
            const auto word_idx =
                static_cast<uint32_t>(offsets_[m] + (i / selected_rules::word_bits));
            const auto bit = uint64_t{1} << (i % selected_rules::word_bits);

            addresses.reset();
            rules[i]->get_addresses(addresses);
            for (const auto target : addresses) {
                bits.push_back({.target = target, .bit = {.word_idx = word_idx, .mask = bit}});
            }
        }
    }
    if (bits.empty()) {
        return;
    }
    std::ranges::sort(bits, {}, [](const target_bit &tb) {
        return std::pair{tb.target, tb.bit.word_idx};
    });

    // Merge the bits of each target sharing a word into a mask, counting the
    // masks of target t in mask_offsets_[t + 1], then turn the counts into
    // offsets
    mask_offsets_.assign(static_cast<std::size_t>(bits.back().target) + 2, 0);
    for (std::size_t i = 0; i < bits.size(); ++i) {
        const auto &[target, bit] = bits[i];
        if (i > 0 && bits[i - 1].target == target && bits[i - 1].bit.word_idx == bit.word_idx) {
            masks_.back().mask |= bit.mask;
        } else {
            masks_.push_back(bit);
            ++mask_offsets_[target + 1];
        }
    }
    std::partial_sum(mask_offsets_.begin(), mask_offsets_.end(), mask_offsets_.begin());
}

} // namespace ddwaf
