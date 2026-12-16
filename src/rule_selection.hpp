// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <vector>

#include "context_allocator.hpp"
#include "module.hpp"
#include "module_category.hpp"
#include "target_address.hpp"

namespace ddwaf {

// Rule selection: a batch only evaluates the rules referencing at least one
// of the targets registered during it, i.e. its inputs and the outputs of the
// preprocessors (see evaluation_engine::eval).
//
// A rule is identified by its module and its position within the module (the
// index into rule_module::get_rules(), in evaluation order). Each module's
// selected rules are a bitset over those positions (see selected_rules).
//
// At build time, rule_selection::index maps each target to the bits it sets,
// as word masks. At each batch, a rule_selection ORs in the masks of the
// batch's targets, and each module walks its own bitset through
// selected_rules.
//
//   rule_selection::index (built once per ruleset): target --> word masks
//
//     server.request.query --> waf word 0:  1 << 3   waf rule 3
//                              waf word 1:  1 << 2   waf rule 66 (64 + 2)
//                              rasp word 0: 1 << 1   rasp rule 1
//     server.db.statement  --> rasp word 0: 1 << 1   rasp rule 1
//
//   A target's rules sharing a word share a mask, e.g. waf word 0: 0b1001 for
//   waf rules 0 and 3. The index stores each word as its offset among the
//   words of all the modules' bitsets, laid out one module after another.
//
//   A batch registering only server.db.statement selects rasp rule 1:
//
//     selection.add(server.db.statement)   rasp: 0b00010   waf: none

// The rules selected for evaluation, as one bitset per module
class rule_selection {
public:
    // Which rules each target selects, built once per ruleset from its modules.
    // Targets are indexed when referenced by the conditions or the attributes
    // of a rule, so the indexed targets are exactly the ruleset's rule addresses.
    class index {
    public:
        index() = default;
        explicit index(const std::array<rule_module, rule_module_count> &modules);

    protected:
        // Bits to set in one word of a selection's bitsets, word_idx being the
        // word's index in the selection's words
        struct word_mask {
            uint32_t word_idx;
            uint64_t mask;
        };

        // Targets being dense ids, the masks of all the targets are stored in
        // a single vector, masks_, ordered by target, and target t maps to the
        // range [mask_offsets_[t], mask_offsets_[t + 1]) of it. The ranges of
        // the targets not referenced by any rule are empty. mask_offsets_ only
        // covers the ids up to the largest referenced one, so it's empty if no
        // rule references a target; larger ids select no rules.
        std::vector<uint32_t> mask_offsets_;
        std::vector<word_mask> masks_;
        // Offset of the bitset of each module within a selection's words, plus
        // the total number of words
        std::array<uint32_t, rule_module_count + 1> offsets_{};

        friend class rule_selection;
    };

    explicit rule_selection(const index &idx) : index_(&idx), words_(idx.offsets_.back(), 0) {}

    // Selects the rules referencing any of the targets
    template <std::ranges::input_range Targets>
    rule_selection(const index &idx, const Targets &targets) : rule_selection(idx)
    {
        for (const auto target : targets) { add(target); }
    }

    // Selects the rules referencing the target
    void add(target_index target)
    {
        const auto &offsets = index_->mask_offsets_;
        if (static_cast<std::size_t>(target) + 1 >= offsets.size()) {
            return;
        }
        for (auto i = offsets[target]; i < offsets[target + 1]; ++i) {
            const auto &[word_idx, mask] = index_->masks_[i];
            words_[word_idx] |= mask;
        }
    }

    [[nodiscard]] bool empty() const
    {
        return std::all_of(words_.begin(), words_.end(), [](uint64_t w) { return w == 0; });
    }

    [[nodiscard]] selected_rules module_rules(std::size_t module) const
    {
        return selected_rules{std::span<const uint64_t>{words_.data() + index_->offsets_[module],
            words_.data() + index_->offsets_[module + 1]}};
    }

protected:
    const index *index_;
    memory::vector<uint64_t> words_;
};

} // namespace ddwaf
