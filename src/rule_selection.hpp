// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "bitset.hpp"
#include "context_allocator.hpp"
#include "module_category.hpp"
#include "target_address.hpp"

namespace ddwaf {

class rule_module;

// Rule selection: a batch only evaluates the rules referencing at least one
// of the targets registered during it, i.e. its inputs and the outputs of the
// preprocessors (see evaluation_engine::eval).
//
// A rule is identified by its module and its position within the module (the
// index into rule_module::get_rules(), in evaluation order). Each module's
// selected rules are a bitset over those positions, viewed as a bitset_view.
//
// A selection stores the bitsets of all the modules in a single bitset, one
// module after another, each beginning at a view-aligned position so that it
// can be viewed on its own (see basic_bitset::view_aligned):
//
//   [ waf: positions 0 .. W - 1 | padding ][ rasp: 0 .. R - 1 | padding ] ...
//
// At build time, rule_selection::index maps each target to the bitset of the
// rules referencing it, laid out like a selection. At each batch, a
// rule_selection ORs in the bitsets of the batch's targets, and each module
// iterates the positions set in its own part.
//
//   rule_selection::index (built once per ruleset): target --> rules
//
//     server.request.query --> waf rules 3 and 66, rasp rule 1
//     server.db.statement  --> rasp rule 1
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
        // Targets being dense ids, target t selects the rules of
        // target_rules_[t], a bitset of the size of a selection. The bitsets
        // of the targets not referenced by any rule are empty, i.e. without
        // storage, and select no rules. target_rules_ only covers the ids up
        // to the largest referenced one, so it's empty if no rule references
        // a target; larger ids select no rules.
        std::vector<basic_bitset<std::allocator<uint64_t>>> target_rules_;
        // Position of the bitset of each module within a selection's bitset,
        // plus the size of the latter
        std::array<uint32_t, rule_module_count + 1> offsets_{};

        friend class rule_selection;
    };

    explicit rule_selection(const index &idx) : index_(&idx), rules_(idx.offsets_.back()) {}

    // Selects the rules referencing any of the targets
    template <typename Targets>
    rule_selection(const index &idx, const Targets &targets) : rule_selection(idx)
    {
        for (const auto target : targets) { add(target); }
    }

    // Selects the rules referencing the target
    void add(target_index target)
    {
        const auto &target_rules = index_->target_rules_;
        if (target < target_rules.size()) {
            // Never larger than rules_, so it doesn't grow it
            rules_ |= target_rules[target];
        }
    }

    [[nodiscard]] bool empty() const { return !rules_.any(); }

    [[nodiscard]] bitset_view module_rules(std::size_t module) const
    {
        const auto first = index_->offsets_[module];
        return rules_.view(first, index_->offsets_[module + 1] - first);
    }

protected:
    const index *index_;
    // The bitsets of all the modules, laid out as described above
    basic_bitset<memory::context_allocator<uint64_t>> rules_;
};

} // namespace ddwaf
