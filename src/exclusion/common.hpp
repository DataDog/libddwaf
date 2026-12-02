// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "context_allocator.hpp"
#include "object.hpp"
#include "utils.hpp"

namespace ddwaf {

class core_rule;

enum class filter_mode : uint8_t { none = 0, custom = 1, monitor = 2, bypass = 3 };

using object_set = std::unordered_set<object_cache_key>;

struct object_set_ref {
    // A reference to either a single set (e.g. provided by the caller) or a
    // list of sets owned by an exclusion_policy. Sets are shared across all
    // the rules targeted by an input filter rather than copied per rule.
    const object_set *single{nullptr};
    std::span<const object_set *const> many;

    object_set_ref() = default;

    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions)
    object_set_ref(std::nullopt_t /*unused*/) {}

    // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions)
    object_set_ref(const object_set &original) : single(&original) {}

    explicit object_set_ref(std::span<const object_set *const> sets) : many(sets) {}

    [[nodiscard]] bool empty() const
    {
        if (single != nullptr && !single->empty()) {
            return false;
        }
        for (const auto *set : many) {
            if (!set->empty()) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] std::size_t size() const
    {
        // Number of distinct objects; not used in the hot path
        if (many.empty()) {
            return single != nullptr ? single->size() : 0;
        }
        object_set all;
        if (single != nullptr) {
            all.insert(single->begin(), single->end());
        }
        for (const auto *set : many) { all.insert(set->begin(), set->end()); }
        return all.size();
    }

    [[nodiscard]] bool contains(object_view obj) const
    {
        if (single != nullptr && single->contains(obj)) {
            return true;
        }
        for (const auto *set : many) {
            if (set->contains(obj)) {
                return true;
            }
        }
        return false;
    }
};

struct rule_policy {
    filter_mode mode{filter_mode::none};
    std::string_view action_override;
    // Non-owning; the sets are owned by the parent exclusion_policy
    memory::vector<const object_set *> objects;
};

struct rule_policy_ref {
    filter_mode mode{filter_mode::none};
    std::string_view action_override;
    object_set_ref objects;
};

struct exclusion_policy {
    // Context-allocated to avoid one heap allocation per targeted rule
    memory::unordered_map<const core_rule *, rule_policy> per_rule;
    // Each set of excluded objects is stored once and shared by all the
    // targeted rules; shared ownership keeps copies (subcontexts) valid.
    memory::vector<std::shared_ptr<const object_set>> owned_sets;

    [[nodiscard]] bool empty() const { return per_rule.empty(); }

    [[nodiscard]] std::size_t size() const { return per_rule.size(); }

    bool contains(const core_rule *key) const { return per_rule.contains(key); }

    rule_policy_ref find(const core_rule *key) const
    {
        auto it = per_rule.find(key);
        if (it == per_rule.end()) {
            return {.mode = filter_mode::none, .action_override = {}, .objects = std::nullopt};
        }

        const auto &policy = it->second;
        return {.mode = policy.mode,
            .action_override = policy.action_override,
            .objects = object_set_ref{std::span<const object_set *const>{policy.objects}}};
    }

    void add_rule_exclusion(const core_rule *rule, filter_mode mode, std::string_view action)
    {
        auto &policy = per_rule[rule];
        // Bypass has precedence over monitor
        if (policy.mode < mode) {
            policy.mode = mode;
            policy.action_override = action;
        }
    }

    // Takes ownership of the set once, then references it from each rule
    const object_set *store_objects(object_set &&objects)
    {
        return owned_sets.emplace_back(std::make_shared<const object_set>(std::move(objects)))
            .get();
    }

    void add_input_exclusion(const core_rule *rule, const object_set *objects)
    {
        auto &rule_policy = per_rule[rule];
        if (rule_policy.mode == filter_mode::bypass) {
            // If the rule has been bypassed, there is no need to add objects to it.
            return;
        }
        rule_policy.objects.emplace_back(objects);
    }
};

} // namespace ddwaf
