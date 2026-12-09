// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#pragma once

#include "clock.hpp"
#include "context_allocator.hpp"
#include "exclusion/common.hpp"
#include "matcher/base.hpp"
#include "object_store.hpp"
#include "rule.hpp"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace ddwaf {

// The rules of a module selected for evaluation, as a bitset over rule
// positions within the module: bit i of word w selects position w * 64 + i
class selected_rules {
public:
    static constexpr std::size_t word_bits = 64;

    explicit selected_rules(std::span<const uint64_t> words) : words_(words) {}

    // Returns the position of the first selected rule within [pos, end), or
    // end if there is none
    [[nodiscard]] std::size_t next(std::size_t pos, std::size_t end) const
    {
        while (pos < end) {
            const uint64_t word = words_[pos / word_bits] >> (pos % word_bits);
            if (word != 0) {
                return std::min(pos + std::countr_zero(word), end);
            }
            pos = ((pos / word_bits) + 1) * word_bits;
        }
        return end;
    }

private:
    std::span<const uint64_t> words_;
};

struct rule_collection_cache {
    core_rule::verdict_type type{core_rule::verdict_type::none};
};

struct rule_module_cache {
    memory::vector<core_rule::cache_type> rules;
    memory::unordered_map<std::string_view, rule_collection_cache> collections;
};

class rule_module {
public:
    using verdict_type = core_rule::verdict_type;
    using cache_type = rule_module_cache;
    using iterator = std::vector<core_rule *>::iterator;
    using const_iterator = std::vector<core_rule *>::const_iterator;

    enum class expiration_policy : uint8_t {
        expiring,
        non_expiring,
    };

    rule_module() = default;
    ~rule_module() = default;
    rule_module(const rule_module &) = default;
    rule_module(rule_module &&) noexcept = default;
    rule_module &operator=(const rule_module &) = default;
    rule_module &operator=(rule_module &&) noexcept = default;

    void init_cache(cache_type &cache) const
    {
        cache.rules.resize(rules_.size());
        cache.collections.reserve(collections_.size());
    }

    [[nodiscard]] bool may_expire() const { return policy_ == expiration_policy::expiring; }

    // Rules in evaluation order, a rule's position is its bit in selected_rules
    [[nodiscard]] std::span<const core_rule *const> get_rules() const { return rules_; }
    [[nodiscard]] std::size_t size() const { return rules_.size(); }

    // Evaluates, in order, the selected rules
    verdict_type eval(std::vector<rule_result> &results, object_store &store, cache_type &cache,
        selected_rules selected, const exclusion_policy &exclusion,
        const matcher_mapper &dynamic_matchers, ddwaf::timer &deadline) const;

protected:
    verdict_type eval_with_collections(std::vector<rule_result> &results, object_store &store,
        cache_type &cache, selected_rules selected, const exclusion_policy &exclusion,
        const matcher_mapper &dynamic_matchers, ddwaf::timer &deadline) const;

    ddwaf::timer &get_deadline(ddwaf::timer &deadline) const;

    struct rule_collection {
        std::string_view name;
        verdict_type type;
        std::size_t begin;
        std::size_t end;
    };

    explicit rule_module(std::vector<const core_rule *> &&rules,
        std::vector<rule_collection> &&collections,
        expiration_policy policy = expiration_policy::expiring)
        : rules_(std::move(rules)), collections_(std::move(collections)), policy_(policy)
    {}

    std::vector<const core_rule *> rules_;
    std::vector<rule_collection> collections_;
    expiration_policy policy_{expiration_policy::expiring};

    friend class rule_module_builder;
};

} // namespace ddwaf
