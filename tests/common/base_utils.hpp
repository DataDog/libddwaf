// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.
#pragma once

#include "address_registry.hpp"
#include "address_table.hpp"
#include "condition/negated_scalar_condition.hpp"
#include "condition/scalar_condition.hpp"
#include "expression.hpp"
#include "matcher/base.hpp"
#include "matcher/exact_match.hpp"
#include "object.hpp"
#include "object_store.hpp"
#include "radixlib.h"
#include "ruleset.hpp"

// 1s and 1us
#define LONG_TIME 1000000
#define SHORT_TIME 1

#define LSTRARG(value) value, sizeof(value) - 1

namespace ddwaf {

// Returns the id of the address in the process-global test address registry,
// registering it first if needed
target_index get_target_index(std::string_view address);

namespace test {

// Process-global address registry of the unit tests, standing in for the
// registry of the builder
address_registry &global_address_registry();

// Snapshot of the global address registry, as of the call; every snapshot is
// retained until the process exits
std::shared_ptr<const address_table> global_address_table();

// Store resolving the addresses of its inputs through a snapshot of the global
// address registry, as of the call: the addresses of the inputs must have been
// registered before, e.g. by building the conditions reading them
object_store make_store();

// The target of the store for the address, or an empty view if the address
// isn't registered in the global address registry or the store lacks it
object_view get_target(const object_store &store, std::string_view address);

} // namespace test

} // namespace ddwaf

namespace ddwaf::test {

// Number of set bits of a bitset
template <typename Bitset> std::size_t count(const Bitset &bits)
{
    std::size_t n = 0;
    for ([[maybe_unused]] const auto i : bits) { ++n; }
    return n;
}

class expression_builder {
public:
    explicit expression_builder(std::size_t num_conditions) { conditions_.reserve(num_conditions); }

    void start_condition() { arguments_.clear(); }

    template <typename T, bool Expected = true, typename... Args>
    void end_condition(Args... args)
        requires std::is_base_of_v<matcher::base, T>
    {
        if constexpr (Expected) {
            conditions_.emplace_back(
                std::make_unique<scalar_condition>(std::make_unique<T>(std::forward<Args>(args)...),
                    std::string{}, std::move(arguments_)));
        } else {
            conditions_.emplace_back(std::make_unique<negated_scalar_condition>(
                std::make_unique<T>(std::forward<Args>(args)...), std::string{},
                std::move(arguments_)));
        }
    }

    template <typename T, bool Expected = true>
    void end_condition_with_data(std::string data_id)
        requires std::is_base_of_v<matcher::base, T>
    {
        if constexpr (Expected) {
            conditions_.emplace_back(std::make_unique<scalar_condition>(
                std::unique_ptr<matcher::base>{}, std::move(data_id), std::move(arguments_)));
        } else {
            conditions_.emplace_back(std::make_unique<negated_scalar_condition>(
                std::unique_ptr<matcher::base>{}, std::move(data_id), std::move(arguments_)));
        }
    }

    template <typename T>
    void end_condition()
        requires std::is_base_of_v<base_condition, T>
    {
        conditions_.emplace_back(std::make_unique<T>(std::move(arguments_)));
    }

    void add_argument() { arguments_.emplace_back(); }

    void add_target(const std::string &name,
        std::vector<std::variant<std::string, int64_t>> key_path = {},
        std::vector<transformer_id> transformers = {}, data_source source = data_source::values)
    {
        auto &argument = arguments_.back();
        argument.targets.emplace_back(condition_target{
            name, get_target_index(name), std::move(key_path), std::move(transformers), source});
    }

    std::shared_ptr<expression> build()
    {
        return std::make_shared<expression>(std::move(conditions_));
    }

protected:
    std::vector<condition_parameter> arguments_{};
    std::vector<std::unique_ptr<base_condition>> conditions_{};
};

// An expression with one condition per target, each matching the value exactly
inline std::shared_ptr<expression> make_exact_match_expression(
    const std::vector<std::string> &targets, const std::string &value)
{
    expression_builder builder(targets.size());
    for (const auto &target : targets) {
        builder.start_condition();
        builder.add_argument();
        builder.add_target(target);
        builder.end_condition<matcher::exact_match>(std::vector<std::string>{value});
    }
    return builder.build();
}

// Convenience structure to build rulesets
struct ruleset_builder {
    ruleset_builder()
        : preprocessors(std::make_shared<typename decltype(preprocessors)::element_type>()),
          postprocessors(std::make_shared<typename decltype(postprocessors)::element_type>()),
          rule_filters(std::make_shared<typename decltype(rule_filters)::element_type>()),
          input_filters(std::make_shared<typename decltype(input_filters)::element_type>()),
          base_rules(std::make_shared<typename decltype(base_rules)::element_type>()),
          user_rules(std::make_shared<typename decltype(user_rules)::element_type>()),
          rule_matchers(std::make_shared<typename decltype(rule_matchers)::element_type>()),
          exclusion_matchers(
              std::make_shared<typename decltype(exclusion_matchers)::element_type>()),
          scanners(std::make_shared<typename decltype(scanners)::element_type>()),
          actions(std::make_shared<typename decltype(actions)::element_type>())
    {
        // Prealloc to ensure pointers to rules are valid
        // TODO this is hacky, fix it
        base_rules->reserve(32);
        user_rules->reserve(32);
    }

    core_rule *insert_base_rule(core_rule &&rule)
    {
        return &base_rules->emplace_back(std::move(rule));
    }

    core_rule *insert_user_rule(core_rule &&rule)
    {
        return &user_rules->emplace_back(std::move(rule));
    }

    template <typename T> void insert_filter(T &&filter)
    {
        if constexpr (std::is_same_v<T, rule_filter>) {
            rule_filters->emplace_back(std::forward<T>(filter));
        } else {
            input_filters->emplace_back(std::forward<T>(filter));
        }
    }

    void insert_preprocessor(std::unique_ptr<base_processor> &&proc)
    {
        preprocessors->emplace_back(std::move(proc));
    }

    void insert_postprocessor(std::unique_ptr<base_processor> &&proc)
    {
        postprocessors->emplace_back(std::move(proc));
    }

    [[nodiscard]] std::shared_ptr<ddwaf::ruleset> build() const
    {
        auto ruleset = std::make_shared<ddwaf::ruleset>();
        ruleset->obfuscator = std::make_shared<ddwaf::match_obfuscator>();
        ruleset->address_table = global_address_table();

        ruleset->insert_preprocessors(preprocessors);
        ruleset->insert_rules(base_rules, user_rules);
        ruleset->insert_filters(rule_filters);
        ruleset->insert_filters(input_filters);
        ruleset->insert_postprocessors(postprocessors);

        ruleset->rule_matchers = rule_matchers;
        ruleset->exclusion_matchers = exclusion_matchers;
        ruleset->scanners = scanners;
        ruleset->actions = actions;

        return ruleset;
    }

    std::shared_ptr<std::vector<std::unique_ptr<base_processor>>> preprocessors;
    std::shared_ptr<std::vector<std::unique_ptr<base_processor>>> postprocessors;

    std::shared_ptr<std::vector<rule_filter>> rule_filters;
    std::shared_ptr<std::vector<input_filter>> input_filters;

    std::shared_ptr<std::vector<core_rule>> base_rules;
    std::shared_ptr<std::vector<core_rule>> user_rules;

    std::shared_ptr<matcher_mapper> rule_matchers;
    std::shared_ptr<matcher_mapper> exclusion_matchers;

    std::shared_ptr<std::vector<scanner>> scanners;
    std::shared_ptr<action_mapper> actions;
};

} // namespace ddwaf::test
