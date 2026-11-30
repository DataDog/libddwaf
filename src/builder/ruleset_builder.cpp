// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.
//
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "builder/action_mapper_builder.hpp"
#include "builder/matcher_builder.hpp"
#include "builder/processor_builder.hpp"
#include "builder/rule_builder.hpp"
#include "clock.hpp"
#include "configuration/common/configuration.hpp"
#include "context_allocator.hpp"
#include "exception.hpp"
#include "exclusion/input_filter.hpp"
#include "exclusion/rule_filter.hpp"
#include "expression.hpp"
#include "indexer.hpp"
#include "log.hpp"
#include "matcher/base.hpp"
#include "memory_resource.hpp"
#include "object.hpp"
#include "object_store.hpp"
#include "processor/base.hpp"
#include "rule.hpp"
#include "ruleset.hpp"
#include "ruleset_builder.hpp"
#include "scanner.hpp"

namespace ddwaf {

namespace {

template <typename T>
std::set<T *> resolve_references(
    const std::vector<reference_spec> &references, const indexer<T> &rules)
{
    std::set<T *> rule_refs;
    if (!references.empty()) {
        for (const auto &ref : references) {
            if (ref.type == reference_type::id) {
                auto *rule = rules.find_by_id(ref.ref_id);
                if (rule == nullptr) {
                    continue;
                }
                rule_refs.emplace(rule);
            } else if (ref.type == reference_type::tags) {
                auto current_refs = rules.find_by_tags(ref.tags);
                rule_refs.merge(current_refs);
            }
        }
    } else {
        // An empty rules reference applies to all rules
        for (const auto &[id, rule] : rules) { rule_refs.emplace(rule); }
    }
    return rule_refs;
}

// The static context store contains the context.* addresses, built from the
// context provided in the configuration, which are used to evaluate the
// context conditions of each rule at build time.
class static_context_evaluator {
public:
    explicit static_context_evaluator(const std::shared_ptr<const context_spec> &spec)
        : guard_(memory::get_default_resource()), has_context_(spec != nullptr)
    {
        if (!has_context_) {
            return;
        }

        auto *alloc = memory::get_default_resource();
        auto root = owned_object::make_map(alloc);
        if (spec->language.has_value()) {
            root.emplace("context.language", owned_object::make_string(*spec->language, alloc));
        }
        if (spec->language_version.has_value()) {
            root.emplace("context.language_version",
                owned_object::make_string(*spec->language_version, alloc));
        }
        if (spec->dependencies.has_value()) {
            auto deps = owned_object::make_map(spec->dependencies->size(), alloc);
            for (const auto &[name, version] : *spec->dependencies) {
                deps.emplace(name, owned_object::make_string(version, alloc));
            }
            root.emplace("context.dependencies", std::move(deps));
        }
        store_.insert_and_apply(std::move(root));
    }

    // Returns true if the rule can apply to this process, i.e. it has no
    // context conditions or all of them are satisfied by the static context.
    // Without a static context, rules with context conditions can't be proven
    // to apply, so they are discarded.
    bool applies(std::string_view id, const rule_spec &spec)
    {
        if (!spec.context_expr || spec.context_expr->empty()) {
            return true;
        }

        if (!has_context_) {
            DDWAF_DEBUG("Discarding rule '{}': context required but not provided", id);
            return false;
        }

        expression::cache_type cache;
        auto deadline = endless_timer();
        if (!spec.context_expr->eval(cache, store_, {}, {}, deadline)) {
            DDWAF_DEBUG("Discarding rule '{}': context conditions not satisfied", id);
            return false;
        }
        return true;
    }

    static_context_evaluator(const static_context_evaluator &) = delete;
    static_context_evaluator(static_context_evaluator &&) = delete;
    static_context_evaluator &operator=(const static_context_evaluator &) = delete;
    static_context_evaluator &operator=(static_context_evaluator &&) = delete;
    ~static_context_evaluator() = default;

protected:
    // The store and condition caches use the context allocator, the guard must
    // outlive them, so it's declared first.
    memory::memory_resource_guard guard_;
    bool has_context_;
    object_store store_;
};

} // namespace

std::shared_ptr<ruleset> ruleset_builder::build(
    const configuration_spec &global_config, change_set current_changes)
{
    // A change in the static context may change which rules apply
    constexpr static change_set base_rule_update =
        change_set::rules | change_set::rule_overrides | change_set::actions | change_set::context;
    constexpr static change_set custom_rule_update =
        change_set::custom_rules | change_set::actions | change_set::context;
    constexpr static change_set filters_update =
        base_rule_update | custom_rule_update | change_set::filters;
    constexpr static change_set processors_update =
        change_set::processors | change_set::scanners | change_set::processor_overrides;

    if (!actions_ || contains(current_changes, change_set::actions)) {
        action_mapper_builder mapper_builder;
        for (const auto &[id, spec] : global_config.actions) {
            mapper_builder.set_action(id, spec.type_str, spec.parameters);
        }
        actions_ = mapper_builder.build_shared();
    }

    // Rules whose context conditions aren't satisfied by the static context
    // are discarded before building, for both base and user rules.
    std::optional<static_context_evaluator> context_evaluator;
    if (!final_base_rules_ || !final_user_rules_ ||
        contains(current_changes, base_rule_update | custom_rule_update)) {
        context_evaluator.emplace(global_config.context);
    }

    // When a configuration with 'rules' or 'rules_override' is received, we
    // need to regenerate the ruleset from the base rules as we want to ensure
    // that there are no side-effects on running contexts.
    if (!final_base_rules_ || contains(current_changes, base_rule_update)) {
        std::vector<rule_builder> rule_builders;
        rule_builders.reserve(global_config.base_rules.size());

        indexer<rule_builder> rule_builder_index;

        // Initially, new rules are generated from their spec
        for (const auto &[id, spec] : global_config.base_rules) {
            if (!context_evaluator->applies(id, spec)) {
                continue;
            }
            rule_builders.emplace_back(id, spec);
            rule_builder_index.emplace(&rule_builders.back());
        }

        // Overrides only impact base rules since user rules can already be modified by the user
        for (const auto &[id, ovrd] : global_config.rule_overrides_by_tags) {
            auto rule_builder_targets = resolve_references(ovrd.targets, rule_builder_index);
            for (const auto &rule_builder_ptr : rule_builder_targets) {
                rule_builder_ptr->apply_override(ovrd);
            }
        }

        for (const auto &[id, ovrd] : global_config.rule_overrides_by_id) {
            auto rule_builder_targets = resolve_references(ovrd.targets, rule_builder_index);
            for (const auto &rule_builder_ptr : rule_builder_targets) {
                rule_builder_ptr->apply_override(ovrd);
            }
        }

        std::vector<core_rule> rules;
        rules.reserve(rule_builders.size());
        for (auto &builder : rule_builders) {
            if (builder.is_enabled()) {
                rules.emplace_back(builder.build(*actions_));
            }
        }
        final_base_rules_ = std::make_shared<const std::vector<core_rule>>(std::move(rules));
    }

    if (!final_user_rules_ || contains(current_changes, custom_rule_update)) {
        // Initially, new rules are generated from their spec
        std::vector<core_rule> rules;
        rules.reserve(global_config.user_rules.size());
        for (const auto &[id, spec] : global_config.user_rules) {
            if (!context_evaluator->applies(id, spec)) {
                continue;
            }
            rule_builder builder{id, spec};
            if (builder.is_enabled()) {
                rules.emplace_back(builder.build(*actions_));
            }
        }
        final_user_rules_ = std::make_shared<const std::vector<core_rule>>(std::move(rules));
    }

    // Release the static context store and its memory resource guard
    context_evaluator.reset();

    if (contains(current_changes, base_rule_update | custom_rule_update)) {
        rule_index_.clear();
        for (const auto &rule : *final_base_rules_) { rule_index_.emplace(&rule); }
        for (const auto &rule : *final_user_rules_) { rule_index_.emplace(&rule); }
    }

    // Generate rule filters targetting all final rules
    if (!rule_filters_ || contains(current_changes, filters_update)) {
        // First generate rule filters
        std::vector<rule_filter> filters;
        filters.reserve(global_config.rule_filters.size());
        for (const auto &[id, filter] : global_config.rule_filters) {
            auto rule_targets = resolve_references(filter.targets, rule_index_);
            filters.emplace_back(
                id, filter.expr, std::move(rule_targets), filter.on_match, filter.custom_action);
        }
        rule_filters_ = std::make_shared<const std::vector<rule_filter>>(std::move(filters));
    }

    // Generate input filters targetting all final rules
    if (!input_filters_ || contains(current_changes, filters_update)) {
        // Finally input filters
        std::vector<input_filter> filters;
        filters.reserve(global_config.input_filters.size());
        for (const auto &[id, filter] : global_config.input_filters) {
            auto rule_targets = resolve_references(filter.targets, rule_index_);
            filters.emplace_back(id, filter.expr, std::move(rule_targets), filter.filter);
        }
        input_filters_ = std::make_shared<const std::vector<input_filter>>(std::move(filters));
    }

    // Generate new scanners
    if (!scanners_ || contains(current_changes, change_set::scanners)) {
        std::vector<scanner> new_scanners;
        new_scanners.reserve(global_config.scanners.size());
        for (const auto &[id, scnr] : global_config.scanners) { new_scanners.emplace_back(scnr); }

        scanner_index_.clear();
        scanners_ = std::make_shared<const std::vector<scanner>>(std::move(new_scanners));
        for (const auto &scnr : *scanners_) { scanner_index_.emplace(&scnr); }
    }

    // Generate new processors
    if (!preprocessors_ || !postprocessors_ || contains(current_changes, processors_update)) {
        // Generate builders
        std::vector<processor_builder> preproc_builders;
        std::vector<processor_builder> postproc_builders;
        for (const auto &[id, spec] : global_config.processors) {
            if (spec.evaluate) {
                preproc_builders.emplace_back(id, spec);
            } else {
                postproc_builders.emplace_back(id, spec);
            }
        }

        // Since processors don't have tags, we can use a hash table instead
        std::unordered_map<std::string_view, processor_builder *> proc_builder_index;
        proc_builder_index.reserve(preproc_builders.size() + postproc_builders.size());
        for (auto &builder : preproc_builders) {
            proc_builder_index.emplace(builder.get_id(), &builder);
        }
        for (auto &builder : postproc_builders) {
            proc_builder_index.emplace(builder.get_id(), &builder);
        }

        // Apply overrides
        for (const auto &[id, ovrd] : global_config.processor_overrides) {
            for (const auto &target : ovrd.targets) {
                auto builder_it = proc_builder_index.find(target.ref_id);
                if (builder_it != proc_builder_index.end()) {
                    builder_it->second->apply_override(ovrd);
                }
            }
        }

        std::vector<std::unique_ptr<base_processor>> preprocessors;
        std::vector<std::unique_ptr<base_processor>> postprocessors;

        preprocessors.reserve(preproc_builders.size());
        postprocessors.reserve(postproc_builders.size());

        for (auto &builder : preproc_builders) {
            preprocessors.emplace_back(builder.build(scanner_index_));
        }
        for (auto &builder : postproc_builders) {
            postprocessors.emplace_back(builder.build(scanner_index_));
        }

        preprocessors_ = std::make_shared<const std::vector<std::unique_ptr<base_processor>>>(
            std::move(preprocessors));
        postprocessors_ = std::make_shared<const std::vector<std::unique_ptr<base_processor>>>(
            std::move(postprocessors));
    }

    if (!rule_matchers_ || contains(current_changes, change_set::rule_data)) {
        matcher_mapper matchers;
        matchers.reserve(global_config.rule_data.size());
        for (const auto &[id, spec] : global_config.rule_data) {
            matchers.emplace(id, matcher_builder::build(spec));
        }
        rule_matchers_ = std::make_shared<matcher_mapper>(std::move(matchers));
    }

    if (!exclusion_matchers_ || contains(current_changes, change_set::exclusion_data)) {
        matcher_mapper matchers;
        matchers.reserve(global_config.rule_data.size());
        for (const auto &[id, spec] : global_config.exclusion_data) {
            matchers.emplace(id, matcher_builder::build(spec));
        }
        exclusion_matchers_ = std::make_shared<matcher_mapper>(std::move(matchers));
    }

    if (contains(current_changes, change_set::obfuscator)) {
        obfuscator_ = global_config.obfuscator;
    }

    auto rs = std::make_shared<ruleset>();
    rs->insert_rules(final_base_rules_, final_user_rules_);
    rs->insert_filters(rule_filters_);
    rs->insert_filters(input_filters_);
    rs->insert_preprocessors(preprocessors_);
    rs->insert_postprocessors(postprocessors_);
    rs->rule_matchers = rule_matchers_;
    rs->exclusion_matchers = exclusion_matchers_;
    rs->scanners = scanners_;
    rs->actions = actions_;
    rs->obfuscator = obfuscator_;

    // An instance is valid if it contains primitives with side-effects, such as
    // rules or postprocessors.
    if (rs->base_rules->empty() && rs->user_rules->empty() && rs->postprocessors->empty()) {
        DDWAF_WARN("No valid rules or postprocessors found");
        throw incomplete_ruleset();
    }

    return rs;
}

} // namespace ddwaf
