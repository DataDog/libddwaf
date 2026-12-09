// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <array>
#include <cstddef>
#include <iterator>
#include <memory>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include "attribute_collector.hpp"
#include "clock.hpp"
#include "evaluation_engine.hpp"
#include "exception.hpp"
#include "exclusion/common.hpp"
#include "exclusion/input_filter.hpp"
#include "exclusion/rule_filter.hpp"
#include "log.hpp"
#include "module.hpp"
#include "object.hpp"
#include "object_store.hpp"
#include "processor/base.hpp"
#include "rule.hpp"
#include "rule_selection.hpp"
#include "serializer.hpp"
#include "target_address.hpp"
#include "utils.hpp"

namespace ddwaf {

namespace {

// This function adds the waf.context.event "virtual" address, specifically
// meant to be used to tryigger post-processors when there has been an event
// during the lifecycle of the context.
//
// Returns the index of the address if it has been registered now, as opposed
// to by a previous evaluation.
std::optional<target_index> set_context_event_address(object_store &store)
{
    static const std::string_view event_addr = "waf.context.event";
    static auto event_addr_idx = get_target_index(event_addr);

    if (store.has_target(event_addr_idx)) {
        return std::nullopt;
    }

    store.insert_and_apply(event_addr_idx, event_addr, owned_object::make_boolean(true));
    return event_addr_idx;
}

void collect_attributes(const object_store &store, const std::vector<rule_result> &results,
    attribute_collector &collector)
{

    // First collect any pending attributes from previous runs
    collector.collect_pending(store);

    for (const auto &result : results) {
        for (const auto &attr : result.attributes.get()) {
            std::visit(
                [&](const auto &value) {
                    using value_type = std::decay_t<decltype(value)>;

                    if constexpr (std::is_same_v<value_type, rule_attribute::input_target>) {
                        collector.collect(store, value.index, value.key_path, attr.key);
                    } else {
                        collector.insert(attr.key, value);
                    }
                },
                attr.value_or_target);
        }
    }
}

} // namespace

std::pair<bool, owned_object> evaluation_engine::eval(timer &deadline)
{
    result_serializer serializer(ruleset_->obfuscator.get(), *ruleset_->actions, output_alloc_);

    // Generate result object once relevant checks have been made
    auto [result_object, output] = serializer.initialise_result_object();

    // Once evaluation finishes (on any exit path, including a timeout) flush any
    // input batches left unevaluated and reset the new-target set so that the
    // next eval can identify new targets.
    auto on_exit = defer([this]() { input_batches_.flush(store_); });

    std::vector<rule_result> all_results;
    std::size_t batches_evaluated = 0;
    bool event_addr_added = false;

    // Each queued input batch is evaluated as if it were a separate eval call,
    // draining the queue one batch at a time.
    while (input_batches_.next_batch(store_)) {
        std::vector<rule_result> results;
        auto verdict = rule_verdict::none;
        try {
            // Evaluate preprocessors first in their own try-catch, if there's a
            // timeout we still need to evaluate rules unaffected by it.
            eval_preprocessors(deadline);
            // NOLINTNEXTLINE(bugprone-empty-catch)
        } catch (const ddwaf::timeout_exception &) {}

        try {
            // Only the rules referencing a target registered in this batch (an
            // input or a preprocessor output) are evaluated
            const rule_selection selection{ruleset_->rule_index, store_.new_targets()};
            const bool should_eval_filters = !selection.empty() || check_new_filter_targets();

            if (should_eval_filters) {
                // Filters need to be evaluated even if rules don't, otherwise it'll
                // break the current condition cache mechanism which requires knowing
                // if an address is new to this run.
                const auto &policy = eval_filters(deadline);

                if (!selection.empty()) {
                    verdict = eval_rules(selection, policy, results, deadline);
                    if (!event_addr_added && !results.empty()) {
                        event_addr_added = true;
                        // The rules referencing waf.context.event are evaluated
                        // right away, as a later batch wouldn't select them
                        auto event_target = set_context_event_address(store_);
                        if (event_target.has_value() && verdict != rule_verdict::block) {
                            const rule_selection event_selection{
                                ruleset_->rule_index, std::array{*event_target}};
                            if (!event_selection.empty()) {
                                verdict = eval_rules(event_selection, policy, results, deadline);
                            }
                        }
                    }
                }
            }

            eval_postprocessors(deadline);
            ++batches_evaluated;
            // NOLINTNEXTLINE(bugprone-empty-catch)
        } catch (const ddwaf::timeout_exception &) {}

        collect_attributes(store_, results, collector_);

        if (!results.empty()) {
            all_results.insert(all_results.end(), std::make_move_iterator(results.begin()),
                std::make_move_iterator(results.end()));
        }

        if (deadline.expired() || verdict == rule_verdict::block) {
            break;
        }
    }

    output.evaluated = owned_object::make_unsigned(batches_evaluated);

    // Collect pending attributes, this will check if any new attributes are
    // available (e.g. from a postprocessor) and return a map of all attributes
    // generated during this call.
    // object::assign(result.attributes, collector_.collect_pending(store));
    serializer.serialize(all_results, collector_, deadline, output);
    return {!output.attributes.empty() || !output.actions.empty() || !output.events.empty(),
        std::move(result_object)};
}

void evaluation_engine::eval_preprocessors(timer &deadline)
{
    DDWAF_DEBUG("Evaluating preprocessors");

    for (const auto &preproc : *ruleset_->preprocessors) {
        if (deadline.expired()) {
            DDWAF_INFO("Ran out of time while evaluating preprocessors");
            throw timeout_exception();
        }

        auto it = cache_.processors.find(preproc.get());
        if (it == cache_.processors.end()) {
            auto [new_it, res] = cache_.processors.emplace(preproc.get(), processor_cache{});
            it = new_it;
        }

        preproc->eval(store_, collector_, it->second, output_alloc_, deadline);
    }
}

void evaluation_engine::eval_postprocessors(timer &deadline)
{
    DDWAF_DEBUG("Evaluating postprocessors");

    for (const auto &postproc : *ruleset_->postprocessors) {
        if (deadline.expired()) {
            DDWAF_INFO("Ran out of time while evaluating postprocessors");
            throw timeout_exception();
        }

        auto it = cache_.processors.find(postproc.get());
        if (it == cache_.processors.end()) {
            auto [new_it, res] = cache_.processors.emplace(postproc.get(), processor_cache{});
            it = new_it;
        }

        postproc->eval(store_, collector_, it->second, output_alloc_, deadline);
    }
}

exclusion_policy &evaluation_engine::eval_filters(timer &deadline)
{
    DDWAF_DEBUG("Evaluating rule filters");

    for (const auto &filter : *ruleset_->rule_filters) {
        if (deadline.expired()) {
            DDWAF_INFO("Ran out of time while evaluating rule filters");
            throw timeout_exception();
        }

        auto it = cache_.rule_filters.find(&filter);
        if (it == cache_.rule_filters.end()) {
            auto [new_it, res] = cache_.rule_filters.emplace(&filter, rule_filter::cache_type{});
            it = new_it;
        }

        rule_filter::cache_type &cache = it->second;
        auto exclusion = filter.match(store_, cache, *ruleset_->exclusion_matchers, deadline);
        if (exclusion.has_value()) {
            for (const auto &rule : exclusion->rules) {
                cache_.exclusions.add_rule_exclusion(rule, exclusion->mode, exclusion->action);
            }
        }
    }

    DDWAF_DEBUG("Evaluating input filters");

    for (const auto &filter : *ruleset_->input_filters) {
        if (deadline.expired()) {
            DDWAF_INFO("Ran out of time while evaluating input filters");
            throw timeout_exception();
        }

        auto it = cache_.input_filters.find(&filter);
        if (it == cache_.input_filters.end()) {
            auto [new_it, res] = cache_.input_filters.emplace(&filter, input_filter::cache_type{});
            it = new_it;
        }

        input_filter::cache_type &cache = it->second;
        auto exclusion = filter.match(store_, cache, *ruleset_->exclusion_matchers, deadline);
        if (exclusion.has_value()) {
            for (const auto &rule : exclusion->rules) {
                cache_.exclusions.add_input_exclusion(rule, exclusion->objects);
            }
        }
    }

    return cache_.exclusions;
}

rule_verdict evaluation_engine::eval_rules(
    const exclusion_policy &policy, std::vector<rule_result> &results, timer &deadline)
{
    const rule_selection selection{ruleset_->rule_index, store_.new_targets()};
    if (selection.empty()) {
        return rule_verdict::none;
    }
    return eval_rules(selection, policy, results, deadline);
}

rule_verdict evaluation_engine::eval_rules(const rule_selection &selection,
    const exclusion_policy &policy, std::vector<rule_result> &results, timer &deadline)
{
    auto verdict = rule_verdict::none;
    for (std::size_t i = 0; i < ruleset_->rule_modules.size(); ++i) {
        const auto &mod = ruleset_->rule_modules[i];
        auto &cache = cache_.rule_modules[i];

        verdict = mod.eval(results, store_, cache, selection.module_rules(i), policy,
            *ruleset_->rule_matchers, deadline);
        if (verdict == rule_module::verdict_type::block) {
            break;
        }
    }
    return verdict;
}

} // namespace ddwaf
