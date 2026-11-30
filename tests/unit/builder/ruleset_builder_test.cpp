// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include "builder/ruleset_builder.hpp"
#include "common/gtest_utils.hpp"
#include "configuration/common/raw_configuration.hpp"
#include "configuration/configuration_manager.hpp"

using namespace ddwaf;
using namespace ddwaf::test;

namespace {

constexpr auto rules_yaml = R"({version: '2.1',
    rules: [{id: java-rule, name: r, tags: {type: rasp, category: c}, conditions: [
                {operator: equals, parameters: {inputs: [{address: context.language}], type: string, value: java}},
                {operator: match_regex, parameters: {inputs: [{address: '$hook[java.hook]'}], regex: .*}}]},
            {id: generic, name: r, tags: {type: rasp, category: c}, conditions: [
                {operator: match_regex, parameters: {inputs: [{address: server.request.query}], regex: .*}}]}],
    custom_rules: [{id: custom-python, name: r, tags: {type: rasp, category: c}, conditions: [
                {operator: equals, parameters: {inputs: [{address: context.language}], type: string, value: python}},
                {operator: match_regex, parameters: {inputs: [{address: '$hook[python.hook]'}], regex: .*}}]},
            {id: custom, name: r, tags: {type: rasp, category: c}, conditions: [
                {operator: match_regex, parameters: {inputs: [{address: server.request.body}], regex: .*}}]}]})";

std::set<std::string_view> rule_ids(const std::vector<core_rule> &rules)
{
    std::set<std::string_view> ids;
    for (const auto &rule : rules) { ids.emplace(rule.get_id()); }
    return ids;
}

void add(configuration_manager &manager, const std::string &path, const char *yaml)
{
    auto object = yaml_to_object<owned_object>(yaml);
    raw_configuration root{object};
    ruleset_info info;
    ASSERT_TRUE(manager.add_or_update(path, root, info));
}

TEST(TestRulesetBuilder, StaticContextPrunesAndRebuildsRules)
{
    configuration_manager manager;
    ddwaf::ruleset_builder builder;

    add(manager, "rules", rules_yaml);

    std::shared_ptr<ruleset> no_context;
    {
        auto [cfg, changes] = manager.consolidate();
        no_context = builder.build(cfg, changes);
    }
    EXPECT_EQ(rule_ids(*no_context->base_rules), (std::set<std::string_view>{"generic"}));
    EXPECT_EQ(rule_ids(*no_context->user_rules), (std::set<std::string_view>{"custom"}));

    add(manager, "context", R"({context: {language: java}})");
    std::shared_ptr<ruleset> java;
    {
        auto [cfg, changes] = manager.consolidate();
        EXPECT_EQ(changes, change_set::context);
        java = builder.build(cfg, changes);
    }
    EXPECT_EQ(rule_ids(*java->base_rules), (std::set<std::string_view>{"generic", "java-rule"}));
    EXPECT_EQ(rule_ids(*java->user_rules), (std::set<std::string_view>{"custom"}));

    // The previous ruleset is unaffected
    EXPECT_EQ(rule_ids(*no_context->base_rules), (std::set<std::string_view>{"generic"}));

    add(manager, "context", R"({context: {language: python}})");
    std::shared_ptr<ruleset> python;
    {
        auto [cfg, changes] = manager.consolidate();
        python = builder.build(cfg, changes);
    }
    EXPECT_EQ(rule_ids(*python->base_rules), (std::set<std::string_view>{"generic"}));
    EXPECT_EQ(
        rule_ids(*python->user_rules), (std::set<std::string_view>{"custom", "custom-python"}));

    // Only the request-time conditions remain in the built rule
    {
        std::unordered_map<target_index, std::string> addresses;
        for (const auto &rule : *java->base_rules) { rule.get_addresses(addresses); }
        for (const auto &[_, name] : addresses) { EXPECT_FALSE(is_context_address(name)); }
        EXPECT_EQ(addresses.size(), 2);
    }
}

TEST(TestRulesetBuilder, UnrelatedChangesDontRebuildRules)
{
    configuration_manager manager;
    ddwaf::ruleset_builder builder;

    add(manager, "rules", rules_yaml);
    add(manager, "context", R"({context: {language: java}})");

    std::shared_ptr<ruleset> first;
    {
        auto [cfg, changes] = manager.consolidate();
        first = builder.build(cfg, changes);
    }

    // A change unrelated to rules or the context reuses the built rules
    add(manager, "processors", R"({processors: []})");
    add(manager, "scanners",
        R"({scanners: [{id: s1, key: {operator: match_regex, parameters: {regex: x}}, tags: {type: t}}]})");
    {
        auto [cfg, changes] = manager.consolidate();
        EXPECT_FALSE(contains(changes, change_set::context));
        auto second = builder.build(cfg, changes);
        EXPECT_EQ(first->base_rules, second->base_rules);
        EXPECT_EQ(first->user_rules, second->user_rules);
    }

    // A context change regenerates both base and user rules
    add(manager, "context", R"({context: {language: java}})");
    {
        auto [cfg, changes] = manager.consolidate();
        auto third = builder.build(cfg, changes);
        EXPECT_NE(first->base_rules, third->base_rules);
        EXPECT_NE(first->user_rules, third->user_rules);
        EXPECT_EQ(rule_ids(*third->base_rules), rule_ids(*first->base_rules));
    }
}

} // namespace
