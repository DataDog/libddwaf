// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include "common/gtest_utils.hpp"
#include "configuration/common/common.hpp"
#include "configuration/common/configuration.hpp"
#include "configuration/common/raw_configuration.hpp"
#include "configuration/configuration_manager.hpp"
#include "configuration/context_parser.hpp"
#include "configuration/rule_parser.hpp"

using namespace ddwaf;
using namespace ddwaf::test;

namespace {

TEST(TestContextParser, ParseFullContext)
{
    configuration_spec cfg;
    configuration_change_spec change;
    configuration_collector collector{change, cfg};
    ruleset_info::section_info section;

    auto object = yaml_to_object<owned_object>(
        R"({language: java, language_version: 17.0.9, dependencies: {'org.apache.logging.log4j:log4j-core': 2.14.1, 'org.springframework:spring-beans': 5.3.17}})");
    auto context = static_cast<raw_configuration::map>(raw_configuration(object));
    parse_context(context, collector, section);

    EXPECT_EQ(change.content, change_set::context);
    ASSERT_NE(cfg.context, nullptr);
    EXPECT_EQ(cfg.context->language, "java");
    EXPECT_EQ(cfg.context->language_version, "17.0.9");
    ASSERT_TRUE(cfg.context->dependencies.has_value());
    EXPECT_EQ(cfg.context->dependencies->size(), 2);
    EXPECT_EQ(cfg.context->dependencies->at("org.apache.logging.log4j:log4j-core"), "2.14.1");
    EXPECT_EQ(cfg.context->dependencies->at("org.springframework:spring-beans"), "5.3.17");

    auto diagnostics = section.to_object();
    auto root_map = static_cast<raw_configuration::map>(raw_configuration{diagnostics});
    EXPECT_EQ(at<raw_configuration::string_set>(root_map, "loaded"),
        (raw_configuration::string_set{"language", "language_version", "dependencies"}));
    EXPECT_TRUE(at<raw_configuration::string_set>(root_map, "failed").empty());
}

TEST(TestContextParser, ParseEmptyContext)
{
    configuration_spec cfg;
    configuration_change_spec change;
    configuration_collector collector{change, cfg};
    ruleset_info::section_info section;

    parse_context({}, collector, section);

    // An empty context is still a context, but all keys are absent
    EXPECT_EQ(change.content, change_set::context);
    ASSERT_NE(cfg.context, nullptr);
    EXPECT_FALSE(cfg.context->language.has_value());
    EXPECT_FALSE(cfg.context->language_version.has_value());
    EXPECT_FALSE(cfg.context->dependencies.has_value());
}

TEST(TestContextParser, InvalidKeysDontAffectValidOnes)
{
    configuration_spec cfg;
    configuration_change_spec change;
    configuration_collector collector{change, cfg};
    ruleset_info::section_info section;

    auto object = yaml_to_object<owned_object>(
        R"({language: {name: java}, language_version: 17.0.9, dependencies: [a, b], os: linux})");
    auto context = static_cast<raw_configuration::map>(raw_configuration(object));
    parse_context(context, collector, section);

    ASSERT_NE(cfg.context, nullptr);
    EXPECT_FALSE(cfg.context->language.has_value());
    EXPECT_EQ(cfg.context->language_version, "17.0.9");
    EXPECT_FALSE(cfg.context->dependencies.has_value());

    auto diagnostics = section.to_object();
    auto root_map = static_cast<raw_configuration::map>(raw_configuration{diagnostics});
    EXPECT_EQ(at<raw_configuration::string_set>(root_map, "loaded"),
        (raw_configuration::string_set{"language_version"}));
    EXPECT_EQ(at<raw_configuration::string_set>(root_map, "failed"),
        (raw_configuration::string_set{"language", "dependencies", "os"}));

    auto errors = at<raw_configuration::map>(root_map, "errors");
    EXPECT_EQ(errors.size(), 3);
    EXPECT_TRUE(errors.contains("unknown context key"));
    EXPECT_TRUE(errors.contains("bad cast, expected 'string', obtained 'map'"));
    EXPECT_TRUE(errors.contains("bad cast, expected 'map', obtained 'array'"));
}

TEST(TestContextParser, RuleConditionsArePartitioned)
{
    configuration_spec cfg;
    configuration_change_spec change;
    configuration_collector collector{change, cfg};
    ruleset_info::section_info section;

    auto rule_object = yaml_to_object<owned_object>(
        R"([{id: 1, name: rule1, tags: {type: rasp, category: c}, conditions: [
            {operator: equals, parameters: {inputs: [{address: context.language}], type: string, value: java}},
            {operator: match_regex, parameters: {inputs: [{address: '$hook[a.b.C.method, arg0]'}], regex: .*}},
            {operator: match_regex, parameters: {inputs: [{address: context.dependencies, key_path: ['g:a']}, {address: context.language_version}], regex: .*}},
            {operator: match_regex, parameters: {inputs: [{address: server.request.query}, {address: server.request.body}], regex: .*}}]},
           {id: 2, name: rule2, tags: {type: rasp, category: c}, conditions: [
            {operator: match_regex, parameters: {inputs: [{address: server.request.query}], regex: .*}}]}])");

    auto rule_array = static_cast<raw_configuration::vector>(raw_configuration(rule_object));
    parse_base_rules(rule_array, collector, section);

    ASSERT_EQ(cfg.base_rules.size(), 2);

    const auto &rule1 = cfg.base_rules["1"];
    ASSERT_NE(rule1.context_expr, nullptr);
    EXPECT_EQ(rule1.context_expr->size(), 2);
    EXPECT_EQ(rule1.expr->size(), 2);

    std::unordered_map<target_index, std::string> addresses;
    rule1.expr->get_addresses(addresses);
    EXPECT_EQ(addresses.size(), 3);
    for (const auto &[_, name] : addresses) { EXPECT_FALSE(is_context_address(name)); }

    // Rules without context conditions have no context expression
    const auto &rule2 = cfg.base_rules["2"];
    EXPECT_EQ(rule2.context_expr, nullptr);
    EXPECT_EQ(rule2.expr->size(), 1);
}

TEST(TestContextParser, ConfigurationManagerLifecycle)
{
    configuration_manager manager;

    auto java = yaml_to_object<owned_object>(R"({context: {language: java}})");
    auto python = yaml_to_object<owned_object>(R"({context: {language: python}})");

    {
        raw_configuration root{java};
        ruleset_info info;
        ASSERT_TRUE(manager.add_or_update("ctx", root, info));
        auto [cfg, changes] = manager.consolidate();
        EXPECT_EQ(changes, change_set::context);
        ASSERT_NE(cfg.context, nullptr);
        EXPECT_EQ(cfg.context->language, "java");
    }

    // A second context on a different path is rejected, the first one remains
    {
        raw_configuration root{python};
        ruleset_info info;
        EXPECT_FALSE(manager.add_or_update("other", root, info));
        auto [cfg, changes] = manager.consolidate();
        EXPECT_EQ(changes, change_set::none);
        ASSERT_NE(cfg.context, nullptr);
        EXPECT_EQ(cfg.context->language, "java");
    }

    // Updating the same path replaces the context
    {
        raw_configuration root{python};
        ruleset_info info;
        ASSERT_TRUE(manager.add_or_update("ctx", root, info));
        auto [cfg, changes] = manager.consolidate();
        EXPECT_EQ(changes, change_set::context);
        ASSERT_NE(cfg.context, nullptr);
        EXPECT_EQ(cfg.context->language, "python");
    }

    // Removing the path removes the context
    {
        ASSERT_TRUE(manager.remove("ctx"));
        auto [cfg, changes] = manager.consolidate();
        EXPECT_EQ(changes, change_set::context);
        EXPECT_EQ(cfg.context, nullptr);
    }

    // Now another path can provide it
    {
        raw_configuration root{python};
        ruleset_info info;
        ASSERT_TRUE(manager.add_or_update("other", root, info));
        auto [cfg, changes] = manager.consolidate();
        EXPECT_EQ(changes, change_set::context);
        ASSERT_NE(cfg.context, nullptr);
    }
}

} // namespace
