// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "common/gtest_utils.hpp"
#include "configuration/common/common.hpp"
#include "configuration/common/configuration.hpp"
#include "configuration/common/configuration_collector.hpp"
#include "configuration/common/raw_configuration.hpp"
#include "configuration/exclusion_parser.hpp"
#include "configuration/processor_parser.hpp"
#include "configuration/rule_parser.hpp"

using namespace ddwaf;
using namespace ddwaf::test;
using namespace std::literals;

namespace {

std::vector<std::string> warnings;

// The warnings logged when parsing the components, which must all be loaded
std::vector<std::string> parse(auto parser, const std::string &yaml)
{
    warnings.clear();
    ddwaf_set_log_cb([](DDWAF_LOG_LEVEL /*level*/, const char * /*function*/, const char * /*file*/,
                         unsigned /*line*/, const char *message,
                         uint64_t length) { warnings.emplace_back(message, length); },
        DDWAF_LOG_WARN);

    auto object = yaml_to_object<owned_object>(yaml);
    configuration_spec cfg;
    configuration_change_spec change;
    configuration_collector collector{change, cfg, test::global_address_registry()};
    ruleset_info::section_info section;
    const auto array = static_cast<raw_configuration::vector>(raw_configuration(object));
    parser(array, collector, section);

    ddwaf_set_log_cb(nullptr, DDWAF_LOG_OFF);

    auto diagnostics = section.to_object();
    const auto root = static_cast<raw_configuration::map>(raw_configuration{diagnostics});
    EXPECT_EQ(at<raw_configuration::string_set>(root, "loaded").size(), array.size());
    EXPECT_EQ(at<raw_configuration::map>(root, "warnings").size(), 0);
    return warnings;
}

void expect_warning(const std::vector<std::string> &logged, std::string_view component)
{
    ASSERT_EQ(logged.size(), 1);
    EXPECT_TRUE(logged[0].starts_with(component)) << logged[0];
    EXPECT_NE(logged[0].find("waf.context.event"), std::string::npos) << logged[0];
}

TEST(TestContextEventWarning, Rules)
{
    expect_warning(
        parse(parse_base_rules,
            R"([{id: 1, name: rule1, tags: {type: flow1, category: category1}, conditions: [{operator: exists, parameters: {inputs: [{address: waf.context.event}]}}]}, {id: 2, name: rule2, tags: {type: flow2, category: category2}, conditions: [{operator: exists, parameters: {inputs: [{address: arg1}]}}]}])"),
        "Rule '1' ");
    expect_warning(
        parse(parse_user_rules,
            R"([{id: 1, name: rule1, tags: {type: flow1, category: category1}, output: {attributes: {key: {address: waf.context.event}}}, conditions: [{operator: exists, parameters: {inputs: [{address: arg1}]}}]}])"),
        "Rule '1' ");
}

TEST(TestContextEventWarning, Filters)
{
    expect_warning(
        parse(parse_filters,
            R"([{id: 1, rules_target: [{rule_id: 2939}], conditions: [{operator: exists, parameters: {inputs: [{address: waf.context.event}]}}]}])"),
        "Filter '1' ");
    expect_warning(
        parse(parse_filters,
            R"([{id: 1, inputs: [{address: arg1}], conditions: [{operator: exists, parameters: {inputs: [{address: waf.context.event}]}}]}])"),
        "Filter '1' ");
    expect_warning(parse(parse_filters, R"([{id: 1, inputs: [{address: waf.context.event}]}])"),
        "Filter '1' ");
    EXPECT_TRUE(parse(parse_filters, R"([{id: 1, inputs: [{address: arg1}]}])").empty());
}

TEST(TestContextEventWarning, Processors)
{
    const auto processor = [](std::string_view input, bool evaluate) {
        return R"([{id: 1, generator: extract_schema, conditions: [{operator: exists, parameters: {inputs: [{address: waf.context.event}]}}], parameters: {mappings: [{inputs: [{address: )"s +
               std::string{input} +
               "}], output: out}]}, evaluate: " + (evaluate ? "true" : "false") +
               ", output: true}]";
    };
    expect_warning(parse(parse_processors, processor("in", true)), "Preprocessor '1' ");
    expect_warning(
        parse(parse_processors,
            R"([{id: 1, generator: extract_schema, parameters: {mappings: [{inputs: [{address: waf.context.event}], output: out}]}, evaluate: true, output: true}])"),
        "Preprocessor '1' ");

    // Postprocessors are what the address is meant for
    EXPECT_TRUE(parse(parse_processors, processor("in", false)).empty());
}

} // namespace
