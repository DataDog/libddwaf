// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "matcher/exact_match.hpp"
#include "module_category.hpp"
#include "rule_selection.hpp"
#include "ruleset.hpp"

#include "common/gtest_utils.hpp"

using namespace ddwaf;
using namespace ddwaf::test;

namespace {

core_rule make_rule(const std::string &id, const std::vector<std::string> &targets,
    const std::string &module = "waf", std::vector<rule_attribute> attributes = {},
    core_rule::source_type source = core_rule::source_type::base)
{
    test::expression_builder builder(targets.size());
    for (const auto &target : targets) {
        builder.start_condition();
        builder.add_argument();
        builder.add_target(target);
        builder.end_condition<matcher::exact_match>(std::vector<std::string>{"value"});
    }

    return core_rule{id, id, {{"type", "type"}, {"category", "category"}, {"module", module}},
        builder.build(), {}, std::move(attributes), source};
}

std::shared_ptr<ruleset> make_ruleset(
    std::vector<core_rule> &&base, std::vector<core_rule> &&user = {})
{
    auto rs = std::make_shared<ruleset>();
    rs->insert_rules(std::make_shared<std::vector<core_rule>>(std::move(base)),
        std::make_shared<std::vector<core_rule>>(std::move(user)));
    return rs;
}

constexpr auto module_index(rule_module_category category)
{
    return static_cast<uint32_t>(category);
}

// Positions of the rules of the module selected by the targets
std::vector<std::size_t> select(
    const ruleset &rs, rule_module_category category, std::vector<std::string> targets)
{
    rule_selection selection{rs.rule_index};
    for (const auto &target : targets) { selection.add(get_target_index(target)); }

    const auto module = module_index(category);
    const auto size = rs.rule_modules[module].size();
    const auto selected = selection.module_rules(module);

    std::vector<std::size_t> positions;
    for (auto i = selected.next(0, size); i < size; i = selected.next(i + 1, size)) {
        positions.emplace_back(i);
    }
    return positions;
}

using positions = std::vector<std::size_t>;

TEST(TestRuleSelection, EmptyIndex)
{
    const rule_selection::index index;
    rule_selection selection{index};
    selection.add(get_target_index("server.request.query"));
    EXPECT_TRUE(selection.empty());
}

TEST(TestRuleSelection, UnknownTarget)
{
    std::vector<core_rule> rules;
    rules.emplace_back(make_rule("id", {"server.request.query"}));
    auto rs = make_ruleset(std::move(rules));

    rule_selection selection{rs->rule_index};
    EXPECT_TRUE(selection.empty());
    selection.add(get_target_index("server.request.body"));
    EXPECT_TRUE(selection.empty());
    selection.add(get_target_index("server.request.query"));
    EXPECT_FALSE(selection.empty());
}

TEST(TestRuleSelection, SingleRuleMultipleTargets)
{
    std::vector<core_rule> rules;
    rules.emplace_back(make_rule("id", {"server.request.query", "server.request.body"}));
    auto rs = make_ruleset(std::move(rules));

    EXPECT_EQ(select(*rs, rule_module_category::waf, {"server.request.query"}), positions{0});
    EXPECT_EQ(select(*rs, rule_module_category::waf, {"server.request.body"}), positions{0});
    EXPECT_EQ(
        select(*rs, rule_module_category::waf, {"server.request.query", "server.request.body"}),
        positions{0});
}

TEST(TestRuleSelection, RulesAcrossModules)
{
    std::vector<core_rule> rules;
    rules.emplace_back(make_rule("waf", {"http.client_ip"}));
    rules.emplace_back(make_rule("rasp", {"server.io.fs.file", "http.client_ip"}, "rasp"));
    rules.emplace_back(make_rule("acl", {"http.client_ip"}, "network-acl"));
    auto rs = make_ruleset(std::move(rules));

    for (auto category : {rule_module_category::network_acl, rule_module_category::rasp,
             rule_module_category::waf}) {
        EXPECT_EQ(select(*rs, category, {"http.client_ip"}), positions{0});
    }

    EXPECT_EQ(select(*rs, rule_module_category::rasp, {"server.io.fs.file"}), positions{0});
    EXPECT_EQ(select(*rs, rule_module_category::waf, {"server.io.fs.file"}), positions{});
    EXPECT_EQ(select(*rs, rule_module_category::network_acl, {"server.io.fs.file"}), positions{});
}

TEST(TestRuleSelection, RulePositionsMatchModuleOrder)
{
    // The WAF module evaluates user rules before base rules
    std::vector<core_rule> base;
    base.emplace_back(make_rule("base", {"server.request.query"}));
    std::vector<core_rule> user;
    user.emplace_back(
        make_rule("user", {"server.request.body"}, "waf", {}, core_rule::source_type::user));
    auto rs = make_ruleset(std::move(base), std::move(user));

    const auto &waf = rs->rule_modules[module_index(rule_module_category::waf)];
    ASSERT_EQ(waf.get_rules().size(), 2);
    EXPECT_EQ(waf.get_rules()[0]->get_id(), "user");
    EXPECT_EQ(waf.get_rules()[1]->get_id(), "base");

    EXPECT_EQ(select(*rs, rule_module_category::waf, {"server.request.body"}), positions{0});
    EXPECT_EQ(select(*rs, rule_module_category::waf, {"server.request.query"}), positions{1});
}

TEST(TestRuleSelection, MoreRulesThanWordBits)
{
    std::vector<core_rule> rules;
    for (unsigned i = 0; i < 130; ++i) {
        // Every rule references the common target, odd rules the odd target
        std::vector<std::string> targets{"common"};
        if (i % 2 == 1) {
            targets.emplace_back("odd");
        }
        rules.emplace_back(make_rule("id" + std::to_string(i), targets));
    }
    auto rs = make_ruleset(std::move(rules));

    positions all(130);
    for (std::size_t i = 0; i < all.size(); ++i) { all[i] = i; }
    EXPECT_EQ(select(*rs, rule_module_category::waf, {"common"}), all);

    // Rules are all equivalent, so their position within the module may not
    // match their insertion order, but 65 of them reference the odd target
    const auto &waf = rs->rule_modules[module_index(rule_module_category::waf)];
    const auto odd = select(*rs, rule_module_category::waf, {"odd"});
    EXPECT_EQ(odd.size(), 65);
    for (auto i : odd) {
        const auto id = std::stoul(std::string{waf.get_rules()[i]->get_id().substr(2)});
        EXPECT_EQ(id % 2, 1) << i;
    }
}

TEST(TestRuleSelection, ManyTargets)
{
    std::vector<core_rule> rules;
    for (unsigned i = 0; i < 100; ++i) {
        rules.emplace_back(
            make_rule("id" + std::to_string(i), {"target" + std::to_string(i), "common"}));
    }
    auto rs = make_ruleset(std::move(rules));

    const auto &waf = rs->rule_modules[module_index(rule_module_category::waf)];
    for (std::size_t i = 0; i < waf.get_rules().size(); ++i) {
        // The rule's id identifies its target
        const auto target = "target" + std::string{waf.get_rules()[i]->get_id().substr(2)};
        EXPECT_EQ(select(*rs, rule_module_category::waf, {target}), positions{i});
    }
    EXPECT_EQ(select(*rs, rule_module_category::waf, {"common"}).size(), 100);
    EXPECT_EQ(select(*rs, rule_module_category::waf, {"target100"}), positions{});
}

TEST(TestRuleSelection, AttributeTargets)
{
    std::vector<rule_attribute> attributes;
    attributes.emplace_back(
        rule_attribute{.value_or_target = rule_attribute::input_target{.name = "usr.id",
                           .index = get_target_index("usr.id"),
                           .key_path = {}},
            .key = "attr"});

    std::vector<core_rule> rules;
    rules.emplace_back(make_rule("id", {"server.request.query"}, "waf", std::move(attributes)));
    auto rs = make_ruleset(std::move(rules));

    // The index covers the same targets as the ruleset's rule addresses
    EXPECT_EQ(rs->rule_addresses.size(), 2);
    for (const auto &[target, name] : rs->rule_addresses) {
        EXPECT_EQ(select(*rs, rule_module_category::waf, {name}), positions{0}) << name;
    }
}

TEST(TestSelectedRules, Next)
{
    const std::vector<uint64_t> words{uint64_t{1} << 3 | uint64_t{1} << 63, 0, 0b100};
    const selected_rules selected{words};

    EXPECT_EQ(selected.next(0, 140), 3);
    EXPECT_EQ(selected.next(3, 140), 3);
    EXPECT_EQ(selected.next(4, 140), 63);
    // Skips a whole empty word
    EXPECT_EQ(selected.next(64, 140), 130);
    EXPECT_EQ(selected.next(131, 140), 140);
    // The end bounds the search, as for a collection of the module
    EXPECT_EQ(selected.next(4, 63), 63);
    EXPECT_EQ(selected.next(0, 3), 3);
}

} // namespace
