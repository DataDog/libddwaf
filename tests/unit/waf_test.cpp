// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#include "builder/waf_builder.hpp"
#include "common/gtest_utils.hpp"
#include "waf.hpp"

using namespace ddwaf;
using namespace ddwaf::test;
using namespace std::literals;

namespace {

constexpr std::string_view base_dir = "unit";

ddwaf::waf build_instance(std::string_view rule_file)
{
    auto object = read_file<owned_object>(rule_file, base_dir);
    if (object.is_invalid()) {
        throw std::runtime_error("Invalid ruleset object");
    }

    raw_configuration ruleset{object};
    waf_builder builder{};

    ddwaf::ruleset_info info;
    auto res = builder.add_or_update("default", ruleset, info);

    if (!res) {
        throw std::runtime_error("Failed to load ruleset");
    }

    return builder.build();
}

TEST(TestWaf, RootAddresses)
{
    auto instance = build_instance("interface.yaml");

    std::set<std::string_view> available_addresses{"value1", "value2"};
    for (const auto *address : instance.get_root_addresses()) {
        EXPECT_NE(available_addresses.find(address), available_addresses.end());
    }
}

// Gives access to the ruleset of an instance
class waf_inspector : public ddwaf::waf {
public:
    explicit waf_inspector(ddwaf::waf instance) : ddwaf::waf(std::move(instance)) {}
    [[nodiscard]] const ruleset &get_ruleset() const { return *ruleset_; }
};

TEST(TestWaf, AddressTableOnlyHoldsUsedAddresses)
{
    waf_builder builder{};
    ddwaf::ruleset_info info;

    auto base_object = yaml_to_object<owned_object>(R"(
version: '2.1'
rules:
  - id: rule1
    name: rule1
    tags: {type: flow1, category: category1}
    conditions:
      - operator: match_regex
        parameters: {inputs: [{address: value1}], regex: rule1}
)");
    raw_configuration base_config{base_object};
    ASSERT_TRUE(builder.add_or_update("base", base_config, info));

    auto extra_object = yaml_to_object<owned_object>(R"(
custom_rules:
  - id: rule2
    name: rule2
    tags: {type: flow2, category: category2}
    conditions:
      - operator: match_regex
        parameters: {inputs: [{address: extra.address}], regex: rule2}
)");
    raw_configuration extra_config{extra_object};
    ASSERT_TRUE(builder.add_or_update("extra", extra_config, info));

    {
        const waf_inspector instance{builder.build()};
        const auto &table = *instance.get_ruleset().address_table;
        EXPECT_TRUE(table.find("extra.address").has_value());
        EXPECT_EQ(instance.get_root_addresses().size(), 2);
    }

    // The registry keeps the address of the removed configuration, but the
    // ruleset no longer uses it
    ASSERT_TRUE(builder.remove("extra"));
    waf_inspector instance{builder.build()};
    const auto &table = *instance.get_ruleset().address_table;
    EXPECT_FALSE(table.find("extra.address").has_value());
    EXPECT_EQ(table.find("waf.context.event"), 0);
    const auto value1 = table.find("value1");
    ASSERT_TRUE(value1.has_value());
    EXPECT_EQ(table.size(), *value1 + 1);

    const auto &root_addresses = instance.get_root_addresses();
    ASSERT_EQ(root_addresses.size(), 1);
    EXPECT_STREQ(root_addresses[0], "value1");

    // The unused address is ignored
    auto root = object_builder_da::map({{"value1", "rule1"}, {"extra.address", "rule2"}});
    auto ctx = instance.create_context(memory::get_default_resource());
    EXPECT_TRUE(ctx.insert_batch(std::move(root)));
    ddwaf::timer deadline{2s};
    auto [code, res] = ctx.eval(deadline);
    EXPECT_EQ(code, DDWAF_MATCH);
}

TEST(TestWaf, BasicContextRun)
{
    auto instance = build_instance("interface.yaml");

    auto root = object_builder_da::map({{"value1", "rule1"}});
    auto ctx = instance.create_context(memory::get_default_resource());

    EXPECT_TRUE(ctx.insert_batch(std::move(root)));
    ddwaf::timer deadline{2s};
    auto [code, res] = ctx.eval(deadline);
    EXPECT_EQ(code, DDWAF_MATCH);
}

TEST(TestWaf, AddressUniqueness)
{
    std::array<std::string_view, 36> addresses{"grpc.server.method", "grpc.server.request.message",
        "grpc.server.request.metadata", "grpc.server.response.message",
        "grpc.server.response.metadata.headers", "grpc.server.response.metadata.trailers",
        "grpc.server.response.status", "graphql.server.all_resolvers", "graphql.server.resolver",
        "http.client_ip", "server.request.body", "server.request.headers.no_cookies",
        "server.request.path_params", "server.request.query", "server.request.uri.raw",
        "server.request.trailers", "server.request.cookies", "server.response.body",
        "server.response.headers.no_cookies", "server.response.status", "usr.id", "usr.session_id",
        "waf.context.processor", "waf.context.event", "_dd.appsec.fp.http.endpoint",
        "_dd.appsec.fp.http.header", "_dd.appsec.fp.http.network",
        "_dd.appsec.fp.session"
        "_dd.appsec.s.req.body",
        "_dd.appsec.s.req.cookies", "_dd.appsec.s.req.query", "_dd.appsec.s.req.params",
        "_dd.appsec.s.res.body", "_dd.appsec.s.graphql.all_resolvers",
        "_dd.appsec.s.graphql.resolver", "_dd.appsec.s.req.headers", "_dd.appsec.s.res.headers"};

    std::unordered_set<std::size_t> indices;
    for (auto addr : addresses) {
        std::size_t hash = std::hash<std::string_view>()(addr);
        EXPECT_EQ(indices.find(hash), indices.end());
        indices.insert(hash);
    }
}

} // namespace
