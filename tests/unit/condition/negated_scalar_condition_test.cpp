// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#include "condition/negated_scalar_condition.hpp"
#include "exception.hpp"
#include "matcher/greater_than.hpp"
#include "matcher/lower_than.hpp"
#include "matcher/regex_match.hpp"
#include "utils.hpp"

#include <cmath>

#include "common/gtest_utils.hpp"

using namespace ddwaf;
using namespace ddwaf::test;
using namespace std::literals;

namespace {

template <typename... Args> condition_parameter gen_variadic_param(Args... addresses)
{
    return {{{std::string{addresses}, get_target_index(addresses)}...}};
}

TEST(TestNegatedScalarCondition, VariadicTargetInConstructor)
{
    EXPECT_THROW((negated_scalar_condition{std::make_unique<matcher::regex_match>(".*", 0, true),
                     {}, {gen_variadic_param("server.request.uri.raw", "server.request.query")}}),
        std::invalid_argument);
}

TEST(TestNegatedScalarCondition, TooManyAddressesInConstructor)
{
    EXPECT_THROW(
        (negated_scalar_condition{std::make_unique<matcher::regex_match>(".*", 0, true), {},
            {gen_variadic_param("server.request.uri.raw"),
                gen_variadic_param("server.request.query")}}),
        std::invalid_argument);
}

TEST(TestNegatedScalarCondition, NoAddressesInConstructor)
{
    EXPECT_THROW(
        (negated_scalar_condition{std::make_unique<matcher::regex_match>(".*", 0, true), {}, {}}),
        std::invalid_argument);
}

TEST(TestNegatedScalarCondition, NoMatch)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>(".*", 0, true), {},
        {gen_variadic_param("server.request.uri.raw")}};

    auto root = object_builder_da::map({{"server.request.uri.raw", "hello"}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
}

TEST(TestNegatedScalarCondition, NoMatchWithKeyPath)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {{{{.name = "server.request.uri.raw"s,
            .index = get_target_index("server.request.uri.raw"),
            .key_path = {"path", "to", "rome"}}}}}};

    auto root = object_builder_da::map({{"server.request.uri.raw",
        object_builder_da::map({{"path",
            object_builder_da::map({{"to",
                object_builder_da::map({{"object", object_builder_da::array({{"bye"}})}})}})}})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
}

TEST(TestNegatedScalarCondition, Timeout)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>(".*", 0, true), {},
        {gen_variadic_param("server.request.uri.raw")}};

    auto root = object_builder_da::map({{"server.request.uri.raw", "hello"}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{0s};
    condition_cache cache;
    EXPECT_THROW(cond.eval(cache, store, {}, {}, deadline), ddwaf::timeout_exception);
}

TEST(TestNegatedScalarCondition, SimpleMatch)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {gen_variadic_param("server.request.uri.raw")}};

    auto root = object_builder_da::map({{"server.request.uri.raw", "bye"}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    // Ensure the resolved value is the single one that didn't match
    ASSERT_TRUE(cache.match.has_value());
    EXPECT_STR(cache.match->args[0].resolved, "bye");
    EXPECT_STR(cache.match->highlights[0], "bye");
}

TEST(TestNegatedScalarCondition, SimpleMatchWithKeyPath)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {{{{.name = "server.request.uri.raw"s,
            .index = get_target_index("server.request.uri.raw"),
            .key_path = {"path", "to", "object"}}}}}};

    auto root = object_builder_da::map({{"server.request.uri.raw",
        object_builder_da::map({{"path",
            object_builder_da::map({{"to", object_builder_da::map({{"object", "bye"}})}})}})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    // Ensure the resolved value is the single one that didn't match
    ASSERT_TRUE(cache.match.has_value());
    EXPECT_STR(cache.match->args[0].resolved, "bye");
    EXPECT_EQ(cache.match->args[0].key_path.size(), 3);
    EXPECT_STR(cache.match->highlights[0], "bye");
}

TEST(TestNegatedScalarCondition, SingleValueArrayMatch)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {gen_variadic_param("server.request.uri.raw")}};

    auto root =
        object_builder_da::map({{"server.request.uri.raw", object_builder_da::array({"bye"})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    // Ensure the resolved value is the single one that didn't match
    ASSERT_TRUE(cache.match.has_value());
    EXPECT_STR(cache.match->args[0].resolved, "bye");
    EXPECT_EQ(cache.match->args[0].key_path.size(), 0);
    EXPECT_STR(cache.match->highlights[0], "bye");
}

TEST(TestNegatedScalarCondition, SingleValueArrayMatchWithKeyPath)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {{{{.name = "server.request.uri.raw"s,
            .index = get_target_index("server.request.uri.raw"),
            .key_path = {"path", "to", "object"}}}}}};

    auto root = object_builder_da::map({{"server.request.uri.raw",
        object_builder_da::map({{"path",
            object_builder_da::map({{"to",
                object_builder_da::map({{"object", object_builder_da::array({"bye"})}})}})}})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    // Ensure the resolved value is the single one that didn't match
    ASSERT_TRUE(cache.match.has_value());
    EXPECT_STR(cache.match->args[0].resolved, "bye");
    EXPECT_EQ(cache.match->args[0].key_path.size(), 3);
    EXPECT_STR(cache.match->highlights[0], "bye");
}

TEST(TestNegatedScalarCondition, MultiValueArrayMatch)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {gen_variadic_param("server.request.uri.raw")}};

    auto root = object_builder_da::map(
        {{"server.request.uri.raw", object_builder_da::array({"bye", "greetings"})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    // Ensure the resolved value is the single one that didn't match
    ASSERT_TRUE(cache.match.has_value());
    EXPECT_STR(cache.match->args[0].resolved, "");
    EXPECT_EQ(cache.match->args[0].key_path.size(), 0);
    EXPECT_TRUE(cache.match->highlights.empty());
}

TEST(TestNegatedScalarCondition, MultiValueArrayMatchWithKeyPath)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {{{{.name = "server.request.uri.raw"s,
            .index = get_target_index("server.request.uri.raw"),
            .key_path = {"path", "to", "object"}}}}}};

    auto root = object_builder_da::map({{"server.request.uri.raw",
        object_builder_da::map(
            {{"path", object_builder_da::map(
                          {{"to", object_builder_da::map({{"object",
                                      object_builder_da::array({"bye", "greetings"})}})}})}})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    // Ensure the resolved value is the single one that didn't match
    ASSERT_TRUE(cache.match.has_value());
    EXPECT_STR(cache.match->args[0].resolved, "");
    EXPECT_EQ(cache.match->args[0].key_path.size(), 3);
    EXPECT_TRUE(cache.match->highlights.empty());
}

TEST(TestNegatedScalarCondition, ExcludedRootObject)
{
    auto target_index = get_target_index("server.request.uri.raw");
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {{{{.name = "server.request.uri.raw"s,
            .index = target_index,
            .key_path = {"path", "to", "object"}}}}}};

    auto root = object_builder_da::map({{"server.request.uri.raw",
        object_builder_da::map(
            {{"path", object_builder_da::map(
                          {{"to", object_builder_da::map({{"object",
                                      object_builder_da::array({"bye", "greetings"})}})}})}})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    std::unordered_set<object_cache_key> excluded_objects;
    excluded_objects.emplace(store.get_target(target_index));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, excluded_objects, {}, deadline));
}

TEST(TestNegatedScalarCondition, ExcludedIntermediateObject)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {{{{.name = "server.request.uri.raw"s,
            .index = get_target_index("server.request.uri.raw"),
            .key_path = {"path", "to", "object"}}}}}};

    auto root = object_builder_da::map({{"server.request.uri.raw",
        object_builder_da::map(
            {{"path", object_builder_da::map(
                          {{"to", object_builder_da::map({{"object",
                                      object_builder_da::array({"bye", "greetings"})}})}})}})}});

    std::vector<std::variant<std::string, int64_t>> kp{"server.request.uri.raw", "path", "to"};

    std::unordered_set<object_cache_key> excluded_objects;
    excluded_objects.emplace(object_view{root}.find_key_path(kp).at_value(0));

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, excluded_objects, {}, deadline));
}

TEST(TestNegatedScalarCondition, ExcludedFinalObject)
{
    auto target_index = get_target_index("server.request.uri.raw");
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {{{{.name = "server.request.uri.raw"s,
            .index = target_index,
            .key_path = {"path", "to", "object"}}}}}};

    auto root = object_builder_da::map({{"server.request.uri.raw",
        object_builder_da::map({{"path",
            object_builder_da::map({{"to",
                object_builder_da::map({{"object", object_builder_da::array({"bye"})}})}})}})}});

    std::vector<std::variant<std::string, int64_t>> kp{
        "server.request.uri.raw", "path", "to", "object"};

    std::unordered_set<object_cache_key> excluded_objects;
    excluded_objects.emplace(object_view{root}.find_key_path(kp).at_value(0));
    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, excluded_objects, {}, deadline));
}

TEST(TestNegatedScalarCondition, CachedMatch)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {gen_variadic_param("server.request.uri.raw")}};

    ddwaf::timer deadline{2s};
    condition_cache cache;

    auto root = object_builder_da::map({{"server.request.uri.raw", "bye"}});

    {
        auto store = test::make_store();
        store.insert_and_apply(root);

        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
    }

    {
        auto store = test::make_store();
        store.insert_and_apply(root);

        ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
    }
}

TEST(TestNegatedScalarCondition, SimpleMatchOnKeys)
{
    auto target = gen_variadic_param("server.request.uri.raw");
    target.targets[0].source = data_source::keys;

    negated_scalar_condition cond{
        std::make_unique<matcher::regex_match>("hello", 0, true), {}, {std::move(target)}};

    auto root = object_builder_da::map(
        {{"server.request.uri.raw", object_builder_da::map({{"bye", "hello"}})}});

    auto store = test::make_store();
    store.insert_and_apply(root);

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
}

TEST(TestNegatedScalarCondition, SimplesubcontextMatch)
{
    negated_scalar_condition cond{std::make_unique<matcher::regex_match>("hello.*", 0, true), {},
        {gen_variadic_param("server.request.uri.raw")}};

    auto root = object_builder_da::map({{"server.request.uri.raw", "bye"}});

    auto ctx_store = test::make_store();
    {
        auto sctx_store = object_store::from_upstream_store(ctx_store);
        sctx_store.insert_and_apply(root);

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, sctx_store, {}, {}, deadline));
    }

    {
        auto sctx_store = object_store::from_upstream_store(ctx_store);
        sctx_store.insert_and_apply(root);

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, sctx_store, {}, {}, deadline));
    }
}

// The negated form of greater_than, exposed as the "lower_equal" operator,
// must match every value lower than or equal to the threshold
TEST(TestNegatedScalarCondition, LowerEqual)
{
    negated_scalar_condition cond{std::make_unique<matcher::greater_than<int64_t>>(5), {},
        {gen_variadic_param("server.request.query")}};

    for (auto value : {-1L, 0L, 4L, 5L}) {
        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_signed(value));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline)) << value;

        ASSERT_TRUE(cache.match.has_value());
        EXPECT_STRV(cache.match->operator_name, "lower_equal");
        EXPECT_STR(cache.match->args[0].resolved, std::to_string(value));
    }

    for (auto value : {6L, 42L}) {
        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_signed(value));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline)) << value;
        EXPECT_FALSE(cache.match.has_value());
    }
}

// The negated form of lower_than, exposed as the "greater_equal" operator, must
// match every value greater than or equal to the threshold
TEST(TestNegatedScalarCondition, GreaterEqual)
{
    negated_scalar_condition cond{std::make_unique<matcher::lower_than<int64_t>>(5), {},
        {gen_variadic_param("server.request.query")}};

    for (auto value : {5L, 6L, 42L}) {
        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_signed(value));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline)) << value;

        ASSERT_TRUE(cache.match.has_value());
        EXPECT_STRV(cache.match->operator_name, "greater_equal");
        EXPECT_STR(cache.match->args[0].resolved, std::to_string(value));
    }

    for (auto value : {-1L, 0L, 4L}) {
        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_signed(value));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline)) << value;
        EXPECT_FALSE(cache.match.has_value());
    }
}

TEST(TestNegatedScalarCondition, LowerEqualUnsignedAndFloat)
{
    {
        negated_scalar_condition cond{std::make_unique<matcher::greater_than<uint64_t>>(5), {},
            {gen_variadic_param("server.request.query")}};

        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_unsigned(5));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_STRV(cache.match->operator_name, "lower_equal");
    }

    {
        negated_scalar_condition cond{std::make_unique<matcher::greater_than<double>>(5.0), {},
            {gen_variadic_param("server.request.query")}};

        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_float(5.0));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_STRV(cache.match->operator_name, "lower_equal");
    }
}

// Types which the matcher can't evaluate must not be considered a negated match
TEST(TestNegatedScalarCondition, LowerEqualUnsupportedTypes)
{
    negated_scalar_condition cond{std::make_unique<matcher::greater_than<int64_t>>(5), {},
        {gen_variadic_param("server.request.query")}};

    std::vector<owned_object> values;
    values.emplace_back(test::ddwaf_object_da::make_string("string"));
    values.emplace_back(test::ddwaf_object_da::make_boolean(true));
    values.emplace_back(test::ddwaf_object_da::make_null());
    values.emplace_back(object_builder_da::array());
    values.emplace_back(object_builder_da::map());

    for (auto &value : values) {
        auto root = object_builder_da::map();
        root.emplace("server.request.query", std::move(value));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_FALSE(cache.match.has_value());
    }
}

// NaN is unordered, so it is neither greater nor lower than the threshold; as
// the operators are implemented as the negation of greater_than / lower_than,
// it currently matches both of them
TEST(TestNegatedScalarCondition, NotANumber)
{
    {
        negated_scalar_condition cond{std::make_unique<matcher::greater_than<double>>(5.0), {},
            {gen_variadic_param("server.request.query")}};

        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_float(std::nan("")));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        EXPECT_TRUE(cond.eval(cache, store, {}, {}, deadline));
    }

    {
        negated_scalar_condition cond{std::make_unique<matcher::lower_than<double>>(5.0), {},
            {gen_variadic_param("server.request.query")}};

        auto root = object_builder_da::map();
        root.emplace("server.request.query", test::ddwaf_object_da::make_float(std::nan("")));

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        EXPECT_TRUE(cond.eval(cache, store, {}, {}, deadline));
    }
}

} // namespace
