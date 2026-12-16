// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#include "object_store.hpp"

#include "common/ddwaf_object_da.hpp"
#include "common/gtest_utils.hpp"

using namespace ddwaf;
using namespace ddwaf::test;

namespace {

TEST(TestObjectStore, InsertInvalidObject)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto store = test::make_store();
    // An empty owned_object is not a map, so insert returns false and
    // the store is left untouched.
    store.insert_and_apply(owned_object{});

    EXPECT_TRUE(store.empty());
    EXPECT_FALSE(store.has_new_targets());
    EXPECT_FALSE(store.is_new_target(query));
    EXPECT_FALSE(store.is_new_target(url));
    EXPECT_FALSE(store.get_target(query).has_value());
    EXPECT_FALSE(store.get_target(url).has_value());
}

TEST(TestObjectStore, InsertStringObject)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto store = test::make_store();

    // A string is not a map, so insert returns false and the store is
    // left untouched.
    store.insert_and_apply(test::ddwaf_object_da::make_string("hello"));

    EXPECT_TRUE(store.empty());
    EXPECT_FALSE(store.has_new_targets());
    EXPECT_FALSE(store.is_new_target(query));
    EXPECT_FALSE(store.is_new_target(url));
    EXPECT_FALSE(store.get_target(query).has_value());
    EXPECT_FALSE(store.get_target(url).has_value());
}

TEST(TestObjectStore, InsertAndGetObject)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto root = test::ddwaf_object_da::make_map();
    root.emplace("query", test::ddwaf_object_da::make_string("hello"));

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    EXPECT_FALSE(store.empty());
    EXPECT_TRUE(store.has_new_targets());
    EXPECT_TRUE(store.is_new_target(query));
    EXPECT_FALSE(store.is_new_target(url));
    EXPECT_TRUE(store.get_target(query).has_value());
    EXPECT_FALSE(store.get_target(url).has_value());
}

TEST(TestObjectStore, InsertAndGetSubcontextObject)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto ctx_store = test::make_store();
    {
        defer cleanup{[&]() { ctx_store.clear_latest_batch(); }};

        auto root = test::ddwaf_object_da::make_map();
        root.emplace("query", test::ddwaf_object_da::make_string("hello"));

        auto sctx_store = object_store::from_upstream_store(ctx_store);
        sctx_store.insert_and_apply(std::move(root));

        EXPECT_FALSE(sctx_store.empty());
        EXPECT_TRUE(sctx_store.has_new_targets());
        EXPECT_TRUE(sctx_store.is_new_target(query));
        EXPECT_FALSE(sctx_store.is_new_target(url));
        EXPECT_TRUE(sctx_store.get_target(query).has_value());
        EXPECT_FALSE(sctx_store.get_target(url).has_value());
    }

    EXPECT_TRUE(ctx_store.empty());
    EXPECT_FALSE(ctx_store.has_new_targets());
    EXPECT_FALSE(ctx_store.is_new_target(query));
    EXPECT_FALSE(ctx_store.is_new_target(url));
    EXPECT_FALSE(ctx_store.get_target(query).has_value());
    EXPECT_FALSE(ctx_store.get_target(url).has_value());
}

TEST(TestObjectStore, InsertMultipleUniqueObjects)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto ctx_store = test::make_store();

    {
        ctx_store.insert_and_apply(object_builder_da::map({{"query", "hello"}}));

        EXPECT_FALSE(ctx_store.empty());
        EXPECT_TRUE(ctx_store.has_new_targets());
        EXPECT_TRUE(ctx_store.is_new_target(query));
        EXPECT_FALSE(ctx_store.is_new_target(url));
        EXPECT_TRUE(ctx_store.get_target(query).has_value());
        EXPECT_FALSE(ctx_store.get_target(url).has_value());
    }

    {
        auto sctx_store = object_store::from_upstream_store(ctx_store);
        sctx_store.insert_and_apply(object_builder_da::map({{"url", "hello"}}));

        EXPECT_FALSE(sctx_store.empty());
        EXPECT_TRUE(sctx_store.has_new_targets());
        EXPECT_FALSE(sctx_store.is_new_target(query));
        EXPECT_TRUE(sctx_store.is_new_target(url));
        EXPECT_TRUE(sctx_store.get_target(query).has_value());
        EXPECT_TRUE(sctx_store.get_target(url).has_value());
    }

    {
        // An empty map resets the new-target set (clearing query from the first
        // insert above) and is otherwise a no-op.
        ctx_store.insert_and_apply(object_builder_da::map({}));

        EXPECT_FALSE(ctx_store.empty());
        EXPECT_FALSE(ctx_store.has_new_targets());
        EXPECT_FALSE(ctx_store.is_new_target(query));
        EXPECT_FALSE(ctx_store.is_new_target(url));
        EXPECT_TRUE(ctx_store.get_target(query).has_value());
        EXPECT_FALSE(ctx_store.get_target(url).has_value());
    }

    ctx_store.clear_latest_batch();

    EXPECT_FALSE(ctx_store.empty());
    EXPECT_FALSE(ctx_store.has_new_targets());
    EXPECT_FALSE(ctx_store.is_new_target(query));
    EXPECT_FALSE(ctx_store.is_new_target(url));
    EXPECT_TRUE(ctx_store.get_target(query).has_value());
    EXPECT_FALSE(ctx_store.get_target(url).has_value());
}

TEST(TestObjectStore, InsertMultipleUniqueObjectBatches)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto store = test::make_store();
    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};

        auto first = test::ddwaf_object_da::make_map();
        first.emplace("query", test::ddwaf_object_da::make_string("hello"));

        store.insert_and_apply(std::move(first));

        EXPECT_FALSE(store.empty());
        EXPECT_TRUE(store.has_new_targets());
        EXPECT_TRUE(store.is_new_target(query));
        EXPECT_FALSE(store.is_new_target(url));
        EXPECT_TRUE(store.get_target(query).has_value());
        EXPECT_FALSE(store.get_target(url).has_value());
    }

    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};

        auto second = test::ddwaf_object_da::make_map();
        second.emplace("url", test::ddwaf_object_da::make_string("hello"));

        store.insert_and_apply(std::move(second));

        EXPECT_FALSE(store.empty());
        EXPECT_TRUE(store.has_new_targets());
        EXPECT_FALSE(store.is_new_target(query));
        EXPECT_TRUE(store.is_new_target(url));
        EXPECT_TRUE(store.get_target(query).has_value());
        EXPECT_TRUE(store.get_target(url).has_value());
    }

    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};

        // An empty owned_object is not a map, so insert is a no-op;
        // latest_batch_ was already cleared by the previous clear_latest_batch().
        owned_object third = owned_object{};
        store.insert_and_apply(std::move(third));
        EXPECT_FALSE(store.empty());
        EXPECT_FALSE(store.has_new_targets());
        EXPECT_FALSE(store.is_new_target(query));
        EXPECT_FALSE(store.is_new_target(url));
        EXPECT_TRUE(store.get_target(query).has_value());
        EXPECT_TRUE(store.get_target(url).has_value());
    }
}

TEST(TestObjectStore, InsertMultipleOverlappingObjects)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto store = test::make_store();
    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};

        auto first = test::ddwaf_object_da::make_map();
        first.emplace("query", test::ddwaf_object_da::make_string("hello"));
        store.insert_and_apply(std::move(first));

        EXPECT_FALSE(store.empty());
        EXPECT_TRUE(store.has_new_targets());
        EXPECT_TRUE(store.is_new_target(query));
        EXPECT_FALSE(store.is_new_target(url));
        EXPECT_TRUE(store.get_target(query).has_value());
        EXPECT_FALSE(store.get_target(url).has_value());

        auto object = store.get_target(query);
        EXPECT_TRUE(object.has_value());
        EXPECT_TRUE(object.is_string());
        EXPECT_STRV(object.as<std::string_view>(), "hello");
    }

    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};

        // Reinsert query
        auto second = test::ddwaf_object_da::make_map();
        second.emplace("url", test::ddwaf_object_da::make_string("hello"));
        second.emplace("query", test::ddwaf_object_da::make_string("bye"));
        store.insert_and_apply(std::move(second));

        EXPECT_FALSE(store.empty());
        EXPECT_TRUE(store.has_new_targets());
        EXPECT_TRUE(store.is_new_target(query));
        EXPECT_TRUE(store.is_new_target(url));

        {
            auto object = store.get_target(url);
            EXPECT_TRUE(object.has_value());
            EXPECT_TRUE(object.is_string());
            EXPECT_STRV(object.as<std::string_view>(), "hello");
        }

        {
            auto object = store.get_target(query);
            EXPECT_TRUE(object.has_value());
            EXPECT_TRUE(object.is_string());
            EXPECT_STRV(object.as<std::string_view>(), "bye");
        }
    }

    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};
        // Reinsert url
        auto third = test::ddwaf_object_da::make_map();
        third.emplace("url", test::ddwaf_object_da::make_string("bye"));
        store.insert_and_apply(std::move(third));

        EXPECT_FALSE(store.empty());
        EXPECT_TRUE(store.has_new_targets());
        EXPECT_FALSE(store.is_new_target(query));
        EXPECT_TRUE(store.is_new_target(url));
        EXPECT_TRUE(store.get_target(query).has_value());

        auto object = store.get_target(url);
        EXPECT_TRUE(object.has_value());
        EXPECT_TRUE(object.is_string());
        EXPECT_STRV(object.as<std::string_view>(), "bye");
    }
}

TEST(TestObjectStore, InsertSingleTargets)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto ctx_store = test::make_store();

    ctx_store.insert_and_apply(query, "query", test::ddwaf_object_da::make_string("hello"));

    EXPECT_FALSE(ctx_store.empty());
    EXPECT_TRUE(ctx_store.has_new_targets());
    EXPECT_TRUE(ctx_store.is_new_target(query));
    EXPECT_FALSE(ctx_store.is_new_target(url));
    EXPECT_TRUE(ctx_store.get_target(query).has_value());
    EXPECT_FALSE(ctx_store.get_target(url).has_value());

    {
        auto sctx_store = object_store::from_upstream_store(ctx_store);
        sctx_store.insert_and_apply(url, "url", test::ddwaf_object_da::make_string("hello"));

        EXPECT_FALSE(sctx_store.empty());
        EXPECT_TRUE(sctx_store.has_new_targets());
        EXPECT_TRUE(sctx_store.is_new_target(query));
        EXPECT_TRUE(sctx_store.is_new_target(url));
        EXPECT_TRUE(sctx_store.get_target(query).has_value());
        EXPECT_TRUE(sctx_store.get_target(url).has_value());
    }

    ctx_store.clear_latest_batch();

    EXPECT_FALSE(ctx_store.empty());
    EXPECT_FALSE(ctx_store.has_new_targets());
    EXPECT_FALSE(ctx_store.is_new_target(query));
    EXPECT_FALSE(ctx_store.is_new_target(url));
    EXPECT_TRUE(ctx_store.get_target(query).has_value());
    EXPECT_FALSE(ctx_store.get_target(url).has_value());
}

TEST(TestObjectStore, InsertSingleTargetBatches)
{
    auto query = get_target_index("query");
    auto url = get_target_index("url");

    auto ctx_store = test::make_store();
    {
        defer cleanup{[&]() { ctx_store.clear_latest_batch(); }};

        ctx_store.insert_and_apply(query, "query", test::ddwaf_object_da::make_string("hello"));

        EXPECT_FALSE(ctx_store.empty());
        EXPECT_TRUE(ctx_store.has_new_targets());
        EXPECT_TRUE(ctx_store.is_new_target(query));
        EXPECT_FALSE(ctx_store.is_new_target(url));
        EXPECT_TRUE(ctx_store.get_target(query).has_value());
        EXPECT_FALSE(ctx_store.get_target(url).has_value());
    }

    {
        defer cleanup{[&]() { ctx_store.clear_latest_batch(); }};

        auto sctx_store = object_store::from_upstream_store(ctx_store);
        sctx_store.insert_and_apply(url, "url", test::ddwaf_object_da::make_string("hello"));

        EXPECT_FALSE(sctx_store.empty());
        EXPECT_TRUE(sctx_store.has_new_targets());
        EXPECT_FALSE(sctx_store.is_new_target(query));
        EXPECT_TRUE(sctx_store.is_new_target(url));
        EXPECT_TRUE(sctx_store.get_target(query).has_value());
        EXPECT_TRUE(sctx_store.get_target(url).has_value());
    }

    EXPECT_FALSE(ctx_store.empty());
    EXPECT_FALSE(ctx_store.has_new_targets());
    EXPECT_FALSE(ctx_store.is_new_target(query));
    EXPECT_FALSE(ctx_store.is_new_target(url));
    EXPECT_TRUE(ctx_store.get_target(query).has_value());
    EXPECT_FALSE(ctx_store.get_target(url).has_value());
}

TEST(TestObjectStore, DuplicatePersistentTarget)
{
    auto query = get_target_index("query");

    auto store = test::make_store();
    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};

        EXPECT_TRUE(
            store.insert_and_apply(query, "query", test::ddwaf_object_da::make_string("hello")));

        EXPECT_FALSE(store.empty());
        EXPECT_TRUE(store.has_new_targets());
        EXPECT_TRUE(store.is_new_target(query));

        auto object = store.get_target(query);
        EXPECT_TRUE(object.has_value());
        EXPECT_STRV(object.as<std::string_view>(), "hello");
    }

    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};

        EXPECT_TRUE(
            store.insert_and_apply(query, "query", test::ddwaf_object_da::make_string("bye")));

        EXPECT_FALSE(store.empty());
        EXPECT_TRUE(store.has_new_targets());
        EXPECT_TRUE(store.is_new_target(query));
        EXPECT_TRUE(store.get_target(query).has_value());

        auto object = store.get_target(query);
        EXPECT_TRUE(object.has_value());
        EXPECT_STRV(object.as<std::string_view>(), "bye");
    }

    EXPECT_FALSE(store.empty());
    EXPECT_FALSE(store.has_new_targets());
    EXPECT_FALSE(store.is_new_target(query));
    EXPECT_TRUE(store.get_target(query).has_value());
}

TEST(TestObjectStore, DuplicateSubcontextTarget)
{
    auto query = get_target_index("query");

    auto store = test::make_store();

    {
        defer cleanup{[&]() { store.clear_latest_batch(); }};
        {
            EXPECT_TRUE(store.insert_and_apply(
                query, "query", test::ddwaf_object_da::make_string("hello")));

            EXPECT_FALSE(store.empty());
            EXPECT_TRUE(store.has_new_targets());
            EXPECT_TRUE(store.is_new_target(query));

            auto object = store.get_target(query);
            EXPECT_TRUE(object.has_value());
            EXPECT_STRV(object.as<std::string_view>(), "hello");
        }

        {
            EXPECT_TRUE(
                store.insert_and_apply(query, "query", test::ddwaf_object_da::make_string("bye")));

            EXPECT_FALSE(store.empty());
            EXPECT_TRUE(store.has_new_targets());
            EXPECT_TRUE(store.is_new_target(query));
            EXPECT_TRUE(store.get_target(query).has_value());

            auto object = store.get_target(query);
            EXPECT_TRUE(object.has_value());
            EXPECT_STRV(object.as<std::string_view>(), "bye");
        }
    }

    EXPECT_FALSE(store.empty());
    EXPECT_FALSE(store.has_new_targets());
    EXPECT_FALSE(store.is_new_target(query));
    EXPECT_TRUE(store.get_target(query).has_value());
}

TEST(TestObjectStore, ReplaceSubcontextWithPersistent)
{
    auto query = get_target_index("query");

    auto ctx_store = test::make_store();

    {
        defer cleanup{[&]() { ctx_store.clear_latest_batch(); }};
        {
            auto sctx_store = test::make_store();
            EXPECT_TRUE(sctx_store.insert_and_apply(
                query, "query", test::ddwaf_object_da::make_string("hello")));

            EXPECT_FALSE(sctx_store.empty());
            EXPECT_TRUE(sctx_store.has_new_targets());
            EXPECT_TRUE(sctx_store.is_new_target(query));

            auto object = sctx_store.get_target(query);
            EXPECT_TRUE(object.has_value());
            EXPECT_STRV(object.as<std::string_view>(), "hello");
        }

        {
            EXPECT_TRUE(ctx_store.insert_and_apply(
                query, "query", test::ddwaf_object_da::make_string("bye")));

            EXPECT_FALSE(ctx_store.empty());
            EXPECT_TRUE(ctx_store.has_new_targets());
            EXPECT_TRUE(ctx_store.is_new_target(query));
            EXPECT_TRUE(ctx_store.get_target(query).has_value());

            auto object = ctx_store.get_target(query);
            EXPECT_TRUE(object.has_value());
            EXPECT_STRV(object.as<std::string_view>(), "bye");
        }
    }

    EXPECT_FALSE(ctx_store.empty());
    EXPECT_FALSE(ctx_store.has_new_targets());
    EXPECT_FALSE(ctx_store.is_new_target(query));
    EXPECT_TRUE(ctx_store.get_target(query).has_value());
}

TEST(TestObjectStore, ReplacePersistentWithSubcontextSameBatch)
{
    auto query = get_target_index("query");

    auto ctx_store = test::make_store();

    {
        defer cleanup{[&]() { ctx_store.clear_latest_batch(); }};
        {
            EXPECT_TRUE(ctx_store.insert_and_apply(
                query, "query", test::ddwaf_object_da::make_string("hello")));

            EXPECT_FALSE(ctx_store.empty());
            EXPECT_TRUE(ctx_store.has_new_targets());
            EXPECT_TRUE(ctx_store.is_new_target(query));

            auto object = ctx_store.get_target(query);
            EXPECT_TRUE(object.has_value());
            EXPECT_STRV(object.as<std::string_view>(), "hello");
        }

        {
            auto sctx_store = test::make_store();
            EXPECT_TRUE(sctx_store.insert_and_apply(
                query, "query", test::ddwaf_object_da::make_string("bye")));

            EXPECT_FALSE(sctx_store.empty());
            EXPECT_TRUE(sctx_store.has_new_targets());
            EXPECT_TRUE(sctx_store.is_new_target(query));
            EXPECT_TRUE(sctx_store.get_target(query).has_value());

            auto object = sctx_store.get_target(query);
            EXPECT_TRUE(object.has_value());
            EXPECT_STRV(object.as<std::string_view>(), "bye");
        }
    }

    EXPECT_FALSE(ctx_store.empty());
    EXPECT_FALSE(ctx_store.has_new_targets());
    EXPECT_FALSE(ctx_store.is_new_target(query));
    EXPECT_TRUE(ctx_store.get_target(query).has_value());
}

TEST(TestObjectStore, ReplacePersistentWithSubcontextDifferentBatch)
{
    auto query = get_target_index("query");

    auto ctx_store = test::make_store();

    {
        defer cleanup{[&]() { ctx_store.clear_latest_batch(); }};

        EXPECT_TRUE(ctx_store.insert_and_apply(
            query, "query", test::ddwaf_object_da::make_string("hello")));

        EXPECT_FALSE(ctx_store.empty());
        EXPECT_TRUE(ctx_store.has_new_targets());
        EXPECT_TRUE(ctx_store.is_new_target(query));

        auto object = ctx_store.get_target(query);
        EXPECT_TRUE(object.has_value());
        EXPECT_STRV(object.as<std::string_view>(), "hello");
    }

    {
        auto sctx_store = object_store::from_upstream_store(ctx_store);
        EXPECT_TRUE(
            sctx_store.insert_and_apply(query, "query", test::ddwaf_object_da::make_string("bye")));

        EXPECT_FALSE(sctx_store.empty());
        EXPECT_TRUE(sctx_store.has_new_targets());
        EXPECT_TRUE(sctx_store.is_new_target(query));
        EXPECT_TRUE(sctx_store.get_target(query).has_value());

        auto object = sctx_store.get_target(query);
        EXPECT_TRUE(object.has_value());
        EXPECT_STRV(object.as<std::string_view>(), "bye");
    }

    EXPECT_FALSE(ctx_store.empty());
    EXPECT_FALSE(ctx_store.has_new_targets());
    EXPECT_FALSE(ctx_store.is_new_target(query));
    EXPECT_TRUE(ctx_store.get_target(query).has_value());
}

} // namespace
