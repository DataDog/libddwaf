// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "address_bitset.hpp"
#include "address_registry.hpp"
#include "address_table.hpp"
#include "object_store.hpp"

#include "common/gtest_utils.hpp"

using namespace ddwaf;

namespace {

TEST(TestAddressRegistry, ContextEventIsPreregistered)
{
    const address_registry registry;
    EXPECT_EQ(registry.size(), 1);
    EXPECT_EQ(registry.find(address_registry::context_event_address),
        address_registry::context_event_index);
}

TEST(TestAddressRegistry, AssignsDenseStableIds)
{
    address_registry registry;
    EXPECT_EQ(registry.register_address("server.request.query"), 1);
    EXPECT_EQ(registry.register_address("server.request.body"), 2);
    EXPECT_EQ(registry.register_address("server.request.query"), 1);
    EXPECT_EQ(registry.size(), 3);
    EXPECT_EQ(registry.find("server.request.body"), 2);
    EXPECT_FALSE(registry.find("server.request.headers").has_value());
}

TEST(TestAddressTable, Empty)
{
    const address_table table;
    EXPECT_EQ(table.size(), 0);
    EXPECT_FALSE(table.find("server.request.query").has_value());
    EXPECT_FALSE(table.find("").has_value());
}

TEST(TestAddressTable, FindsEveryName)
{
    address_registry registry;
    std::vector<std::string> names;
    for (int i = 0; i < 100; ++i) {
        names.emplace_back("target" + std::to_string(i));
        registry.register_address(names.back());
    }
    registry.register_address("");

    const auto table = registry.snapshot();
    EXPECT_EQ(table.size(), registry.size());
    for (const auto &name : names) { EXPECT_EQ(table.find(name), registry.find(name)); }
    EXPECT_EQ(
        table.find(address_registry::context_event_address), address_registry::context_event_index);
    EXPECT_EQ(table.find(""), registry.find(""));
    EXPECT_FALSE(table.find("target100").has_value());
    EXPECT_FALSE(table.find("target").has_value());
}

TEST(TestAddressTable, ResolvesIdsToNulTerminatedNames)
{
    address_registry registry;
    registry.register_address("server.request.query");
    registry.register_address("");
    registry.register_address("server.request.body");
    const auto table = registry.snapshot();

    ASSERT_EQ(table.size(), 4);
    EXPECT_EQ(table.name(0), address_registry::context_event_address);
    EXPECT_EQ(table.name(1), "server.request.query");
    EXPECT_EQ(table.name(2), "");
    EXPECT_EQ(table.name(3), "server.request.body");
    for (target_index id = 0; id < table.size(); ++id) {
        EXPECT_STREQ(table.name(id).data(), std::string{table.name(id)}.c_str());
        EXPECT_EQ(table.find(table.name(id)), id);
    }
}

TEST(TestAddressTable, SnapshotIsFrozen)
{
    address_registry registry;
    registry.register_address("server.request.query");
    const auto table = registry.snapshot();
    registry.register_address("server.request.body");

    EXPECT_EQ(table.size(), 2);
    EXPECT_EQ(table.find("server.request.query"), 1);
    EXPECT_FALSE(table.find("server.request.body").has_value());
}

TEST(TestAddressTable, SnapshotOfSubsetKeepsRegistryIds)
{
    address_registry registry;
    std::vector<std::string> names;
    for (int i = 0; i < 100; ++i) {
        names.emplace_back("target" + std::to_string(i));
        registry.register_address(names.back());
    }

    std_address_bitset ids;
    ids.insert(address_registry::context_event_index);
    for (std::size_t i = 0; i < names.size(); i += 3) { ids.insert(*registry.find(names[i])); }
    const auto table = registry.snapshot(ids);

    const auto last = *registry.find(names[99]);
    EXPECT_EQ(table.size(), last + 1);
    EXPECT_EQ(
        table.find(address_registry::context_event_address), address_registry::context_event_index);
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto id = registry.find(names[i]);
        if (i % 3 == 0) {
            EXPECT_EQ(table.find(names[i]), id);
            EXPECT_EQ(table.name(*id), names[i]);
            EXPECT_STREQ(table.name(*id).data(), names[i].c_str());
        } else {
            EXPECT_FALSE(table.find(names[i]).has_value());
        }
    }
    EXPECT_FALSE(table.find("target100").has_value());
    EXPECT_FALSE(table.find("").has_value());
}

TEST(TestAddressTable, FindsNamesOfEveryLength)
{
    // Names of 0 to 40 characters exercise every chunking of the hash, and
    // names differing in a single character every position within a chunk
    address_registry registry;
    std::vector<std::string> names;
    for (std::size_t length = 0; length <= 40; ++length) {
        std::string name(length, 'a');
        names.emplace_back(name);
        for (std::size_t i = 0; i < length; ++i) {
            name[i] = 'b';
            names.emplace_back(name);
            name[i] = 'a';
        }
    }
    for (const auto &name : names) { registry.register_address(name); }

    const auto table = registry.snapshot();
    EXPECT_EQ(table.size(), registry.size());
    for (const auto &name : names) {
        EXPECT_EQ(table.find(name), registry.find(name));
        // Unknown names sharing a prefix or a suffix with a known one
        EXPECT_FALSE(table.find(name + "c").has_value());
        EXPECT_FALSE(table.find("c" + name).has_value());
    }
}

TEST(TestAddressTable, CopyAndMove)
{
    address_registry registry;
    auto query = registry.register_address("server.request.query");
    auto body = registry.register_address("server.request.body");

    auto table = registry.snapshot();
    const address_table copy{table};
    EXPECT_EQ(copy.size(), 3);
    EXPECT_EQ(copy.find("server.request.query"), query);
    EXPECT_EQ(copy.name(body), "server.request.body");

    address_table moved{std::move(table)};
    EXPECT_EQ(moved.size(), 3);
    EXPECT_EQ(moved.find("server.request.body"), body);
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    EXPECT_EQ(table.size(), 0);
    EXPECT_FALSE(table.find("server.request.body").has_value());

    table = std::move(moved);
    EXPECT_EQ(table.find("server.request.query"), query);
    EXPECT_EQ(moved.size(), 0);
    EXPECT_FALSE(moved.find("server.request.query").has_value());
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)

    moved = copy;
    EXPECT_EQ(moved.find("server.request.query"), query);
}

// Rule selection, among others, takes the bitsets as ranges
static_assert(std::forward_iterator<address_bitset_iterator>);

TEST(TestAddressBitset, SetTestReset)
{
    address_bitset bs{130};
    EXPECT_EQ(bs.size(), 130);
    EXPECT_FALSE(bs.any());

    bs.set(0);
    bs.set(64);
    bs.set(129);
    EXPECT_TRUE(bs.any());
    EXPECT_TRUE(bs.test(0));
    EXPECT_TRUE(bs.test(64));
    EXPECT_TRUE(bs.test(129));
    EXPECT_FALSE(bs.test(1));
    EXPECT_FALSE(bs.test(1000));

    bs.reset(64);
    EXPECT_FALSE(bs.test(64));
    bs.reset(1000);

    bs.reset();
    EXPECT_TRUE(bs.none());
    EXPECT_EQ(bs.size(), 130);
}

TEST(TestAddressBitset, IteratesSetBitsInOrder)
{
    address_bitset bs{200};
    const std::vector<target_index> expected{1, 63, 64, 127, 128, 199};
    for (auto i : expected) { bs.set(i); }

    std::vector<target_index> found{bs.begin(), bs.end()};
    EXPECT_EQ(found, expected);

    const address_bitset empty{200};
    EXPECT_EQ(empty.begin(), empty.end());

    const address_bitset none;
    EXPECT_EQ(none.begin(), none.end());
}

TEST(TestAddressBitset, BitwiseOperators)
{
    address_bitset a{70};
    a.set(1);
    a.set(65);
    address_bitset b{130};
    b.set(1);
    b.set(2);
    b.set(129);

    auto either = a | b;
    EXPECT_EQ(either.size(), 130);
    EXPECT_EQ((std::vector<target_index>{either.begin(), either.end()}),
        (std::vector<target_index>{1, 2, 65, 129}));

    // An AND retains the size of its left side
    auto both = a;
    both &= b;
    EXPECT_EQ(both.size(), 70);
    EXPECT_EQ((std::vector<target_index>{both.begin(), both.end()}), std::vector<target_index>{1});

    both = b;
    both &= a;
    EXPECT_EQ(both.size(), 130);
    EXPECT_EQ((std::vector<target_index>{both.begin(), both.end()}), std::vector<target_index>{1});

    a &= b;
    EXPECT_EQ((std::vector<target_index>{a.begin(), a.end()}), std::vector<target_index>{1});
    a |= b;
    EXPECT_EQ(a.size(), 130);
    EXPECT_EQ(
        (std::vector<target_index>{a.begin(), a.end()}), (std::vector<target_index>{1, 2, 129}));
}

TEST(TestAddressBitset, CompoundOperatorsAcrossAllocators)
{
    std_address_bitset a;
    a.insert(1);
    a.insert(65);

    address_bitset b{130};
    b.set(1);
    b.set(129);

    a |= b;
    EXPECT_EQ(a.size(), 130);
    EXPECT_EQ(
        (std::vector<target_index>{a.begin(), a.end()}), (std::vector<target_index>{1, 65, 129}));

    b.reset(129);
    a &= b;
    EXPECT_EQ(a.size(), 130);
    EXPECT_EQ((std::vector<target_index>{a.begin(), a.end()}), std::vector<target_index>{1});

    address_bitset c{10};
    c.set(1);
    c &= a;
    EXPECT_EQ(c.size(), 10);
    EXPECT_EQ((std::vector<target_index>{c.begin(), c.end()}), std::vector<target_index>{1});
}

TEST(TestAddressBitset, MoveLeavesSourceEmpty)
{
    std_address_bitset a{130};
    a.set(129);

    std_address_bitset b{std::move(a)};
    EXPECT_TRUE(b.test(129));
    // NOLINTBEGIN(bugprone-use-after-move,hicpp-invalid-access-moved)
    EXPECT_EQ(a.size(), 0);
    EXPECT_TRUE(a.words().empty());

    a = std::move(b);
    EXPECT_TRUE(a.test(129));
    EXPECT_EQ(b.size(), 0);
    EXPECT_TRUE(b.words().empty());
    // NOLINTEND(bugprone-use-after-move,hicpp-invalid-access-moved)
}

TEST(TestAddressBitset, WordsIntersect)
{
    std_address_bitset a;
    a.insert(129);
    address_bitset b{70};
    b.set(69);

    EXPECT_EQ(a.words().size(), 3);
    EXPECT_EQ(b.words().size(), 2);
    EXPECT_FALSE(intersects(a.words(), b.words()));

    b.words()[1] |= uint64_t{1} << 1;
    EXPECT_TRUE(b.test(65));
    a.insert(65);
    EXPECT_TRUE(intersects(a.words(), b.words()));
    EXPECT_TRUE(intersects(b.words(), a.words()));
}

TEST(TestAddressBitset, InsertGrowsAndCounts)
{
    std_address_bitset bs;
    EXPECT_EQ(bs.count(), 0);

    bs.insert(3);
    EXPECT_EQ(bs.size(), 4);
    bs.insert(130);
    EXPECT_EQ(bs.size(), 131);
    bs.insert(3);
    EXPECT_EQ(bs.size(), 131);

    EXPECT_EQ(bs.count(), 2);
    EXPECT_EQ(
        (std::vector<target_index>{bs.begin(), bs.end()}), (std::vector<target_index>{3, 130}));
}

TEST(TestAddressBitset, IntersectsAcrossAllocatorsAndSizes)
{
    std_address_bitset a;
    a.insert(2);
    a.insert(129);

    address_bitset b{70};
    EXPECT_FALSE(a.intersects(b));
    EXPECT_FALSE(b.intersects(a));

    b.set(3);
    b.set(69);
    EXPECT_FALSE(a.intersects(b));

    b.set(2);
    EXPECT_TRUE(a.intersects(b));
    EXPECT_TRUE(b.intersects(a));

    // A common bit beyond the words of the original, smaller, bitset
    b.reset(2);
    b.resize(200);
    EXPECT_FALSE(a.intersects(b));
    b.set(129);
    EXPECT_TRUE(a.intersects(b));

    EXPECT_FALSE(std_address_bitset{}.intersects(b));
}

TEST(TestAddressTable, StoreIgnoresUnknownAddresses)
{
    address_registry registry;
    auto query = registry.register_address("server.request.query");
    const auto table = registry.snapshot();

    auto root = test::ddwaf_object_da::make_map();
    root.emplace("server.request.query", test::ddwaf_object_da::make_string("hello"));
    root.emplace("server.request.body", test::ddwaf_object_da::make_string("hello"));

    object_store store{table};
    store.insert_and_apply(std::move(root));

    EXPECT_TRUE(store.is_new_target(query));
    EXPECT_TRUE(store.get_target(query).has_value());
    for (target_index id = 0; id < table.size(); ++id) {
        EXPECT_EQ(store.has_target(id), id == query);
    }
    EXPECT_EQ((std::vector<target_index>{store.new_targets().begin(), store.new_targets().end()}),
        std::vector<target_index>{query});
}

} // namespace
