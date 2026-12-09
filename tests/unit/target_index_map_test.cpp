// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <string>
#include <utility>
#include <vector>

#include "target_index_map.hpp"

#include "common/gtest_utils.hpp"

using namespace ddwaf;

namespace {

TEST(TestTargetIndexMap, Empty)
{
    const target_index_map<int> map;
    EXPECT_EQ(map.find(0), nullptr);
    EXPECT_EQ(map.find(get_target_index("server.request.query")), nullptr);
}

TEST(TestTargetIndexMap, FindsEveryKey)
{
    std::vector<std::pair<target_index, int>> entries;
    entries.reserve(100);
    for (int i = 0; i < 100; ++i) {
        entries.emplace_back(get_target_index("target" + std::to_string(i)), i);
    }
    const target_index_map<int> map{entries};

    for (const auto &[key, value] : entries) {
        const auto *found = map.find(key);
        ASSERT_NE(found, nullptr);
        EXPECT_EQ(*found, value);
    }
    EXPECT_EQ(map.find(get_target_index("target100")), nullptr);
}

TEST(TestTargetIndexMap, CollidingKeys)
{
    // With 4 entries there are 8 slots, so these keys all start probing at
    // slot 0 and are found further along
    const std::vector<std::pair<target_index, int>> entries{{0, 1}, {8, 2}, {16, 3}, {7, 4}};
    const target_index_map<int> map{entries};

    for (const auto &[key, value] : entries) {
        const auto *found = map.find(key);
        ASSERT_NE(found, nullptr);
        EXPECT_EQ(*found, value);
    }
    // Starts at an occupied slot and wraps around past the last one
    EXPECT_EQ(map.find(24), nullptr);
    EXPECT_EQ(map.find(15), nullptr);
}

} // namespace
