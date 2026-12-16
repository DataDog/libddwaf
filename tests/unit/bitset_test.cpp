// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "bitset.hpp"
#include "context_allocator.hpp"

#include "common/gtest_utils.hpp"

using namespace ddwaf;

namespace {

using bitset = basic_bitset<std::allocator<uint64_t>>;
using context_bitset = basic_bitset<memory::context_allocator<uint64_t>>;

template <typename Range> std::vector<std::size_t> to_vector(const Range &range)
{
    std::vector<std::size_t> result;
    for (const auto i : range) { result.emplace_back(i); }
    return result;
}

TEST(TestBitset, SetGrowsTestReset)
{
    bitset bits;
    EXPECT_FALSE(bits.any());
    EXPECT_FALSE(bits.test(130));

    bits.set(3);
    bits.set(130);
    EXPECT_TRUE(bits.any());
    EXPECT_TRUE(bits.test(3));
    EXPECT_TRUE(bits.test(130));
    EXPECT_FALSE(bits.test(4));
    EXPECT_FALSE(bits.test(1000));
    EXPECT_EQ(to_vector(bits), (std::vector<std::size_t>{3, 130}));

    bits.reset();
    EXPECT_FALSE(bits.any());
    EXPECT_TRUE(to_vector(bits).empty());
}

TEST(TestBitset, OrAndIntersectAcrossSizesAndAllocators)
{
    bitset a;
    a.set(1);
    a.set(65);
    bitset b;
    b.set(65);
    b.set(129);
    bitset c;
    c.set(2);

    EXPECT_EQ(to_vector(a | b), (std::vector<std::size_t>{1, 65, 129}));
    EXPECT_TRUE(a.intersects(b));
    EXPECT_FALSE(a.intersects(c));
    EXPECT_FALSE(c.intersects(b));

    context_bitset ctx;
    ctx.set(129);
    EXPECT_TRUE(b.intersects(ctx));
    ctx |= a;
    EXPECT_EQ(to_vector(ctx), (std::vector<std::size_t>{1, 65, 129}));
}

} // namespace
