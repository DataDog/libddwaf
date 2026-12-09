// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace ddwaf {

// Iterates the positions of the set bits within [pos, end) of a span of words,
// in increasing order, as Index values
template <typename Index> class bitset_iterator {
public:
    Index operator*() const { return static_cast<Index>(pos_); }
    bitset_iterator &operator++()
    {
        pos_ = next(pos_ + 1);
        return *this;
    }
    bool operator==(const bitset_iterator &other) const { return pos_ == other.pos_; }

private:
    static constexpr std::size_t word_bits = 64;

    bitset_iterator(std::span<const uint64_t> words, std::size_t pos, std::size_t end)
        : words_(words), end_(end), pos_(next(pos))
    {}

    // The first set position within [pos, end), or end if there is none
    [[nodiscard]] std::size_t next(std::size_t pos) const
    {
        while (pos < end_) {
            const uint64_t word = words_[pos / word_bits] >> (pos % word_bits);
            if (word != 0) {
                return std::min(pos + std::countr_zero(word), end_);
            }
            pos = ((pos / word_bits) + 1) * word_bits;
        }
        return end_;
    }

    std::span<const uint64_t> words_;
    std::size_t end_;
    std::size_t pos_;

    friend class bitset_view;
    template <typename Allocator, typename OtherIndex> friend class basic_bitset;
};

// A read-only view of a part of a bitset (see basic_bitset::view), which must
// outlive it
class bitset_view {
public:
    struct positions {
        bitset_iterator<std::size_t> first;
        bitset_iterator<std::size_t> last;

        [[nodiscard]] bitset_iterator<std::size_t> begin() const { return first; }
        [[nodiscard]] bitset_iterator<std::size_t> end() const { return last; }
        [[nodiscard]] bool empty() const { return first == last; }
    };

    // The positions of the set bits within [begin, end)
    [[nodiscard]] positions range(std::size_t begin, std::size_t end) const
    {
        return {.first = {words_, begin, end}, .last = {words_, end, end}};
    }

private:
    explicit bitset_view(std::span<const uint64_t> words) : words_(words) {}

    std::span<const uint64_t> words_;

    template <typename Allocator, typename Index> friend class basic_bitset;
};

// A set of indexes, as a bitset growing as needed. Iterating it yields the
// indexes of its set bits in increasing order. Its storage, allocated with
// Allocator, isn't exposed.
template <typename Allocator, typename Index = std::size_t> class basic_bitset {
public:
    basic_bitset() = default;
    // A bitset of at least size bits, all of them unset
    explicit basic_bitset(std::size_t size) : words_(words_for(size), 0) {}

    // Rounds bits up to the first position at or after it where a view() can
    // begin, e.g. for laying out several bitsets one after another in a single
    // one, each of them viewable on its own
    static constexpr std::size_t view_aligned(std::size_t bits)
    {
        return words_for(bits) * word_bits;
    }

    // A view of the bits [first, first + count), first being view_aligned()
    [[nodiscard]] bitset_view view(std::size_t first, std::size_t count) const
    {
        return bitset_view{
            std::span<const uint64_t>{words_}.subspan(first / word_bits, words_for(count))};
    }

    // Sets the index, growing the bitset if needed
    void set(Index i)
    {
        const auto w = static_cast<std::size_t>(i) / word_bits;
        if (w >= words_.size()) {
            words_.resize(w + 1, 0);
        }
        words_[w] |= mask_of(i);
    }

    // Unsets every bit
    void reset() { std::fill(words_.begin(), words_.end(), 0); }

    [[nodiscard]] bool test(Index i) const
    {
        const auto w = static_cast<std::size_t>(i) / word_bits;
        return w < words_.size() && (words_[w] & mask_of(i)) != 0;
    }

    [[nodiscard]] bool any() const
    {
        return std::any_of(words_.begin(), words_.end(), [](uint64_t w) { return w != 0; });
    }

    // Whether both bitsets have a common set bit
    template <typename OtherAllocator>
    [[nodiscard]] bool intersects(const basic_bitset<OtherAllocator, Index> &other) const
    {
        const auto common = std::min(words_.size(), other.words_.size());
        for (std::size_t w = 0; w < common; ++w) {
            if ((words_[w] & other.words_[w]) != 0) {
                return true;
            }
        }
        return false;
    }

    template <typename OtherAllocator>
    basic_bitset &operator|=(const basic_bitset<OtherAllocator, Index> &other)
    {
        if (other.words_.size() > words_.size()) {
            words_.resize(other.words_.size(), 0);
        }
        for (std::size_t w = 0; w < other.words_.size(); ++w) { words_[w] |= other.words_[w]; }
        return *this;
    }

    friend basic_bitset operator|(basic_bitset lhs, const basic_bitset &rhs) { return lhs |= rhs; }

    [[nodiscard]] bitset_iterator<Index> begin() const
    {
        return {words_, 0, words_.size() * word_bits};
    }
    [[nodiscard]] bitset_iterator<Index> end() const
    {
        return {words_, words_.size() * word_bits, words_.size() * word_bits};
    }

private:
    static constexpr std::size_t word_bits = 64;

    static constexpr std::size_t words_for(std::size_t bits)
    {
        return (bits + word_bits - 1) / word_bits;
    }
    static constexpr uint64_t mask_of(Index i)
    {
        return uint64_t{1} << (static_cast<std::size_t>(i) % word_bits);
    }

    std::vector<uint64_t, Allocator> words_;

    template <typename OtherAllocator, typename OtherIndex> friend class basic_bitset;
};

} // namespace ddwaf
