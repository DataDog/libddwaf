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
#include <iterator>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include "context_allocator.hpp"
#include "target_address.hpp"

namespace ddwaf {

class address_bitset_iterator;

// Whether the bitsets of the words have a common set bit, the missing words of
// the shorter one being treated as unset
[[nodiscard]] inline bool intersects(std::span<const uint64_t> a, std::span<const uint64_t> b)
{
    const auto common = std::min(a.size(), b.size());
    for (std::size_t w = 0; w < common; ++w) {
        if ((a[w] & b[w]) != 0) {
            return true;
        }
    }
    return false;
}

// Dynamic set of target indexes, as a bitset of size() bits stored in 64-bit
// words: bit i of word w represents target w * 64 + i. Bits at or beyond
// size() are always unset. Iterating the bitset yields the indexes of its set
// bits in increasing order.
//
// The binary operators accept bitsets of different sizes and allocators, the
// missing bits of the smaller one being treated as unset. Except for &=, which
// retains the size of its left side, the result has the larger size.
//
// The words are allocated with Allocator; see the address_bitset and
// std_address_bitset aliases below.
template <typename Allocator> class basic_address_bitset {
public:
    using iterator = address_bitset_iterator;

    static constexpr std::size_t word_bits = 64;

    basic_address_bitset() = default;
    explicit basic_address_bitset(std::size_t size) : size_(size), words_(word_count(size), 0) {}

    ~basic_address_bitset() = default;
    basic_address_bitset(const basic_address_bitset &) = default;
    basic_address_bitset &operator=(const basic_address_bitset &) = default;

    // The source is left empty, i.e. of size 0 and without words
    basic_address_bitset(basic_address_bitset &&other) noexcept
        : size_(std::exchange(other.size_, 0)), words_(std::move(other.words_))
    {
        other.words_.clear();
    }

    // The allocators always compare equal, so the words are moved without
    // allocating
    basic_address_bitset &operator=(basic_address_bitset &&other) noexcept
    {
        if (this != &other) {
            words_ = std::move(other.words_);
            other.words_.clear();
            size_ = std::exchange(other.size_, 0);
        }
        return *this;
    }

    [[nodiscard]] std::size_t size() const { return size_; }

    // The words of the bitset, word_count(size()) of them
    [[nodiscard]] std::span<const uint64_t> words() const { return words_; }
    // The bits at or beyond size() must be left unset
    [[nodiscard]] std::span<uint64_t> words() { return words_; }

    // Grows the bitset to size bits, if smaller, the new bits being unset
    void resize(std::size_t size)
    {
        if (size > size_) {
            words_.resize(word_count(size), 0);
            size_ = size;
        }
    }

    // The index must be smaller than size()
    void set(target_index i) { words_[i / word_bits] |= bit(i); }

    // Sets the index, first growing the bitset to i + 1 bits if smaller
    void insert(target_index i)
    {
        resize(static_cast<std::size_t>(i) + 1);
        set(i);
    }

    void reset(target_index i)
    {
        if (i < size_) {
            words_[i / word_bits] &= ~bit(i);
        }
    }

    // Unsets every bit, retaining the size
    void reset() { std::fill(words_.begin(), words_.end(), 0); }

    [[nodiscard]] bool test(target_index i) const
    {
        return i < size_ && (words_[i / word_bits] & bit(i)) != 0;
    }

    [[nodiscard]] bool any() const
    {
        return std::any_of(words_.begin(), words_.end(), [](uint64_t w) { return w != 0; });
    }

    [[nodiscard]] bool none() const { return !any(); }

    // Number of set bits
    [[nodiscard]] std::size_t count() const
    {
        std::size_t n = 0;
        for (const auto w : words_) { n += static_cast<std::size_t>(std::popcount(w)); }
        return n;
    }

    // Whether both bitsets have a common set bit, i.e. (*this & other).any()
    // without computing the intersection
    template <typename OtherAllocator>
    [[nodiscard]] bool intersects(const basic_address_bitset<OtherAllocator> &other) const
    {
        return ddwaf::intersects(words(), other.words());
    }

    [[nodiscard]] iterator begin() const;
    [[nodiscard]] iterator end() const;

    // Retains the size of this bitset, as no bit beyond it can be set
    template <typename OtherAllocator>
    basic_address_bitset &operator&=(const basic_address_bitset<OtherAllocator> &other)
    {
        const auto common = std::min(words_.size(), other.words_.size());
        for (std::size_t w = 0; w < common; ++w) { words_[w] &= other.words_[w]; }
        std::fill(words_.begin() + static_cast<std::ptrdiff_t>(common), words_.end(), 0);
        return *this;
    }

    template <typename OtherAllocator>
    basic_address_bitset &operator|=(const basic_address_bitset<OtherAllocator> &other)
    {
        resize(other.size_);
        for (std::size_t w = 0; w < other.words_.size(); ++w) { words_[w] |= other.words_[w]; }
        return *this;
    }

    friend basic_address_bitset operator|(basic_address_bitset lhs, const basic_address_bitset &rhs)
    {
        return lhs |= rhs;
    }

protected:
    static constexpr std::size_t word_count(std::size_t size)
    {
        return (size + word_bits - 1) / word_bits;
    }

    static constexpr uint64_t bit(target_index i) { return uint64_t{1} << (i % word_bits); }

    std::size_t size_{0};
    std::vector<uint64_t, Allocator> words_;

    template <typename OtherAllocator> friend class basic_address_bitset;
};

// Bitset allocated with the context allocator, i.e. from the memory resource
// of the current context, for the state of a context
using address_bitset = basic_address_bitset<memory::context_allocator<uint64_t>>;

// Bitset allocated with the standard allocator, for use outside of a context,
// where no context memory resource is available, e.g. by the ruleset and the
// objects it's built from
using std_address_bitset = basic_address_bitset<std::allocator<uint64_t>>;

// Forward iterator over the indexes of the set bits of a basic_address_bitset
class address_bitset_iterator {
public:
    using value_type = target_index;
    using difference_type = std::ptrdiff_t;
    using reference = target_index;
    using pointer = void;
    using iterator_category = std::forward_iterator_tag;

    static constexpr std::size_t word_bits = 64;

    address_bitset_iterator() = default;

    target_index operator*() const
    {
        return static_cast<target_index>((word_idx_ * word_bits) + std::countr_zero(word_));
    }

    address_bitset_iterator &operator++()
    {
        // Unset the lowest set bit, i.e. the current index
        word_ &= word_ - 1;
        skip_empty_words();
        return *this;
    }

    // Returns a mutable copy, despite cert-dcl21-cpp: std::incrementable, and
    // so std::forward_iterator, requires i++ to return the iterator type
    // itself, and readability-const-return-type flags a const one anyway
    // NOLINTNEXTLINE(cert-dcl21-cpp)
    address_bitset_iterator operator++(int)
    {
        auto copy = *this;
        ++*this;
        return copy;
    }

    bool operator==(const address_bitset_iterator &other) const
    {
        return word_idx_ == other.word_idx_ && word_ == other.word_;
    }

protected:
    // Points to the first set bit at or after word word_idx
    address_bitset_iterator(std::span<const uint64_t> words, std::size_t word_idx)
        : words_(words), word_idx_(word_idx), word_(word_idx < words.size() ? words[word_idx] : 0)
    {
        skip_empty_words();
    }

    // Moves to the next word with a set bit, if the current one has none,
    // or past the last word
    void skip_empty_words()
    {
        while (word_ == 0 && word_idx_ < words_.size()) {
            if (++word_idx_ < words_.size()) {
                word_ = words_[word_idx_];
            }
        }
    }

    std::span<const uint64_t> words_;
    std::size_t word_idx_{0};
    uint64_t word_{0};

    template <typename Allocator> friend class basic_address_bitset;
};

template <typename Allocator> address_bitset_iterator basic_address_bitset<Allocator>::begin() const
{
    return address_bitset_iterator{words_, 0};
}

template <typename Allocator> address_bitset_iterator basic_address_bitset<Allocator>::end() const
{
    return address_bitset_iterator{words_, words_.size()};
}

} // namespace ddwaf
