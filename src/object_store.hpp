// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#pragma once

#include "address_bitset.hpp"
#include "address_table.hpp"
#include "context_allocator.hpp"
#include "object.hpp"
#include "target_address.hpp"
#include <cstddef>
#include <string_view>
#include <utility>

namespace ddwaf {

// Stores the targets of a context or subcontext, indexed by their ids, the
// ids of the addresses of the inputs being resolved through the address table
// of the ruleset.
class object_store {
public:
    // The table must outlive the store
    explicit object_store(const address_table &table)
        : table_(&table), latest_batch_(table.size()), targets_(table.size())
    {}

    ~object_store() = default;
    object_store(const object_store &other) = delete;
    object_store &operator=(const object_store &other) = delete;

    // The source is left empty, without input objects or targets; it can then
    // only be queried, destroyed or assigned to
    object_store(object_store &&other) noexcept
        : table_(other.table_), input_objects_(std::move(other.input_objects_)),
          latest_batch_(std::move(other.latest_batch_)), targets_(std::move(other.targets_)),
          target_count_(std::exchange(other.target_count_, 0))
    {
        other.input_objects_.clear();
        other.targets_.clear();
    }

    object_store &operator=(object_store &&other) noexcept
    {
        if (this != &other) {
            table_ = other.table_;
            input_objects_ = std::move(other.input_objects_);
            other.input_objects_.clear();
            latest_batch_ = std::move(other.latest_batch_);
            targets_ = std::move(other.targets_);
            other.targets_.clear();
            target_count_ = std::exchange(other.target_count_, 0);
        }
        return *this;
    }

    // Take ownership of an input object so that views into it remain valid for
    // the lifetime of the store; returns a view over the stored object. This
    // registers no targets.
    object_view insert(owned_object &&input)
    {
        return input_objects_.emplace_back(std::move(input));
    }

    // Apply a batch of addresses (a map) to the store's targets. When mark_new
    // is true the addresses are added to the new-target set and will be
    // evaluated. Addresses unknown to the address table are ignored, as no
    // component of the ruleset can read them. The map must be backed by
    // storage that outlives the store (e.g. an object owned via insert, or
    // caller-owned input).
    void apply(map_view batch, bool mark_new = true);

    // Own and apply a single batch as a self-contained unit: the previous
    // new-target set is reset first, then the batch is applied as new. An empty
    // batch only performs the reset. Returns false if the object is not a map.
    bool insert_and_apply(owned_object &&input)
    {
        const object_view view = insert(std::move(input));
        if (!view.is_map()) {
            return false;
        }
        return insert_and_apply(map_view{view});
    }

    bool insert_and_apply(map_view input)
    {
        clear_latest_batch();
        apply(input, /*mark_new=*/true);
        return true;
    }

    // Own and register a single derived target (e.g. produced by a processor),
    // flagging it as new. Unlike insert_and_apply this does not reset the
    // new-target set, since derived targets accumulate within the current batch.
    bool insert_and_apply(target_index target, std::string_view key, owned_object &&input)
    {
        register_target(target, key, insert(std::move(input)), /*mark_new=*/true);
        return true;
    }

    // Reset the new-target set at a batch boundary so the next batch can
    // identify newly-provided addresses; the targets themselves are retained.
    void clear_latest_batch() { latest_batch_.reset(); }

    [[nodiscard]] object_view get_target(target_index target) const
    {
        if (target < targets_.size()) {
            return targets_[target];
        }
        return nullptr;
    }

    [[nodiscard]] bool has_target(target_index target) const
    {
        return get_target(target).has_value();
    }
    [[nodiscard]] bool is_new_target(const target_index target) const
    {
        return latest_batch_.test(target);
    }
    [[nodiscard]] bool has_new_targets() const { return latest_batch_.any(); }
    // The indexes of the targets registered as new in the current batch
    [[nodiscard]] const address_bitset &new_targets() const { return latest_batch_; }
    [[nodiscard]] bool empty() const { return target_count_ == 0; }

    // An object store created from an upstream store assumes that the original
    // store retains ownership and will outlive this store, therefore only the
    // targets are copied.
    static object_store from_upstream_store(const object_store &upstream)
    {
        return object_store{upstream_tag{}, upstream};
    }

private:
    struct upstream_tag {};

    // Copies the targets of the upstream store, but none of its input objects
    object_store(upstream_tag /*unused*/, const object_store &upstream)
        : table_(upstream.table_), latest_batch_(upstream.latest_batch_),
          targets_(upstream.targets_), target_count_(upstream.target_count_)
    {}

    // Register a single resolved target, optionally flagging it as new. Shared
    // by apply and insert_and_apply. The target must be in the address table.
    void register_target(
        target_index target, std::string_view key, object_view value, bool mark_new);

    // Never null
    const address_table *table_;
    memory::list<owned_object> input_objects_;
    // Targets registered in the current batch, by index
    address_bitset latest_batch_;
    // Targets by index, an empty view standing for an absent target, sized
    // after the address table
    memory::vector<object_view> targets_;
    // Number of targets present
    std::size_t target_count_{0};
};

} // namespace ddwaf
